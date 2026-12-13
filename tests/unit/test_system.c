/*
 * test_system.c — system/status and system/version bindings and the firmware
 * check, driven entirely offline with canned JSON through the fake transport.
 *
 * verifies: REQ-SYS-001, REQ-SYS-002, REQ-SYS-015, REQ-API-005
 *   - typed structs populated from the firmware 1.3.1 replies (the OAS 1.3.1
 *     examples: status `ppa` / `epaFresh`, version `ppa` / `epa`), the 1.3.x
 *     members (cc_mode, logger, defrag, keystore; fwc, blc; fw_major /
 *     fw_minor / fw_patch) present and absent;
 *   - optional fields marked present/absent; unknown fields ignored;
 *   - missing required field → EHEM_ERR_PROTOCOL with detail;
 *   - non-2xx and transport failures mapped per REQ-API-013 with last-error
 *     (a status 503 → EHEM_ERR_STATE), no Authorization header sent;
 *   - ehem_system_check_firmware: OK from 1.3.0 up, UNSUPPORTED below with
 *     both versions in the detail, PROTOCOL quoting an unparseable fwv,
 *     *out NULL on every failure, one unauthenticated version GET (plus the
 *     shared expired-certificate recovery when it applies, REQ-NET-005),
 *     NULL ctx → ARG with no I/O, no automatic probe;
 *   - matching *_free() are NULL-safe and leak-clean (ASan/LSan).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "fake_transport.h"

/* OAS 1.3.1 1581-1590 — status example `ppa` (PPA, initialised, RTC set,
 * over HTTPS) — plus an unknown field to prove tolerant parsing ignores it. */
static const char STATUS_PPA[] =
    "{"
    "  \"ctx\": 0,"
    "  \"uptime\": 512,"
    "  \"ts\": \"2026-10-25T10:00:00Z\","
    "  \"time\": 1792922400,"
    "  \"storage\": [\"7811071:rw\", \"7811071:-\"],"
    "  \"temp\": 31,"
    "  \"fls_state\": 0,"
    "  \"cc_mode\": 0,"
    "  \"repo_stats\": {\"total\":100},"
    "  \"unknown_future_field\": [1,2,3]"
    "}";

/* OAS 1.3.1 1591-1602 — status example `epaFresh` (EPA, not initialised,
 * plain HTTP by IP address, RTC not set). */
static const char STATUS_EPA_FRESH[] =
    "{"
    "  \"inited\": false,"
    "  \"https\": false,"
    "  \"hostname\": \"_unknown_.cloud.ence.do\","
    "  \"ctx\": 0,"
    "  \"uptime\": 37,"
    "  \"temp\": 29,"
    "  \"fls_state\": 0,"
    "  \"cc_mode\": 0"
    "}";

/* A PPA in trouble: the 1.3.x fault strings (OAS 10094-10135), an FLS state
 * (remote lock + integrity), the CC-mode mask, the post-format status, the
 * early-boot storage form "0:-", fw_upgrade / tts with their only values. */
static const char STATUS_FAULTS[] =
    "{"
    "  \"tts\": false,"
    "  \"ctx\": 7,"
    "  \"uptime\": 3,"
    "  \"storage\": [\"0:-\", \"0:-\"],"
    "  \"format\": \"done\","
    "  \"temp\": 40,"
    "  \"fls_state\": 72,"
    "  \"logger\": \"queue\","
    "  \"cc_mode\": 3,"
    "  \"fw_upgrade\": true,"
    "  \"defrag\": \"service\","
    "  \"keystore\": \"broken\""
    "}";

/* Only the SDK's required core (+ storage); every optional omitted —
 * cc_mode too (OAS-required, SDK-optional). */
static const char STATUS_MINIMAL[] =
    "{ \"ctx\": 2, \"fls_state\": 0, \"uptime\": 42, \"temp\": 40,"
    "  \"storage\": [] }";

/* OAS 1.3.1 1662-1673 — version example `ppa` (release build: fwc set; the
 * bootloader footer carries no CID, so no blc). */
static const char VERSION_PPA[] =
    "{"
    "  \"hwv\": \"PPA rev 2.2\","
    "  \"fwv\": \"Encedo nGINE FW v1.3.1\","
    "  \"fwk\": \"un9NTSLCRnLDkS/ixTG5HICVH9wzPncpLnCKk9/ZsHc=\","
    "  \"fws\": \"XgMKbax7cifkMWC8ZFypcBghcj/akwbI6E3CCMieAnoUjWdrvw4IO4RHfqfisvxGfBbFyHJniTVRorjfw7cWtg==\","
    "  \"fwc\": \"bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi\","
    "  \"blv\": \"Encedo Secure Bootloader v2.0.2\","
    "  \"blk\": \"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "  \"bls\": \"7c5ee794usph3MBmjgiyW4hFzxC3A8NCv4SQrmmhyHxuJA9RI9TZZnzEZjWwiFkxr2b2lX/gIRmMcmjp8Qa4Dg==\","
    "  \"uis\": \"2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\""
    "}";

/* The `ppa` example with a bootloader release CID (OAS 10174-10177), plus
 * an unknown member to prove tolerant parsing ignores it. */
static const char VERSION_PPA_BLC[] =
    "{"
    "  \"future_member\": {\"x\": [1, 2]},"
    "  \"hwv\": \"PPA rev 2.2\","
    "  \"fwv\": \"Encedo nGINE FW v1.3.1\","
    "  \"fwk\": \"un9NTSLCRnLDkS/ixTG5HICVH9wzPncpLnCKk9/ZsHc=\","
    "  \"fws\": \"XgMKbax7cifkMWC8ZFypcBghcj/akwbI6E3CCMieAnoUjWdrvw4IO4RHfqfisvxGfBbFyHJniTVRorjfw7cWtg==\","
    "  \"fwc\": \"bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi\","
    "  \"blv\": \"Encedo Secure Bootloader v2.0.2\","
    "  \"blk\": \"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "  \"bls\": \"7c5ee794usph3MBmjgiyW4hFzxC3A8NCv4SQrmmhyHxuJA9RI9TZZnzEZjWwiFkxr2b2lX/gIRmMcmjp8Qa4Dg==\","
    "  \"blc\": \"bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku\""
    "}";

/* OAS 1.3.1 1674-1680 — version example `epa` (no bootloader group, no
 * release CID, no PPA-only fields). */
static const char VERSION_EPA[] =
    "{"
    "  \"hwv\": \"EPA rev 1.0 @3\","
    "  \"fwv\": \"Encedo nGINE FW v1.3.1\","
    "  \"fwk\": \"un9NTSLCRnLDkS/ixTG5HICVH9wzPncpLnCKk9/ZsHc=\","
    "  \"fws\": \"XgMKbax7cifkMWC8ZFypcBghcj/akwbI6E3CCMieAnoUjWdrvw4IO4RHfqfisvxGfBbFyHJniTVRorjfw7cWtg==\""
    "}";

/* Build a context whose transport is a fake scripted with one response. The
 * fake is returned via *fake_out; free it after destroying the context. */
static ehem_ctx *ctx_scripted(ehem_transport **fake_out, ehem_rc rc,
                              long status, const char *body)
{
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, rc, status, body), 0);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    *fake_out = fake;
    return ctx;
}

/* A version reply naming `fwv` (no other optional field). */
static void version_body(char *buf, size_t cap, const char *fwv)
{
    int n = snprintf(buf, cap, "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"%s\"}", fwv);
    assert_true(n > 0 && (size_t)n < cap);
}

/* The one request a status / version / check call sends: GET <path>, no
 * Authorization header (the endpoints need no token). */
static void assert_single_unauthenticated_get(const ehem_transport *fake,
                                              const char *path)
{
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_int_equal(fake_transport_request(fake, 0)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 0)->path, path);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
}

/* --- status --------------------------------------------------------------- */

/* verifies: REQ-SYS-001 — the OAS `ppa` example. */
static void test_status_oas_ppa(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, STATUS_PPA);
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_OK);
    assert_non_null(s);

    /* Required. */
    assert_int_equal(s->ctx, 0);
    assert_int_equal(s->fls_state, 0);
    assert_int_equal(s->uptime, 512);
    assert_true(s->temp > 30.9 && s->temp < 31.1);   /* an integer on 1.3.x */

    /* storage: "<sectors-1>:<rw|ro|->", two disks on a PPA. */
    assert_int_equal((int)s->storage_count, 2);
    assert_string_equal(s->storage[0], "7811071:rw");
    assert_string_equal(s->storage[1], "7811071:-");

    /* RTC set → ts / time present. */
    assert_string_equal(s->ts, "2026-10-25T10:00:00Z");
    assert_true(s->has_time);
    assert_int_equal(s->time, 1792922400);

    /* cc_mode present (0 = CC mode). */
    assert_true(s->has_cc_mode);
    assert_int_equal(s->cc_mode, 0);

    /* Everything conditional is absent on this reply. */
    assert_null(s->hostname);   /* Host header started with the name */
    assert_null(s->format);
    assert_null(s->logger);
    assert_null(s->defrag);
    assert_null(s->keystore);
    assert_false(s->has_inited);
    assert_false(s->has_https);
    assert_false(s->has_tts);
    assert_false(s->has_fw_upgrade);

    /* The fixture's repo_stats object and unknown field are ignored. */

    /* A successful call clears last-error; the request carried no token. */
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message, "");
    assert_single_unauthenticated_get(fake, "/api/system/status");

    ehem_system_status_free(s);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-001 — the OAS `epaFresh` example: inited / https with
 * their only value, hostname by IP access, no storage on EPA. */
static void test_status_oas_epa_fresh(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, STATUS_EPA_FRESH);
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_OK);
    assert_non_null(s);
    assert_int_equal(s->uptime, 37);
    assert_true(s->temp > 28.9 && s->temp < 29.1);
    assert_true(s->has_inited);
    assert_false(s->inited);
    assert_true(s->has_https);
    assert_false(s->https);
    assert_string_equal(s->hostname, "_unknown_.cloud.ence.do");
    assert_int_equal((int)s->storage_count, 0);
    assert_null(s->storage);
    assert_true(s->has_cc_mode);
    assert_int_equal(s->cc_mode, 0);
    assert_null(s->ts);
    assert_false(s->has_time);
    assert_null(s->logger);
    assert_null(s->defrag);
    assert_null(s->keystore);

    ehem_system_status_free(s);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-001 — the 1.3.x fault members present, the FLS bits read
 * with the EHEM_FLS_* constants. */
static void test_status_fault_fields(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, STATUS_FAULTS);
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_OK);
    assert_non_null(s);
    assert_string_equal(s->logger, "queue");
    assert_string_equal(s->defrag, "service");
    assert_string_equal(s->keystore, "broken");
    assert_string_equal(s->format, "done");
    assert_true(s->has_cc_mode);
    assert_int_equal(s->cc_mode, 3);
    assert_true((s->cc_mode & EHEM_FLS_KAT) && (s->cc_mode & EHEM_FLS_TRNG));
    assert_int_equal(s->fls_state, EHEM_FLS_REMOTE_LOCK | EHEM_FLS_INTEGRITY);
    assert_false(s->fls_state & EHEM_FLS_SOFT_BRICK);
    assert_int_equal((int)s->storage_count, 2);
    assert_string_equal(s->storage[0], "0:-");   /* card not mapped yet */
    assert_true(s->has_fw_upgrade && s->fw_upgrade);
    assert_true(s->has_tts);
    assert_false(s->tts);

    ehem_system_status_free(s);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-001 — the eight FLS bits as the OAS numbers them. */
static void test_fls_constants(void **state)
{
    (void)state;
    assert_int_equal(EHEM_FLS_KAT, 0x01);
    assert_int_equal(EHEM_FLS_TRNG, 0x02);
    assert_int_equal(EHEM_FLS_TEMP, 0x04);
    assert_int_equal(EHEM_FLS_INTEGRITY, 0x08);
    assert_int_equal(EHEM_FLS_MEMORY, 0x10);
    assert_int_equal(EHEM_FLS_STACK, 0x20);
    assert_int_equal(EHEM_FLS_REMOTE_LOCK, 0x40);
    assert_int_equal(EHEM_FLS_SOFT_BRICK, 0x80);
}

static void test_status_minimal_optionals_absent(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, STATUS_MINIMAL);
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_OK);
    assert_non_null(s);
    assert_int_equal(s->uptime, 42);
    assert_int_equal((int)s->storage_count, 0);

    /* Optionals absent: strings NULL, has_* false — the 1.3.x members too. */
    assert_null(s->ts);
    assert_null(s->hostname);
    assert_null(s->format);
    assert_null(s->logger);
    assert_null(s->defrag);
    assert_null(s->keystore);
    assert_false(s->has_time);
    assert_false(s->has_cc_mode);
    assert_false(s->has_inited);
    assert_false(s->has_https);
    assert_false(s->has_tts);
    assert_false(s->has_fw_upgrade);

    ehem_system_status_free(s);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_status_missing_required(void **state)
{
    (void)state;
    ehem_transport *fake;
    /* uptime omitted → required-field violation. */
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200,
        "{ \"ctx\": 1, \"fls_state\": 0, \"temp\": 30, \"cc_mode\": 0 }");
    ehem_status_info *s = (ehem_status_info *)0x1;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_ERR_PROTOCOL);
    assert_null(s);   /* out reset to NULL on failure */
    assert_non_null(strstr(ehem_last_error(ctx)->message, "uptime"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-001 — the remote soft brick (FLS 0x80): the dispatcher's
 * 503 → EHEM_ERR_STATE (REQ-API-013), and the request carried no token. */
static void test_status_503_soft_brick(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 503, NULL);
    ehem_status_info *s = (ehem_status_info *)0x1;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_ERR_STATE);
    assert_null(s);
    assert_int_equal(ehem_last_error(ctx)->http_status, 503);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "soft brick"));
    assert_single_unauthenticated_get(fake, "/api/system/status");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_status_http_error(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 500,
        "{\"error\":\"internal\"}");
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_ERR_DEVICE);
    assert_null(s);
    const ehem_error *e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 500);
    assert_non_null(e->device_payload);
    assert_string_equal(e->device_payload, "{\"error\":\"internal\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_status_transport_error(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_ERR_UNREACHABLE, 0, NULL);
    ehem_status_info *s = NULL;

    fake_transport_set_detail(fake, "Could not resolve host: hem.local");
    assert_int_equal(ehem_system_status(ctx, &s), EHEM_ERR_UNREACHABLE);
    assert_null(s);
    /* Transport detail is surfaced in the message (REQ-API-004). */
    assert_non_null(strstr(ehem_last_error(ctx)->message, "Could not resolve host"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_status_malformed_json(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, "this is not json");
    ehem_status_info *s = NULL;

    assert_int_equal(ehem_system_status(ctx, &s), EHEM_ERR_PROTOCOL);
    assert_null(s);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --- version -------------------------------------------------------------- */

/* verifies: REQ-SYS-002 — the OAS `ppa` example: fwc set, blc NULL, the
 * bootloader group present, fw 1/3/1. */
static void test_version_oas_ppa(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_PPA);
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_string_equal(v->hwv, "PPA rev 2.2");
    assert_string_equal(v->fwv, "Encedo nGINE FW v1.3.1");
    assert_int_equal(v->fw_major, 1);
    assert_int_equal(v->fw_minor, 3);
    assert_int_equal(v->fw_patch, 1);
    assert_string_equal(v->fwk, "un9NTSLCRnLDkS/ixTG5HICVH9wzPncpLnCKk9/ZsHc=");
    assert_non_null(v->fws);
    assert_string_equal(v->fwc,
                        "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi");
    assert_string_equal(v->blv, "Encedo Secure Bootloader v2.0.2");
    assert_string_equal(v->blk, "6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=");
    assert_non_null(v->bls);
    assert_null(v->blc);   /* the bootloader footer carries no CID */
    assert_string_equal(v->uis, "2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=");
    /* SD registers absent (initialised PPA, no token sent). */
    assert_null(v->sd_csd);
    assert_null(v->sd_cid);
    assert_single_unauthenticated_get(fake, "/api/system/version");

    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-002 — blc parsed when the bootloader footer has a CID;
 * an unknown member is ignored. */
static void test_version_with_blc(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_PPA_BLC);
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_string_equal(v->blc,
                        "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
    assert_non_null(v->fwc);
    assert_non_null(v->blv);
    assert_null(v->uis);

    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-002 — the OAS `epa` example: no bootloader group, no
 * release CID, no PPA-only field. */
static void test_version_oas_epa(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_EPA);
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_string_equal(v->hwv, "EPA rev 1.0 @3");
    assert_int_equal(v->fw_major, 1);
    assert_int_equal(v->fw_minor, 3);
    assert_int_equal(v->fw_patch, 1);
    assert_non_null(v->fwk);
    assert_non_null(v->fws);
    assert_null(v->blv);
    assert_null(v->blk);
    assert_null(v->bls);
    assert_null(v->blc);
    assert_null(v->fwc);
    assert_null(v->uis);
    assert_null(v->sd_csd);
    assert_null(v->sd_cid);

    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-002 — fwk / fws are OAS-required but SDK-optional, and
 * the bootloader group is CONDITIONAL (STEP-M9-015): a reply with only hwv
 * and fwv parses with all of them NULL. */
static void test_version_no_footer_keys(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200,
        "{ \"hwv\": \"PPA rev 2.2\", \"fwv\": \"Encedo nGINE FW v1.3.1-sim\" }");
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_string_equal(v->hwv, "PPA rev 2.2");
    assert_null(v->fwk);
    assert_null(v->fws);
    assert_null(v->fwc);
    assert_null(v->blv);
    assert_null(v->blk);
    assert_null(v->bls);
    assert_null(v->blc);

    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-002 — fw_major / fw_minor / fw_patch from the LAST
 * "v<major>.<minor>.<patch>" token, optional "-suffix"; -1 each (EHEM_OK)
 * without one. */
static void test_version_fw_numbers(void **state)
{
    (void)state;
    static const struct {
        const char *fwv;
        int major, minor, patch;
    } cases[] = {
        { "Encedo nGINE FW v1.3.1",            1, 3, 1 },
        { "Encedo nGINE FW v1.3.1-sim",        1, 3, 1 },
        { "Encedo nGINE FW v1.3.2-sim",        1, 3, 2 },
        { "Encedo nGINE FW v1.3.1-DIAG-DEBUG", 1, 3, 1 },
        { "Encedo nGINE FW v1.2.2-DIAG",       1, 2, 2 },
        { "Encedo nGINE FW v1.3.0",            1, 3, 0 },
        { "Encedo nGINE FW v10.20.30",        10, 20, 30 },
        { "v2.0.0",                            2, 0, 0 },
        { "Bootloader v2.0.2 / FW v1.3.1",     1, 3, 1 },   /* the last token */
        { "garbage",                          -1, -1, -1 },
        { "Encedo nGINE FW v1.3",             -1, -1, -1 },
        { "",                                 -1, -1, -1 },
        { "Encedo nGINE FW v1.3.1x",          -1, -1, -1 },  /* no -suffix */
        { "Encedo nGINE FWv1.3.1",            -1, -1, -1 },  /* 'v' after a letter */
        { "Encedo nGINE FW v1.3.1234567890",  -1, -1, -1 },  /* > 9 digits */
    };
    size_t i;

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ehem_transport *fake;
        ehem_ctx *ctx;
        ehem_version_info *v = NULL;
        char body[160];

        version_body(body, sizeof body, cases[i].fwv);
        ctx = ctx_scripted(&fake, EHEM_OK, 200, body);
        assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
        assert_non_null(v);
        assert_string_equal(v->fwv, cases[i].fwv);
        if (v->fw_major != cases[i].major || v->fw_minor != cases[i].minor ||
            v->fw_patch != cases[i].patch) {
            fail_msg("fwv '%s': got %d.%d.%d, want %d.%d.%d", cases[i].fwv,
                     v->fw_major, v->fw_minor, v->fw_patch,
                     cases[i].major, cases[i].minor, cases[i].patch);
        }
        ehem_system_version_free(v);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

static void test_version_missing_required(void **state)
{
    (void)state;
    ehem_transport *fake;
    /* hwv omitted. */
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200,
        "{ \"fwv\": \"FW\" }");
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_ERR_PROTOCOL);
    assert_null(v);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "hwv"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --- firmware check (REQ-SYS-015) ----------------------------------------- */

/* verifies: REQ-SYS-015 — 1.3.0 and newer → EHEM_OK, *out the version struct,
 * one unauthenticated GET /api/system/version. */
static void test_check_firmware_supported(void **state)
{
    (void)state;
    static const char *const ok[] = {
        "Encedo nGINE FW v1.3.0",
        "Encedo nGINE FW v1.3.1",
        "Encedo nGINE FW v1.3.1-DIAG",
        "Encedo nGINE FW v1.3.1-DIAG-DEBUG",
        "Encedo nGINE FW v1.3.1-sim",
        "Encedo nGINE FW v1.3.2-sim",
        "Encedo nGINE FW v1.4.0",
        "Encedo nGINE FW v2.0.0",
    };
    size_t i;

    for (i = 0; i < sizeof ok / sizeof ok[0]; i++) {
        ehem_transport *fake;
        ehem_ctx *ctx;
        ehem_version_info *v = (ehem_version_info *)0x1;
        char body[160];

        version_body(body, sizeof body, ok[i]);
        ctx = ctx_scripted(&fake, EHEM_OK, 200, body);
        if (ehem_system_check_firmware(ctx, &v) != EHEM_OK) {
            fail_msg("fwv '%s' refused: %s", ok[i], ehem_last_error(ctx)->message);
        }
        assert_non_null(v);
        assert_string_equal(v->fwv, ok[i]);
        assert_true(v->fw_major > 1 || (v->fw_major == 1 && v->fw_minor >= 3));
        assert_string_equal(ehem_last_error(ctx)->message, "");
        assert_single_unauthenticated_get(fake, "/api/system/version");
        ehem_system_version_free(v);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-015 — *out carries the parsed numbers for v1.3.1; with
 * `out` NULL the call succeeds and frees what it read (LSan). */
static void test_check_firmware_out_and_null_out(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_PPA);
    ehem_version_info *v = NULL;

    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_int_equal(v->fw_major, 1);
    assert_int_equal(v->fw_minor, 3);
    assert_int_equal(v->fw_patch, 1);
    assert_non_null(v->fwc);
    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_PPA);
    assert_int_equal(ehem_system_check_firmware(ctx, NULL), EHEM_OK);
    assert_single_unauthenticated_get(fake, "/api/system/version");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-015 — below 1.3.0 → EHEM_ERR_UNSUPPORTED, the detail
 * naming the found and the required version; *out NULL (also with out NULL). */
static void test_check_firmware_too_old(void **state)
{
    (void)state;
    static const char *const old[] = {
        "Encedo nGINE FW v1.2.2-DIAG",
        "Encedo nGINE FW v1.2.2",
    };
    size_t i;

    for (i = 0; i < sizeof old / sizeof old[0]; i++) {
        ehem_transport *fake;
        ehem_ctx *ctx;
        ehem_version_info *v = (ehem_version_info *)0x1;
        const char *msg;
        char body[160];

        version_body(body, sizeof body, old[i]);
        ctx = ctx_scripted(&fake, EHEM_OK, 200, body);
        assert_int_equal(ehem_system_check_firmware(ctx, &v),
                         EHEM_ERR_UNSUPPORTED);
        assert_null(v);
        msg = ehem_last_error(ctx)->message;
        assert_non_null(strstr(msg, "1.2.2"));
        assert_non_null(strstr(msg, "1.3.0"));
        assert_non_null(strstr(msg, "device firmware v1.2.2 is not supported "
                                    "by encedo-hem 2.x (requires v1.3.0 or "
                                    "newer; encedo-hem 1.2.1 supports 1.2.x)"));
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_single_unauthenticated_get(fake, "/api/system/version");
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    {
        ehem_transport *fake;
        ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200,
            "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v0.9.9\"}");
        assert_int_equal(ehem_system_check_firmware(ctx, NULL),
                         EHEM_ERR_UNSUPPORTED);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "v0.9.9"));
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-015 — no version token → EHEM_ERR_PROTOCOL quoting fwv;
 * *out NULL. */
static void test_check_firmware_unparseable(void **state)
{
    (void)state;
    static const char *const bad[] = {
        "garbage",
        "Encedo nGINE FW v1.3",
        "",
    };
    size_t i;

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ehem_transport *fake;
        ehem_ctx *ctx;
        ehem_version_info *v = (ehem_version_info *)0x1;
        char body[160];
        char quoted[64];

        version_body(body, sizeof body, bad[i]);
        snprintf(quoted, sizeof quoted, "'%s'", bad[i]);
        ctx = ctx_scripted(&fake, EHEM_OK, 200, body);
        assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_ERR_PROTOCOL);
        assert_null(v);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "cannot read a firmware version from"));
        assert_non_null(strstr(ehem_last_error(ctx)->message, quoted));
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-015 — the version request's own failures come back as
 * ehem_system_version returns them, *out NULL; NULL ctx → ARG, no I/O. */
static void test_check_firmware_failures_pass_through(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx;
    ehem_version_info *v = (ehem_version_info *)0x1;

    /* NULL ctx: ARG, *out NULL, nothing sent on the (unused) fake. */
    ctx = ctx_scripted(&fake, EHEM_OK, 200, VERSION_PPA);
    assert_int_equal(ehem_system_check_firmware(NULL, &v), EHEM_ERR_ARG);
    assert_null(v);
    assert_int_equal(ehem_system_check_firmware(NULL, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Transport failure. */
    v = (ehem_version_info *)0x1;
    ctx = ctx_scripted(&fake, EHEM_ERR_UNREACHABLE, 0, NULL);
    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_ERR_UNREACHABLE);
    assert_null(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Reply without fwv → the version parse's PROTOCOL. */
    v = (ehem_version_info *)0x1;
    ctx = ctx_scripted(&fake, EHEM_OK, 200, "{\"hwv\":\"PPA rev 2.2\"}");
    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_ERR_PROTOCOL);
    assert_null(v);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "fwv"));
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Soft brick 503 → STATE. */
    v = (ehem_version_info *)0x1;
    ctx = ctx_scripted(&fake, EHEM_OK, 503, NULL);
    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_ERR_STATE);
    assert_null(v);
    assert_int_equal(ehem_last_error(ctx)->http_status, 503);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-015 (the request goes through the shared REQ-NET-005
 * recovery, as the header says) — an expired device certificate with the
 * automatic check-in on: the version GET, the three check-in legs, the GET
 * once more on a fresh connection, then the verdict; with
 * ehem_options.no_auto_checkin the one GET and its failure, *out NULL. */
static void test_check_firmware_expired_cert_recovery(void **state)
{
    (void)state;
    static const char challenge[] = "{\"check\":\"CHALLENGE-BLOB\"}";
    static const char verified[] = "{\"checked\":\"CLOUD-VERIFIED-BLOB\"}";
    static const char checkin_ok[] = "{\"status\":\"OK\"}";
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_version_info *v = NULL;

    assert_non_null(fake);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, challenge), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, verified), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, checkin_ok), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERSION_PPA), 0);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);

    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_int_equal(v->fw_major, 1);
    assert_int_equal(v->fw_minor, 3);
    assert_true(ehem_cert_refreshed(ctx));
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/system/version");
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 2)->path, EHEM_DEFAULT_CHECKIN_URL);
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/system/version");
    assert_int_equal(fake_transport_request(fake, 4)->method, EHEM_HTTP_GET);
    assert_true(fake_transport_request(fake, 4)->fresh_connection);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    assert_null(fake_transport_request_header(fake, 4, "Authorization"));
    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Recovery off: exactly the one GET; its failure comes back as is. */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.no_auto_checkin = 1;
    ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    v = (ehem_version_info *)0x1;
    assert_int_equal(ehem_system_check_firmware(ctx, &v), EHEM_ERR_NETWORK);
    assert_null(v);
    assert_false(ehem_cert_refreshed(ctx));
    assert_single_unauthenticated_get(fake, "/api/system/version");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-015 — no automatic probe: creating a context and a lazy
 * login send nothing, and a status call sends exactly its own request (the
 * scripted sequences of every other suite stay as they were). */
static void test_no_automatic_firmware_probe(void **state)
{
    (void)state;
    ehem_transport *fake;
    ehem_ctx *ctx = ctx_scripted(&fake, EHEM_OK, 200, STATUS_PPA);
    ehem_status_info *s = NULL;

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_login(ctx, "passphrase"), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_system_status(ctx, &s), EHEM_OK);
    assert_single_unauthenticated_get(fake, "/api/system/status");

    ehem_system_status_free(s);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_free_null_safe(void **state)
{
    (void)state;
    ehem_system_status_free(NULL);
    ehem_system_version_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_status_oas_ppa),
        cmocka_unit_test(test_status_oas_epa_fresh),
        cmocka_unit_test(test_status_fault_fields),
        cmocka_unit_test(test_fls_constants),
        cmocka_unit_test(test_status_minimal_optionals_absent),
        cmocka_unit_test(test_status_missing_required),
        cmocka_unit_test(test_status_503_soft_brick),
        cmocka_unit_test(test_status_http_error),
        cmocka_unit_test(test_status_transport_error),
        cmocka_unit_test(test_status_malformed_json),
        cmocka_unit_test(test_version_oas_ppa),
        cmocka_unit_test(test_version_with_blc),
        cmocka_unit_test(test_version_oas_epa),
        cmocka_unit_test(test_version_no_footer_keys),
        cmocka_unit_test(test_version_fw_numbers),
        cmocka_unit_test(test_version_missing_required),
        cmocka_unit_test(test_check_firmware_supported),
        cmocka_unit_test(test_check_firmware_out_and_null_out),
        cmocka_unit_test(test_check_firmware_too_old),
        cmocka_unit_test(test_check_firmware_unparseable),
        cmocka_unit_test(test_check_firmware_failures_pass_through),
        cmocka_unit_test(test_check_firmware_expired_cert_recovery),
        cmocka_unit_test(test_no_automatic_firmware_probe),
        cmocka_unit_test(test_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
