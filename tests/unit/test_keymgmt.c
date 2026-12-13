/*
 * test_keymgmt.c — the keymgmt bindings (list, search, create, delete, get)
 * driven offline through the fake transport.
 *
 * verifies: REQ-KEY-001, REQ-KEY-002, REQ-KEY-003, REQ-KEY-004, REQ-KEY-005,
 *           REQ-KEY-007, REQ-KEY-008, REQ-KEY-009, REQ-KEY-010, REQ-KEY-011,
 *           REQ-KEY-012, REQ-API-013
 *   - ehem_key_list / _list_all: entry parse (absent descr → NULL/0), missing
 *     required field → EHEM_ERR_PROTOCOL, unknown fields ignored, descr decode,
 *     scope + path (the three flags-0 forms), the 1.3.1 envelope (slots /
 *     deleted / invalid; no wire `listed` → the entry count), 401/403 per
 *     REQ-AUTH-003, 400 → ARG, 409 → STATE, 500 → DEVICE; flags and
 *     offset / limit 1000000000 → ARG with no I/O, 999999999 sent; the walk
 *     advances by the wire `listed` (unreadable slots neither repeat entries
 *     nor end the walk) and ends on no slots or offset >= total, never on
 *     listed < limit; the merged page sums slots / invalid;
 *   - EHEM_KEY_LIST_PUBKEY (REQ-KEY-010): /list/0/15/pubkey for a limit of 0,
 *     /list/7/5/pubkey, the walk's /list/<offset>/10/pubkey; entry pubkeys
 *     decoded (33-byte P-256, 1184-byte ML-KEM-768), none for AES /
 *     GENERIC_DER, an undecodable one NULL / 0 with the page intact; the PQC
 *     page cut (listed 3 < 10) continues at offset 3; another flag bit → ARG;
 *   - ehem_key_search / _search_all: the params struct, anchored descr body
 *     bytes, the pattern bounds (1..128) and offset / limit 0..65535 → ARG
 *     with no I/O, no match = an empty 200 page, 404 → NOT_FOUND (no remap),
 *     400 → ARG, 409 → STATE, 500 → DEVICE; the walk advances by entries and
 *     the merged `invalid` is the latest page's; the REQ-KEY-011 filters
 *     byte-exact (type / mode / return_pubkey, each only when set, verbatim),
 *     a device 400 for a filter → ARG / 400, entry pubkeys decoded
 *     tolerantly, a search_all over a PQC-cut page of 3 continues;
 *   - ehem_key_create: body bytes (mode ECDH_RAW, type SHA1), the label 64 /
 *     descr 128 limits, the reserved EXTAID descr, kid parse, 400 → ARG, 406
 *     → DEVICE, 409 → STATE, 500 → DEVICE;
 *   - ehem_key_delete: DELETE + empty-200, malformed kid, 404 → NOT_FOUND,
 *     406 → DEVICE, 409 → STATE, 403 → SCOPE_DENIED, 401 after the retry;
 *     success is a 2xx of the route's own reply (an empty 200 / 204 → OK; a
 *     token-less login 200 or an empty challenge → the login's PROTOCOL,
 *     the DELETE never sent);
 *   - ehem_key_update (field by field, ehem_key_descr_op): byte-exact bodies
 *     for label only, label + SET, SET only (no label member), REMOVE
 *     ("descr":"") alone and with a label; label NULL + KEEP → ARG with no
 *     I/O; every op / descr / label / kid refusal → ARG with no I/O and a
 *     fresh detail after a device 409 (REQ-API-004); the 64-byte label and
 *     128-byte SET sent; an empty 2xx of the route's own reply is success
 *     (an empty 204 → OK; a token-less login 200 → the login's PROTOCOL,
 *     the update never sent); 400 → ARG, 403 → SCOPE_DENIED,
 *     404 → NOT_FOUND, 406 → DEVICE, 409 (system record, pairing descr) →
 *     STATE;
 *   - ehem_key_get: 404 → NOT_FOUND, 406 → DEVICE (the 2.0 device table,
 *     REQ-API-013 — map_406_not_found removed); the four 1.3.1 record shapes
 *     (label, created, flag-set type), 409 → STATE, 500 → DEVICE, per-kid
 *     scope cache;
 *   - ehem_key_import: body bytes, the 2592-byte pubkey cap, the label / descr
 *     policy, 409 (duplicate) → STATE, 400 → ARG, 406 → DEVICE, 500 → DEVICE;
 *   - ehem_key_derive (the params struct): body bytes for an ext_kid peer, a
 *     pubkey peer, NO peer (the HMAC parent — no peer member) and a given
 *     hkdf_salt (base64, last), mode / descr only when given, scope
 *     keymgmt:gen; every pre-validation case → ARG with no I/O (both peers,
 *     68-byte / NULL-with-length / zero-length pubkey, type 17 / empty /
 *     non-printable, label 65, descr 129 / EXTAID, salt 0 / NULL-with-length
 *     / 129, malformed kid / ext_kid); neither peer, a 67-byte pubkey and a
 *     128-byte salt sent; 409 (duplicate) → STATE, 400 → ARG, 406 → DEVICE,
 *     500 → DEVICE, 403 → SCOPE_DENIED;
 *   - create / derive record_out + return_pubkey (REQ-KEY-012):
 *     `"return_pubkey":true` last, the 1.3.1 record parsed into every
 *     ehem_key_details field, a kid-only reply → OK + NULL record,
 *     record_out NULL → the 1.x body and no parse, return_pubkey without
 *     record_out → ARG with no I/O, an undecodable record pubkey → OK with
 *     pubkey NULL, no / malformed kid → PROTOCOL with *record_out NULL;
 *   - create / import / search / search_all / update pre-check refusals
 *     clear the previous call's detail (http_status 0, their own message);
 *   - ehem_key_page_free / ehem_key_details_free NULL-safe.
 *
 * Every call is authenticated, so it is preceded by a login exchange (challenge
 * GET + token POST) queued via push_login(); the pattern mirrors test_config.c.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"     /* EHEM_ECDH_PUBKEY_MAX, EHEM_HKDF_SALT_MAX */
#include "ehem/keymgmt.h"
#include "proto_auth.h"       /* internal: clock/KDF seams */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* Decode the base64url payload segment of an eJWT into a NUL-terminated JSON
 * string (mirrors test_auth.c). */
static void decode_payload(const char *ejwt, char *buf, size_t buf_cap)
{
    const char *d1 = strchr(ejwt, '.');
    const char *d2;
    uint8_t raw[512];
    size_t n;
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < buf_cap);
    memcpy(buf, raw, n);
    buf[n] = '\0';
}

/* Assert the token-acquisition POST at request `token_req` requested `scope`:
 * its body is {"auth":"<ejwt>"} and the eJWT payload carries "scope":"<scope>". */
static void assert_token_scope(ehem_transport *fake, size_t token_req,
                               const char *scope)
{
    const fake_captured_request *r = fake_transport_request(fake, token_req);
    const char *q;
    const char *end;
    char ejwt[700];
    char payload[512];
    char needle[80];
    size_t len;

    assert_non_null(r);
    assert_non_null(r->body);
    q = strstr((const char *)r->body, "\"auth\":\"");
    assert_non_null(q);
    q += 8;                              /* past "auth":" */
    end = strchr(q, '"');
    assert_non_null(end);
    len = (size_t)(end - q);
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';

    decode_payload(ejwt, payload, sizeof payload);
    snprintf(needle, sizeof needle, "\"scope\":\"%s\"", scope);
    assert_non_null(strstr(payload, needle));
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* -------------------------------------------------------------------------- */
/* single-page list                                                           */
/* -------------------------------------------------------------------------- */

/* "AQID" is std base64 of the 3 bytes {0x01,0x02,0x03}. */
static const char PAGE_FULL[] =
    "{\"offset\":0,\"total\":2,\"listed\":2,\"list\":["
    "{\"kid\":\"09bd0958e1499ecfd51ea62a3f49a84c\",\"created\":1647787070,"
    "\"updated\":1647787099,\"type\":\"ED25519\",\"label\":\"My signing key\","
    "\"descr\":\"AQID\",\"junk\":\"ignored\"},"
    "{\"kid\":\"aabbccddeeff00112233445566778899\",\"type\":\"AES256\","
    "\"created\":1000,\"updated\":2000}"
    "]}";

static void test_list_full_and_minimal_entry(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kl");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, PAGE_FULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_OK);
    assert_non_null(page);

    assert_int_equal((int)page->offset, 0);
    assert_int_equal((int)page->total, 2);
    assert_int_equal((int)page->listed, 2);
    assert_non_null(page->entries);

    /* Entry 0: full — label present, descr base64-decoded, timestamps. */
    const ehem_key_entry *e0 = &page->entries[0];
    assert_string_equal(e0->kid, "09bd0958e1499ecfd51ea62a3f49a84c");
    assert_string_equal(e0->type, "ED25519");
    assert_string_equal(e0->label, "My signing key");
    assert_int_equal((int)e0->descr_len, 3);
    assert_non_null(e0->descr);
    assert_int_equal(e0->descr[0], 0x01);
    assert_int_equal(e0->descr[1], 0x02);
    assert_int_equal(e0->descr[2], 0x03);
    assert_int_equal((int)e0->created, 1647787070);
    assert_int_equal((int)e0->updated, 1647787099);

    /* Entry 1: minimal — no label, no descr → NULL/0. */
    const ehem_key_entry *e1 = &page->entries[1];
    assert_string_equal(e1->kid, "aabbccddeeff00112233445566778899");
    assert_string_equal(e1->type, "AES256");
    assert_null(e1->label);
    assert_null(e1->descr);
    assert_int_equal((int)e1->descr_len, 0);
    assert_int_equal((int)e1->created, 1000);
    assert_int_equal((int)e1->updated, 2000);

    /* The scoped GET carries a bearer and hits the bare list path (offset 0,
     * limit 0 → no path segments); the challenge GET carried no bearer. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/keymgmt/list");
    assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:list");     /* the exact scope */

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* offset/limit both build the path suffix. */
static void test_list_path_with_offset_and_limit(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kp");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":20,\"total\":100,\"listed\":0,\"list\":[]}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 20, 10, 0, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->offset, 20);
    assert_int_equal((int)page->total, 100);
    assert_int_equal((int)page->listed, 0);
    assert_null(page->entries);

    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/20/10");

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An entry missing a required field (type) → EHEM_ERR_PROTOCOL with detail. */
static void test_list_entry_missing_type(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "km");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":1,\"listed\":1,\"list\":["
        "{\"kid\":\"09bd0958e1499ecfd51ea62a3f49a84c\",\"label\":\"x\"}]}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_ERR_PROTOCOL);
    assert_null(page);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "type"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An entry missing kid → EHEM_ERR_PROTOCOL (names the field). */
static void test_list_entry_missing_kid(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kk");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"total\":1,\"listed\":1,\"list\":[{\"type\":\"ED25519\"}]}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_ERR_PROTOCOL);
    assert_null(page);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "kid"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 401 with a cached token drives the shared re-acquire + single retry
 * (REQ-AUTH-003): a fresh token then succeeds and the page parses. */
static void test_list_401_reacquire_then_success(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k401a");                             /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
        "{\"error\":\"revoked\"}"), 0);                    /* req 2: token rejected */
    push_login(fake, "k401b");                             /* req 3,4: re-acquire */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":1,\"listed\":1,\"list\":["
        "{\"kid\":\"09bd0958e1499ecfd51ea62a3f49a84c\",\"type\":\"ED25519\"}]}"),
        0);                                                /* req 5: retry ok */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 1);

    /* login(2) + scoped(401) + re-login(2) + scoped-retry(200) = 6. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_non_null(fake_transport_request_header(fake, 5, "Authorization"));

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 403 (wrong scope) maps to EHEM_ERR_SCOPE_DENIED (REQ-AUTH-003). */
static void test_list_403_scope(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
        "{\"error\":\"forbidden\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_ERR_SCOPE_DENIED);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One list page answered `status` with an empty body (1.3.1 sends empty
 * error bodies): the rc, the http_status and the message class of the 2.0
 * device table; no retry. */
static void list_status_case(long status, ehem_rc expect, const char *cls)
{
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kls");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), expect);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_non_null(strstr(ehem_last_error(ctx)->message, cls));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 400 (a path the device does not accept — not reachable through the binding,
 * which builds only valid paths) → EHEM_ERR_ARG with http_status 400; the 1.x
 * 406 of this endpoint no longer exists (OAS 1.3.1 4205-4210).
 * verifies: REQ-KEY-001, REQ-API-013 */
static void test_list_400_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    list_status_case(400, EHEM_ERR_ARG, "HTTP 400 (rejected input)");
}

/* 500 (repository not ready, out of memory, a corrupted record length met by
 * the walk, OAS 1.3.1 4227-4231) → EHEM_ERR_DEVICE with http_status 500.
 * verifies: REQ-KEY-001, REQ-API-013 */
static void test_list_500_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    list_status_case(500, EHEM_ERR_DEVICE, "HTTP 500");
}

/* The 1.3.1 envelope (OAS 1.3.1 4177-4204, KeyListEnvelope 11332-11362):
 * `listed` is the page SLOTS (entries + unreadable records), read into
 * `slots`; `deleted` / `invalid` read as sent; `listed` (the struct field)
 * stays the entry count. A page without the counters reads slots = the entry
 * count and deleted / invalid 0; a wire `listed` below the entry count reads
 * as the entry count (advancing by it would list entries twice).
 * verifies: REQ-KEY-001 */
static void test_list_envelope_counters(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kenv");
    /* OAS example shape: two system records + a user key, one CRC-failed
     * record on the page (listed 3 = 2 entries + invalid 1). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"deleted\":316,\"invalid\":1,\"total\":3,"
        "\"listed\":3,\"list\":["
        "{\"kid\":\"6f1c0a6b2e3d4c5b6a79881726354433\",\"created\":1794822400,"
        "\"updated\":1794822400,\"type\":\"ATT,PKEY,GENERIC_DER\","
        "\"label\":\"TLS PrivateKey\",\"descr\":\"RE5TOm15LmVuY2UuZG8=\"},"
        "{\"kid\":\"0c1d2e3f405162738495a6b7c8d9eaf0\",\"created\":1794823000,"
        "\"updated\":1794823100,\"type\":\"ATT,PKEY,ECDH,ExDSA,SECP256R1\","
        "\"label\":\"k1\",\"descr\":\"aGVsbG8=\"}]}"), 0);
    /* No counters at all. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":2,\"list\":["
        "{\"kid\":\"" TEST_KID "\",\"type\":\"ATT,AES256\"},"
        "{\"kid\":\"aabbccddeeff00112233445566778899\",\"type\":\"ATT,SHA1\"}"
        "]}"), 0);
    /* A malformed `listed` below the entry count. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"deleted\":0,\"invalid\":0,\"total\":2,"
        "\"listed\":1,\"list\":["
        "{\"kid\":\"" TEST_KID "\",\"type\":\"ATT,AES256\"},"
        "{\"kid\":\"aabbccddeeff00112233445566778899\",\"type\":\"ATT,SHA1\"}"
        "]}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;

    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_OK);
    assert_int_equal((int)page->offset, 0);
    assert_int_equal((int)page->total, 3);
    assert_int_equal((int)page->listed, 2);
    assert_int_equal((int)page->slots, 3);
    assert_int_equal((int)page->deleted, 316);
    assert_int_equal((int)page->invalid, 1);
    assert_string_equal(page->entries[0].type, "ATT,PKEY,GENERIC_DER");
    assert_string_equal(page->entries[0].label, "TLS PrivateKey");
    assert_int_equal((int)page->entries[0].created, 1794822400);
    assert_string_equal(page->entries[1].type, "ATT,PKEY,ECDH,ExDSA,SECP256R1");
    assert_int_equal((int)page->entries[1].descr_len, 5);
    assert_memory_equal(page->entries[1].descr, "hello", 5);
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_OK);
    assert_int_equal((int)page->listed, 2);
    assert_int_equal((int)page->slots, 2);      /* absent → the entry count */
    assert_int_equal((int)page->deleted, 0);
    assert_int_equal((int)page->invalid, 0);
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_OK);
    assert_int_equal((int)page->listed, 2);
    assert_int_equal((int)page->slots, 2);      /* never below the entries */
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* `flags`: EHEM_KEY_LIST_PUBKEY (1 << 0) is the one defined bit (REQ-KEY-010),
 * so any other set bit — alone or next to it — is EHEM_ERR_ARG before any
 * I/O, no login either; offset or limit above 999999999 (the device's path
 * bound, OAS 1.3.1 4261, 4310) likewise, also with the flag; 999999999
 * itself is sent, and the flags-0 path forms are the 1.x ones (bare,
 * /{offset}, /{offset}/{limit}; a limit of 0 never in a path).
 * verifies: REQ-KEY-001, REQ-KEY-010 */
static void test_list_flags_and_bounds(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);       /* lazy login: no traffic yet */
    ehem_key_page *page = NULL;

    assert_int_equal(EHEM_KEY_LIST_PUBKEY, 1u);
    assert_int_equal(ehem_key_list(ctx, 0, 0, 1u << 1, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "flags"));
    assert_int_equal(ehem_key_list(ctx, 0, 10, 1u << 31, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list(ctx, 0, 10, ~0u, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list(ctx, 0, 10,
                                   EHEM_KEY_LIST_PUBKEY | (1u << 2), &page),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list_all(ctx, 1u << 1, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_key_list_all(ctx, EHEM_KEY_LIST_PUBKEY | (1u << 3),
                                       &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list(ctx, (size_t)1000000000u, 10,
                                   EHEM_KEY_LIST_PUBKEY, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_key_list(ctx, (size_t)1000000000u, 10, 0, &page),
                     EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "999999999"));
    assert_int_equal(ehem_key_list(ctx, 0, (size_t)1000000000u, 0, &page),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list(ctx, (size_t)1000000000u, 0, 0, &page),
                     EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    push_login(fake, "kfb");                                  /* req 0, 1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":999999999,\"total\":2,\"listed\":0,\"list\":[]}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":5,\"total\":2,\"listed\":0,\"list\":[]}"), 0);
    assert_int_equal(ehem_key_list(ctx, 999999999u, 999999999u, 0, &page),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/999999999/999999999");
    ehem_key_page_free(page);
    page = NULL;
    assert_int_equal(ehem_key_list(ctx, 5, 0, 0, &page), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/keymgmt/list/5");
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 (fls_state / not initialised / busy) → EHEM_ERR_STATE.
 * verifies: REQ-API-013 */
static void test_list_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k409");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
        "{\"error\":\"not initialised\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_ERR_STATE);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device state"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* full-repository walk                                                        */
/* -------------------------------------------------------------------------- */

/*
 * Queue one 1.3.1 page: `count` entries with kids start, start+1, … and the
 * envelope's wire `listed` (the page slots), `deleted` and `invalid` as given.
 */
static void push_walk_page_ex(ehem_transport *fake, int total, int start,
                              int count, int listed, int deleted, int invalid)
{
    char buf[1536];
    int off = snprintf(buf, sizeof buf,
                       "{\"offset\":%d,\"deleted\":%d,\"invalid\":%d,"
                       "\"total\":%d,\"listed\":%d,\"list\":[",
                       start, deleted, invalid, total, listed);
    int i;
    for (i = 0; i < count; i++) {
        off += snprintf(buf + off, sizeof buf - (size_t)off,
                        "%s{\"kid\":\"%032x\",\"type\":\"ATT,PKEY,ExDSA,ED25519\"}",
                        i == 0 ? "" : ",", start + i);
    }
    snprintf(buf + off, sizeof buf - (size_t)off, "]}");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, buf), 0);
}

/* A page whose slots are all entries (no unreadable record). */
static void push_walk_page(ehem_transport *fake, int total, int start, int count)
{
    push_walk_page_ex(fake, total, start, count, count, 0, 0);
}

/* Assert the merged page lists every kid at most once. */
static void assert_distinct_kids(const ehem_key_page *page)
{
    size_t i, j;
    for (i = 0; i < page->listed; i++) {
        for (j = i + 1; j < page->listed; j++) {
            assert_string_not_equal(page->entries[i].kid, page->entries[j].kid);
        }
    }
}

/*
 * Three-page walk of a 25-record repo. The device caps pages at 15; we ask for 10.
 * The KEY point (REQ-KEY-001 / OQ-17): page 2 returns `listed:8 < limit:10`, which
 * must NOT end the walk — only offset >= total (or listed 0) does. Pages report
 * listed 10, 8, 7 → offset advances 10, 18, 25; the walk stops when 25 >= 25.
 * Page 2's slots are 7 entries + 1 unreadable record; the merged page sums
 * slots (25) and invalid (1) and takes total / deleted from the latest page.
 */
static void test_list_all_multipage_walk(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kall");
    push_walk_page_ex(fake, 25, 0, 10, 10, 5, 0);
    /* listed < limit mid-walk: must continue; 7 entries + 1 unreadable slot */
    push_walk_page_ex(fake, 25, 10, 7, 8, 6, 1);
    push_walk_page_ex(fake, 25, 18, 7, 7, 7, 0); /* offset 25 == total → stop */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    assert_non_null(page);

    /* 24 entries merged; offset 0; total / deleted from the latest page,
     * slots / invalid summed. */
    assert_int_equal((int)page->offset, 0);
    assert_int_equal((int)page->total, 25);
    assert_int_equal((int)page->listed, 24);
    assert_int_equal((int)page->slots, 25);
    assert_int_equal((int)page->invalid, 1);
    assert_int_equal((int)page->deleted, 7);
    assert_non_null(page->entries);
    assert_distinct_kids(page);

    /* Order preserved across pages: entry 0 is kid …0000, entry 23 is …0018. */
    char first[33], last[33];
    snprintf(first, sizeof first, "%032x", 0);
    snprintf(last, sizeof last, "%032x", 24);
    assert_string_equal(page->entries[0].kid, first);
    assert_string_equal(page->entries[23].kid, last);

    /* login (2) + three list pages. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/keymgmt/list/0/10");
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/keymgmt/list/10/10");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/keymgmt/list/18/10");

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A single page whose total fits in one request stops after one call. */
static void test_list_all_single_page(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k1");
    push_walk_page(fake, 2, 0, 2);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 2);
    assert_int_equal((int)page->total, 2);
    /* login (2) + one list page — no needless second request. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A page with `listed` 10 holding 9 entries and `invalid` 1 (a CRC-failed
 * record takes a slot, OAS 1.3.1 4149-4152): the next page starts at offset
 * 10 — the 1.x walk advanced by the 9 entries, asked for /list/9/10 and
 * listed that page's last entries twice.
 * verifies: REQ-KEY-001 */
static void test_list_all_invalid_slots(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kinv");
    push_walk_page_ex(fake, 16, 0, 9, 10, 2, 1);     /* kids 0..8, slot 9 bad */
    push_walk_page_ex(fake, 16, 10, 6, 6, 2, 0);     /* kids 10..15 → 16 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/0/10");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/keymgmt/list/10/10");
    assert_int_equal((int)page->listed, 15);
    assert_int_equal((int)page->slots, 16);
    assert_int_equal((int)page->invalid, 1);
    assert_int_equal((int)page->total, 16);
    assert_distinct_kids(page);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A page with 0 entries but `listed` 10 (every slot unreadable) does NOT end
 * the walk — the 1.x walk stopped there and silently lost the rest of the
 * inventory; the next page starts at offset 10.
 * verifies: REQ-KEY-001 */
static void test_list_all_all_invalid_page(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kallinv");
    push_walk_page_ex(fake, 13, 0, 0, 10, 0, 10);    /* no entries, 10 slots */
    push_walk_page_ex(fake, 13, 10, 3, 3, 0, 0);     /* kids 10..12 → 13 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/keymgmt/list/10/10");
    assert_int_equal((int)page->listed, 3);
    assert_int_equal((int)page->slots, 13);
    assert_int_equal((int)page->invalid, 10);
    char want[33];
    snprintf(want, sizeof want, "%032x", 10);
    assert_string_equal(page->entries[0].kid, want);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A page with no slots (`listed` 0) ends the walk even below `total` (a device
 * that counts records it cannot reach must not loop the walk forever).
 * verifies: REQ-KEY-001 */
static void test_list_all_zero_slots_ends(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kzero");
    push_walk_page(fake, 30, 0, 10);
    push_walk_page(fake, 30, 10, 0);                 /* no slots → stop */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal((int)page->listed, 10);
    assert_int_equal((int)page->total, 30);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* public keys in list / search entries (EHEM_KEY_LIST_PUBKEY, with_pubkey)   */
/* -------------------------------------------------------------------------- */

/* Deterministic key bytes: byte i of a `len`-byte key tagged `tag`. */
static void fill_key(uint8_t *buf, size_t len, unsigned tag)
{
    size_t i;
    for (i = 0; i < len; i++) {
        buf[i] = (uint8_t)((i * 7u + tag * 13u + (i >> 8)) & 0xFFu);
    }
}

/* Std base64 of a fill_key() key, heap-allocated (the caller frees it). */
static char *b64_key(size_t len, unsigned tag)
{
    size_t cap = ehem_b64_std_encoded_len(len) + 1;
    uint8_t *raw = malloc(len);
    char *out = malloc(cap);
    assert_non_null(raw);
    assert_non_null(out);
    fill_key(raw, len, tag);
    assert_int_not_equal(ehem_b64_std_encode(raw, len, out, cap), (size_t)-1);
    free(raw);
    return out;
}

/* `p` / `n` is exactly the fill_key(`len`, `tag`) key. */
static void assert_key_bytes(const uint8_t *p, size_t n, size_t len,
                             unsigned tag)
{
    uint8_t *want = malloc(len);
    assert_non_null(want);
    assert_non_null(p);
    assert_int_equal((int)n, (int)len);
    fill_key(want, len, tag);
    assert_memory_equal(p, want, len);
    free(want);
}

/* One entry of a crafted page: its type, and a `pubkey` member of a
 * `pub_len`-byte fill_key(tag) key (0 = no member), or `raw_pub` verbatim. */
typedef struct pk_entry {
    const char *type;
    size_t      pub_len;
    unsigned    tag;
    const char *raw_pub;
} pk_entry;

/* Queue one list / search page of `n` entries with kids start, start + 1, …,
 * the wire `listed` and `total` as given. */
static void push_pk_page(ehem_transport *fake, int total, int start,
                         int listed, const pk_entry *es, size_t n)
{
    size_t cap = 256;
    size_t off;
    size_t i;
    char *buf;

    for (i = 0; i < n; i++) {
        cap += 160 + ehem_b64_std_encoded_len(es[i].pub_len) +
               (es[i].raw_pub != NULL ? strlen(es[i].raw_pub) : 0);
    }
    buf = malloc(cap);
    assert_non_null(buf);
    off = (size_t)snprintf(buf, cap,
                           "{\"offset\":%d,\"deleted\":0,\"invalid\":0,"
                           "\"total\":%d,\"listed\":%d,\"list\":[",
                           start, total, listed);
    for (i = 0; i < n; i++) {
        unsigned k = (unsigned)start + (unsigned)i;
        off += (size_t)snprintf(buf + off, cap - off,
                                "%s{\"kid\":\"%032x\",\"created\":1794823000,"
                                "\"updated\":1794823001,\"type\":\"%s\","
                                "\"label\":\"k%u\"",
                                i == 0 ? "" : ",", k, es[i].type, k);
        if (es[i].raw_pub != NULL) {
            off += (size_t)snprintf(buf + off, cap - off, ",\"pubkey\":\"%s\"",
                                    es[i].raw_pub);
        } else if (es[i].pub_len > 0) {
            char *b = b64_key(es[i].pub_len, es[i].tag);
            off += (size_t)snprintf(buf + off, cap - off, ",\"pubkey\":\"%s\"",
                                    b);
            free(b);
        }
        off += (size_t)snprintf(buf + off, cap - off, "}");
    }
    assert_true(off + 3 <= cap);
    snprintf(buf + off, cap - off, "]}");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, buf), 0);
    free(buf);
}

/* EHEM_KEY_LIST_PUBKEY: the path always carries offset and limit and the
 * lower-case `pubkey` segment — a limit of 0 sends the device cap 15 (offset
 * 0 → /list/0/15/pubkey, not the bare path), 7 / 5 → /list/7/5/pubkey, and
 * the list-all walk sends /list/<offset>/10/pubkey for every page; the scope
 * stays keymgmt:list.
 * verifies: REQ-KEY-010 */
static void test_list_pubkey_path(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "klp");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":0,\"listed\":0,\"list\":[]}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":7,\"total\":0,\"listed\":0,\"list\":[]}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":5,\"total\":0,\"listed\":0,\"list\":[]}"), 0);
    push_walk_page(fake, 14, 0, 10);
    push_walk_page(fake, 14, 10, 4);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/0/15/pubkey");
    assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:list");
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_list(ctx, 7, 5, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/keymgmt/list/7/5/pubkey");
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_list(ctx, 5, 0, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/keymgmt/list/5/15/pubkey");
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_list_all(ctx, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_int_equal((int)page->listed, 14);
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/keymgmt/list/0/10/pubkey");
    assert_string_equal(fake_transport_request(fake, 6)->path,
                        "/api/keymgmt/list/10/10/pubkey");
    /* Entries of a page without public keys read NULL / 0 (the plain list
     * the device answers without its pubkey_in_list policy). */
    assert_null(page->entries[0].pubkey);
    assert_int_equal((int)page->entries[0].pubkey_len, 0);
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Entry public keys decode to their bytes — a 33-byte SECP256R1 point and a
 * 1184-byte ML-KEM-768 key; an AES key and a GENERIC_DER record carry none
 * (NULL / 0); an undecodable base64 pubkey and an empty one read NULL / 0
 * while the page and its other entries parse (EHEM_OK, the tolerant rule of
 * descr); ehem_key_page_free releases every pubkey (ASan / LSan).
 * verifies: REQ-KEY-010 */
static void test_list_pubkey_entry_decode(void **state)
{
    static const pk_entry ES[] = {
        { "ATT,PKEY,ECDH,ExDSA,SECP256R1", 33, 1, NULL },
        { "ATT,PKEY,PQC,MLKEM768", 1184, 2, NULL },
        { "ATT,AES256", 0, 0, NULL },
        { "CERT,GENERIC_DER", 0, 0, NULL },
        { "ATT,PKEY,ExDSA,ED25519", 0, 0, "!!not*base64!!" },
        { "ATT,PKEY,ECDH,CURVE25519", 0, 0, "" },
        { "ATT,PKEY,ExDSA,ED25519", 32, 3, NULL },
    };
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kpd");
    push_pk_page(fake, 7, 0, 7, ES, sizeof ES / sizeof ES[0]);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 7);
    assert_key_bytes(page->entries[0].pubkey, page->entries[0].pubkey_len,
                     33, 1);
    assert_key_bytes(page->entries[1].pubkey, page->entries[1].pubkey_len,
                     1184, 2);
    assert_null(page->entries[2].pubkey);          /* AES */
    assert_int_equal((int)page->entries[2].pubkey_len, 0);
    assert_null(page->entries[3].pubkey);          /* GENERIC_DER */
    assert_int_equal((int)page->entries[3].pubkey_len, 0);
    assert_null(page->entries[4].pubkey);          /* undecodable */
    assert_int_equal((int)page->entries[4].pubkey_len, 0);
    assert_string_equal(page->entries[4].type, "ATT,PKEY,ExDSA,ED25519");
    assert_string_equal(page->entries[4].label, "k4");
    assert_null(page->entries[5].pubkey);          /* empty */
    assert_int_equal((int)page->entries[5].pubkey_len, 0);
    assert_key_bytes(page->entries[6].pubkey, page->entries[6].pubkey_len,
                     32, 3);                       /* after the odd ones */
    assert_int_equal((int)page->entries[6].created, 1794823000);
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The PQC page cut: with public keys a page ends after 3 ML-KEM / ML-DSA
 * keys (OAS 1.3.1 4349-4351). Page 1 lists 3 ML-KEM-768 keys with `listed` 3
 * against the walk's 10 → the next request is at offset 3 (not 10, and the
 * short page does not end the walk); page 2 is cut after its third PQC key
 * (5 entries: ED25519, AES, ML-DSA-44, ML-KEM-512, ML-DSA-65); page 3 ends at
 * total. Every entry is merged with its public key; an undefined flag bit →
 * ARG with zero requests.
 * verifies: REQ-KEY-010 */
static void test_list_all_pubkey_pqc_cut(void **state)
{
    static const pk_entry P1[] = {
        { "ATT,PKEY,PQC,MLKEM768", 1184, 10, NULL },
        { "ATT,PKEY,PQC,MLKEM768", 1184, 11, NULL },
        { "ATT,PKEY,PQC,MLKEM768", 1184, 12, NULL },
    };
    static const pk_entry P2[] = {
        { "ATT,PKEY,ExDSA,ED25519", 32, 13, NULL },
        { "ATT,AES256", 0, 0, NULL },
        { "ATT,PKEY,PQC,MLDSA44", 1312, 14, NULL },
        { "ATT,PKEY,PQC,MLKEM512", 800, 15, NULL },
        { "ATT,PKEY,PQC,MLDSA65", 1952, 16, NULL },
    };
    static const pk_entry P3[] = {
        { "ATT,PKEY,ECDH,ExDSA,SECP256R1", 33, 17, NULL },
        { "ATT,AES128", 0, 0, NULL },
    };
    static const struct { size_t len; unsigned tag; } WANT[10] = {
        {1184, 10}, {1184, 11}, {1184, 12}, {32, 13}, {0, 0},
        {1312, 14}, {800, 15}, {1952, 16}, {33, 17}, {0, 0},
    };
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;

    /* An undefined bit next to the flag: refused before any I/O. */
    assert_int_equal(ehem_key_list_all(ctx, EHEM_KEY_LIST_PUBKEY | 2u, &page),
                     EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    push_login(fake, "kpqc");
    push_pk_page(fake, 10, 0, 3, P1, 3);
    push_pk_page(fake, 10, 3, 5, P2, 5);
    push_pk_page(fake, 10, 8, 2, P3, 2);
    assert_int_equal(ehem_key_list_all(ctx, EHEM_KEY_LIST_PUBKEY, &page),
                     EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/list/0/10/pubkey");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/keymgmt/list/3/10/pubkey");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/keymgmt/list/8/10/pubkey");
    assert_int_equal((int)page->listed, 10);
    assert_int_equal((int)page->slots, 10);
    assert_int_equal((int)page->total, 10);
    assert_distinct_kids(page);
    for (i = 0; i < 10; i++) {
        char want_kid[33];
        snprintf(want_kid, sizeof want_kid, "%032x", (unsigned)i);
        assert_string_equal(page->entries[i].kid, want_kid);
        if (WANT[i].len == 0) {
            assert_null(page->entries[i].pubkey);
            assert_int_equal((int)page->entries[i].pubkey_len, 0);
        } else {
            assert_key_bytes(page->entries[i].pubkey,
                             page->entries[i].pubkey_len, WANT[i].len,
                             WANT[i].tag);
        }
    }
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* create                                                                     */
/* -------------------------------------------------------------------------- */

/* Minimal params: type + label only → body {type,label}; kid parsed back;
 * scope keymgmt:gen; POST to /api/keymgmt/create with a bearer. */
static void test_create_minimal(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kc");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "sign key";
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal(kid, TEST_KID);

    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/keymgmt/create");
    assert_non_null(post->body);
    assert_string_equal((const char *)post->body,
                        "{\"type\":\"ED25519\",\"label\":\"sign key\"}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, 2, "Content-Type"),
                        "application/json");
    assert_token_scope(fake, 1, "keymgmt:gen");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Full params: mode + descr → body carries all four keys in order, descr is
 * std-base64 of the raw bytes ({0x01,0x02,0x03} → "AQID"). */
static void test_create_full_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kcf");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    ehem_key_create_params p = {0};
    p.type = "SECP256R1";
    p.label = "k";
    p.mode = "ECDH,ExDSA";
    p.descr = descr;
    p.descr_len = sizeof descr;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);

    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"SECP256R1\",\"label\":\"k\",\"mode\":\"ECDH,ExDSA\","
        "\"descr\":\"AQID\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The 65-byte label every label-policy guard below uses (65 > 64). */
#define LABEL65 "01234567890123456789012345678901234567890123456789012345678901234"
#define LABEL64 "0123456789012345678901234567890123456789012345678901234567890123"

/* Label boundary (REQ-KEY-005 rev 3): firmware 1.3.x allows 1..64 printable
 * bytes (OAS 1.3.1 11397-11404). A 65-byte label → EHEM_ERR_ARG with NO
 * transport call and http_status 0; a 64-byte label is accepted client-side
 * and reaches the device (proven by the body below).
 * verifies: REQ-KEY-005 */
static void test_create_label_too_long(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);

    ehem_ctx *ctx = logged_in_ctx(fake);   /* lazy login: no traffic yet */
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = LABEL65;
    assert_int_equal(strlen(p.label), 65);
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "1..64"));
    p.label = "";                                   /* empty */
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 64-byte label is at the boundary and passes client validation → it reaches
 * the device (body carries the full 64-char label).
 * verifies: REQ-KEY-005 */
static void test_create_label_max_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "klmax");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = LABEL64;
    assert_int_equal(strlen(p.label), EHEM_KEY_LABEL_MAX);
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);

    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"ED25519\",\"label\":\"" LABEL64 "\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The public limits (REQ-KEY-005, REQ-KEY-002, REQ-KEY-008, decision D16).
 * verifies: REQ-KEY-005 */
static void test_limit_macros(void **state)
{
    (void)state;
    assert_int_equal(EHEM_KEY_LABEL_MAX, 64);
    assert_int_equal(EHEM_KEY_DESCR_MAX, 128);
    assert_int_equal(EHEM_KEY_SEARCH_PATTERN_MAX, 128);
    assert_int_equal(EHEM_KEY_PUBKEY_MAX, 2592);
}

/* DESCR boundary (REQ-KEY-005 rev 3): 129 raw bytes → EHEM_ERR_ARG, no
 * transport call; 128 bytes is accepted and reaches the device.
 * verifies: REQ-KEY-005 */
static void test_create_descr_too_long(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);

    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t descr[129];
    memset(descr, 0x41, sizeof descr);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "k";
    p.descr = descr;
    p.descr_len = sizeof descr;                 /* 129 > 128 */
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "128"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_create_descr_max_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kdmax");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t descr[128];
    char want[256];
    char b64[200];
    memset(descr, 0x41, sizeof descr);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "k";
    p.descr = descr;
    p.descr_len = sizeof descr;                 /* 128 == max */
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    /* login (challenge GET + token POST) + the create POST = 3 requests. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_not_equal(ehem_b64_std_encode(descr, sizeof descr, b64,
                                             sizeof b64), (size_t)-1);
    snprintf(want, sizeof want,
             "{\"type\":\"ED25519\",\"label\":\"k\",\"descr\":\"%s\"}", b64);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        want);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A non-printable byte in the label → EHEM_ERR_ARG with NO transport call. */
static void test_create_label_nonprintable(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "bad\tlabel";               /* tab is not printable */
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    p.label = "bad\x7f";                   /* DEL, just above 0x7E */
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    p.label = "caf\xc3\xa9";               /* UTF-8, bytes >= 0x80 */
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    p.label = "\x1f";                      /* just below 0x20 */
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Device 400 (unsupported type / invalid mode) → EHEM_ERR_ARG with payload and
 * http_status 400 (the SDK's own validation leaves it 0).
 * verifies: REQ-API-013 */
static void test_create_400_arg(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kc4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400,
        "{\"error\":\"unsupported type\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "NOPE";
    p.label = "k";
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_non_null(strstr(ehem_last_error(ctx)->device_payload, "unsupported type"));
    assert_non_null(strstr(ehem_last_error(ctx)->message, "rejected input"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Device 406 (keygen / RNG error, a flash write or repository read failure —
 * no longer "repo full", which is 409 on 1.3.1) → EHEM_ERR_DEVICE.
 * verifies: REQ-KEY-005, REQ-API-013 */
static void test_create_406_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kc6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406,
        "{\"error\":\"repo full\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "k";
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Device 409 — the user part of the storage is full (the last 8128 B are
 * reserved for system records, OAS 1.3.1 4784-4785), busy, not initialised —
 * → EHEM_ERR_STATE; 500 (out of memory, the key may be stored) →
 * EHEM_ERR_DEVICE; each with http_status.
 * verifies: REQ-KEY-005, REQ-API-013 */
static void test_create_409_full(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kc9");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "AES256";
    p.label = "k";
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "HTTP 409"));
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The 1.3.1 vocabulary passes through byte-exact (no allowlist): a mode
 * "ECDH_RAW" (the raw-ECDH flag, OAS 1.3.1 472-474) and the type "SHA1" (the
 * 20-byte OTP seed, OAS 4757-4758); "ECDH_RAW,ExDSA" and "HPKE" likewise.
 * verifies: REQ-KEY-005 */
static void test_create_raw_mode_and_sha1_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kcr");
    for (int i = 0; i < 4; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"kid\":\"" TEST_KID "\"}"), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    p.type = "SECP256R1";
    p.label = "raw";
    p.mode = "ECDH_RAW";
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"SECP256R1\",\"label\":\"raw\",\"mode\":\"ECDH_RAW\"}");
    p.type = "SHA1";
    p.label = "otp seed";
    p.mode = NULL;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"type\":\"SHA1\",\"label\":\"otp seed\"}");
    p.type = "SECP384R1";
    p.label = "raw sign";
    p.mode = "ECDH_RAW,ExDSA";
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
        "{\"type\":\"SECP384R1\",\"label\":\"raw sign\","
        "\"mode\":\"ECDH_RAW,ExDSA\"}");
    p.type = "CURVE25519";
    p.label = "hpke";
    p.mode = "HPKE";
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
        "{\"type\":\"CURVE25519\",\"label\":\"hpke\",\"mode\":\"HPKE\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The reserved descr prefix (REQ-KEY-005 rev 3; OAS 1.3.1 481-483): a descr
 * whose first 6 bytes are "EXTAID" → EHEM_ERR_ARG, http_status 0, no
 * transport call — exactly "EXTAID" and "EXTAID" + a 32-byte pid; a 5-byte
 * "EXTAI" and "xEXTAID" are ordinary and reach the device byte-exact.
 * verifies: REQ-KEY-005 */
static void test_create_extaid_reserved(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t pairing[38];
    memcpy(pairing, "EXTAID", 6);
    memset(pairing + 6, 0x5A, 32);
    ehem_key_create_params p = {0};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    p.type = "ED25519";
    p.label = "k";

    p.descr = (const uint8_t *)"EXTAID";
    p.descr_len = 6;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "EXTAID"));
    p.descr = pairing;
    p.descr_len = sizeof pairing;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    push_login(fake, "kcx");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    p.descr = (const uint8_t *)"EXTAI";
    p.descr_len = 5;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"ED25519\",\"label\":\"k\",\"descr\":\"RVhUQUk=\"}");
    p.descr = (const uint8_t *)"xEXTAID";
    p.descr_len = 7;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"type\":\"ED25519\",\"label\":\"k\",\"descr\":\"eEVYVEFJRA==\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 200 reply missing kid → EHEM_ERR_PROTOCOL. */
static void test_create_missing_kid(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kcm");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"ok\":1}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "k";
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_PROTOCOL);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "kid"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_create_arg_guards(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_key_create_params p = {0};
    p.type = "ED25519";
    p.label = "k";
    char kid[EHEM_KID_HEX_SIZE] = {0};

    assert_int_equal(ehem_key_create(NULL, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_create(ctx, NULL, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_create(ctx, &p, NULL, NULL), EHEM_ERR_ARG);
    p.type = NULL;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    p.type = "ED25519"; p.label = NULL;
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* delete                                                                     */
/* -------------------------------------------------------------------------- */

/* Empty-200 → EHEM_OK; sends DELETE + kid path, no body, with a bearer;
 * scope keymgmt:del. */
static void test_delete_empty_200_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kd");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_OK);

    const fake_captured_request *del = fake_transport_request(fake, 2);
    assert_int_equal(del->method, EHEM_HTTP_DELETE);
    assert_string_equal(del->path, "/api/keymgmt/delete/" TEST_KID);
    assert_null(del->body);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:del");

    /* last-error left clean on success. */
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A non-empty 200 body is tolerated as success too. */
static void test_delete_200_with_body_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kdb");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"status\":\"ok\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_OK);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Malformed kids → EHEM_ERR_ARG with NO transport call. */
static void test_delete_malformed_kid(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_key_delete(ctx, "xyz"), EHEM_ERR_ARG);            /* too short */
    assert_int_equal(ehem_key_delete(ctx, TEST_KID "0"), EHEM_ERR_ARG);    /* 33 chars */
    assert_int_equal(ehem_key_delete(ctx,
        "09bd0958e1499ecfd51ea62a3f49a84g"), EHEM_ERR_ARG);                /* non-hex 'g' */
    assert_int_equal(ehem_key_delete(ctx, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One delete answered `status` (empty body, as 1.3.1 sends errors): the rc,
 * the http_status and the message class of the device table. */
static void delete_status_case(long status, ehem_rc expect, const char *cls)
{
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kd");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), expect);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_non_null(strstr(ehem_last_error(ctx)->message, cls));
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* no retry */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 1.3.1 delete statuses (OAS 4707-4720): 404 (no record with this kid) →
 * NOT_FOUND; 406 (a storage failure) → DEVICE — no longer "not found";
 * 409 (FLS / not initialised / busy / repository not ready) → STATE.
 * verifies: REQ-KEY-004, REQ-API-013 */
static void test_delete_404_406_409(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    delete_status_case(404, EHEM_ERR_NOT_FOUND, "HTTP 404 (not found)");
    delete_status_case(406, EHEM_ERR_DEVICE, "HTTP 406 (operation failed)");
    delete_status_case(409, EHEM_ERR_STATE, "HTTP 409 (device state");
}

/* 401 per REQ-AUTH-003: one re-login and one retry on a fresh connection,
 * then EHEM_ERR_AUTH_FAILED with http_status 401.
 * verifies: REQ-KEY-004 */
static void test_delete_401_after_retry(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kd1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    push_login(fake, "kd1b");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal(fake_transport_request(fake, 5)->method, EHEM_HTTP_DELETE);
    assert_true(fake_transport_request(fake, 5)->fresh_connection);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 403 (wrong scope) → EHEM_ERR_SCOPE_DENIED (REQ-AUTH-003).
 * verifies: REQ-KEY-004 */
static void test_delete_403_scope(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kd3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
        "{\"error\":\"forbidden\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'keymgmt:del'"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Success is a 2xx of the delete route's OWN reply (STEP-M14-195): the
 * device's empty 200 and an empty 204 from the route are EHEM_OK with a clean
 * detail and the DELETE sent as request 2; a 200 the bearer acquisition met
 * without a token — the token POST's {"ok":1}, or an empty challenge GET — is
 * the login's EHEM_ERR_PROTOCOL / 200 and the DELETE is never sent (the 1.x
 * reading of any PROTOCOL / http_status 200 as success reported it deleted).
 * verifies: REQ-KEY-004 */
static void test_delete_success_is_route_2xx(void **state)
{
    static const long ok_status[] = { 200, 204 };
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    /* the route's empty 200 / 204 */
    for (i = 0; i < sizeof ok_status / sizeof ok_status[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "kd2");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      ok_status[i], NULL), 0);
        ehem_ctx *ctx = logged_in_ctx(fake);
        assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_OK);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_int_equal(ehem_last_error(ctx)->message[0], '\0');
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_int_equal(fake_transport_request(fake, 2)->method,
                         EHEM_HTTP_DELETE);
        assert_string_equal(fake_transport_request(fake, 2)->path,
                            "/api/keymgmt/delete/" TEST_KID);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* the token POST answers 200 without a token */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "no 'token'"));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    for (i = 0; i < 2; i++) {
        assert_int_not_equal(fake_transport_request(fake, i)->method,
                             EHEM_HTTP_DELETE);
        assert_string_equal(fake_transport_request(fake, i)->path,
                            "/api/auth/token");
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* the challenge GET answers an empty 200 */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_delete(ctx, TEST_KID), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_null(strstr(ehem_last_error(ctx)->message, "keymgmt/delete"));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* update (REQ-KEY-007)                                                       */
/* -------------------------------------------------------------------------- */

/* Label-only update (label + EHEM_KEY_DESCR_KEEP): body is exactly
 * {kid,label} — no descr member, so the device keeps the stored descr
 * (firmware 1.3.x, OAS 1.3.1 4891-4896); empty 200 == success; scope is
 * keymgmt:upd.
 * verifies: REQ-KEY-007 */
static void test_update_label_only(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ku");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "new name",
                                     EHEM_KEY_DESCR_KEEP, NULL, 0),
                     EHEM_OK);

    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/keymgmt/update");
    assert_string_equal((const char *)post->body,
        "{\"kid\":\"" TEST_KID "\",\"label\":\"new name\"}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:upd");
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);   /* left clean */
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Label + EHEM_KEY_DESCR_SET: descr rides as std base64 after the label; a
 * 200 WITH a body is tolerated as success too.
 * verifies: REQ-KEY-007 */
static void test_update_label_and_descr(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kud");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"status\":\"ok\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "k", EHEM_KEY_DESCR_SET,
                                     descr, sizeof descr),
                     EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" TEST_KID "\",\"label\":\"k\",\"descr\":\"AQID\"}");
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Descr-only update (label NULL + EHEM_KEY_DESCR_SET): body {kid,descr} with
 * NO label member — the device keeps the stored label (firmware 1.3.x; a
 * 1.2.2 400).
 * verifies: REQ-KEY-007 */
static void test_update_descr_only(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kuo");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    assert_int_equal(ehem_key_update(ctx, TEST_KID, NULL, EHEM_KEY_DESCR_SET,
                                     descr, sizeof descr),
                     EHEM_OK);
    const char *body = (const char *)fake_transport_request(fake, 2)->body;
    assert_string_equal(body, "{\"kid\":\"" TEST_KID "\",\"descr\":\"AQID\"}");
    assert_null(strstr(body, "label"));
    assert_token_scope(fake, 1, "keymgmt:upd");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* EHEM_KEY_DESCR_REMOVE sends "descr":"" — alone ({kid,descr:""}, the label
 * kept) and after a new label ({kid,label,descr:""}).
 * verifies: REQ-KEY-007 */
static void test_update_descr_remove(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kur");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, NULL,
                                     EHEM_KEY_DESCR_REMOVE, NULL, 0),
                     EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" TEST_KID "\",\"descr\":\"\"}");
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "renamed",
                                     EHEM_KEY_DESCR_REMOVE, NULL, 0),
                     EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"kid\":\"" TEST_KID "\",\"label\":\"renamed\",\"descr\":\"\"}");
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* label NULL + EHEM_KEY_DESCR_KEEP changes nothing (the device would answer
 * 400, OAS 1.3.1 4894) → EHEM_ERR_ARG, http_status 0, its own detail, ZERO
 * requests — no login either.
 * verifies: REQ-KEY-007 */
static void test_update_nothing_arg(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_key_update(ctx, TEST_KID, NULL, EHEM_KEY_DESCR_KEEP,
                                     NULL, 0),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "keymgmt/update: nothing to change"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One update answered `status` (`payload` as the body): the rc, the
 * http_status, the message class of the device table, one request after the
 * login (no retry). */
static void update_status_case(long status, const char *payload,
                               ehem_rc expect, const char *cls)
{
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kus");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status,
                                                  payload), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "n", EHEM_KEY_DESCR_KEEP,
                                     NULL, 0),
                     expect);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_non_null(strstr(ehem_last_error(ctx)->message, cls));
    if (payload != NULL) {
        assert_non_null(ehem_last_error(ctx)->device_payload);
        assert_non_null(strstr(ehem_last_error(ctx)->device_payload, payload));
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 404 (no record with this kid, 1.3.1 — OAS 4977-4980) → EHEM_ERR_NOT_FOUND;
 * 406 (a storage failure, OAS 4981-4988) → EHEM_ERR_DEVICE — no longer
 * remapped to NOT_FOUND.
 * verifies: REQ-KEY-007, REQ-API-013 */
static void test_update_404_not_found_406_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    update_status_case(404, NULL, EHEM_ERR_NOT_FOUND, "HTTP 404 (not found)");
    update_status_case(406, "{\"error\":\"flash write\"}", EHEM_ERR_DEVICE,
                       "HTTP 406 (operation failed)");
}

/* 409 → EHEM_ERR_STATE, http_status 409, nothing retried: the GENERIC_DER
 * system record (read-only even for a label-only update, OAS 4906-4909) and
 * a descr change on an EXTAID pairing record (SET and REMOVE, OAS
 * 4911-4915) — the SDK does not pre-check either; the device decides.
 * verifies: REQ-KEY-007, REQ-API-013 */
static void test_update_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ku9");
    for (int i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL),
                         0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    /* a system record renamed */
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "tls key",
                                     EHEM_KEY_DESCR_KEEP, NULL, 0),
                     EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "HTTP 409 (device state"));
    /* a pairing record's descr: replaced, then removed */
    assert_int_equal(ehem_key_update(ctx, TEST_KID, NULL, EHEM_KEY_DESCR_SET,
                                     descr, sizeof descr),
                     EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, NULL,
                                     EHEM_KEY_DESCR_REMOVE, NULL, 0),
                     EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/keymgmt/update"));
    /* the login exchange + one request per call (no retry, no extra get) */
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 400 → EHEM_ERR_ARG with http_status 400 (the device's validation, told
 * apart from the SDK's http_status 0); 403 → EHEM_ERR_SCOPE_DENIED naming the
 * declared scope (REQ-AUTH-003).
 * verifies: REQ-KEY-007, REQ-API-013 */
static void test_update_400_arg_403_scope(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    update_status_case(400, NULL, EHEM_ERR_ARG, "HTTP 400 (rejected input)");
    update_status_case(403, NULL, EHEM_ERR_SCOPE_DENIED,
                       "declared scope 'keymgmt:upd'");
}

/* Success is an empty 2xx of the update route's OWN reply (the REQ-KEY-007
 * statement): an empty 204 from the route is EHEM_OK with a clean detail,
 * while a token-less 200 from the bearer acquisition is the login's
 * EHEM_ERR_PROTOCOL — never read as an update that succeeded (the update
 * request is not sent at all).
 * verifies: REQ-KEY-007 */
static void test_update_success_is_route_2xx(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    /* an empty 204 from the route */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ku2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 204, NULL), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "n", EHEM_KEY_DESCR_KEEP,
                                     NULL, 0),
                     EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal(ehem_last_error(ctx)->message[0], '\0');
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/update");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* the token POST answers 200 without a token */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, "n", EHEM_KEY_DESCR_KEEP,
                                     NULL, 0),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_null(strstr(ehem_last_error(ctx)->message, "keymgmt/update"));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_not_equal(fake_transport_request(fake, 1)->path,
                            "/api/keymgmt/update");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Pre-validation → EHEM_ERR_ARG with http_status 0 and NO transport call:
 * NULL ctx / kid, a malformed kid, the descr_op / descr combinations (KEEP or
 * REMOVE with a descr or a length, SET with a NULL / empty descr, an op
 * outside the enum), the REQ-KEY-005 label / descr policy (65-byte, empty and
 * non-printable label, 129-byte descr, the reserved EXTAID prefix — also with
 * a NULL label). The bounds reach the device byte-exact: a 64-byte label and
 * a 128-byte SET.
 * verifies: REQ-KEY-005, REQ-KEY-007 */
static void test_update_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t big[129];
    const uint8_t one[] = {0x01};
    char b64[200];
    char expect[512];
    size_t w;

    memset(big, 0x41, sizeof big);
    assert_int_equal(ehem_key_update(NULL, TEST_KID, "l", EHEM_KEY_DESCR_KEEP,
                                     NULL, 0), EHEM_ERR_ARG);

#define UPDATE_ARG(kid_, label_, op_, d_, n_, what_)                          \
    do {                                                                      \
        assert_int_equal(ehem_key_update(ctx, (kid_), (label_), (op_), (d_),  \
                                         (n_)), EHEM_ERR_ARG);                \
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);               \
        assert_non_null(strstr(ehem_last_error(ctx)->message,                 \
                               "keymgmt/update"));                            \
        assert_non_null(strstr(ehem_last_error(ctx)->message, (what_)));      \
    } while (0)

    UPDATE_ARG(NULL, "l", EHEM_KEY_DESCR_KEEP, NULL, 0, "32 hex");
    UPDATE_ARG("xyz", "l", EHEM_KEY_DESCR_KEEP, NULL, 0, "32 hex");
    UPDATE_ARG(TEST_KID "0", "l", EHEM_KEY_DESCR_KEEP, NULL, 0, "32 hex");
    /* the op / descr combinations */
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_KEEP, one, 1, "NULL / 0");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_KEEP, NULL, 1, "NULL / 0");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_KEEP, one, 0, "NULL / 0");
    UPDATE_ARG(TEST_KID, NULL, EHEM_KEY_DESCR_REMOVE, one, 1, "NULL / 0");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_REMOVE, NULL, 3, "NULL / 0");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_SET, NULL, 0, "1..128");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_SET, NULL, 3, "1..128");
    UPDATE_ARG(TEST_KID, NULL, EHEM_KEY_DESCR_SET, one, 0, "1..128");
    UPDATE_ARG(TEST_KID, "l", (ehem_key_descr_op)3, NULL, 0, "descr_op");
    UPDATE_ARG(TEST_KID, "l", (ehem_key_descr_op)-1, NULL, 0, "descr_op");
    UPDATE_ARG(TEST_KID, NULL, (ehem_key_descr_op)7, NULL, 0, "descr_op");
    /* the shared label / descr policy */
    UPDATE_ARG(TEST_KID, LABEL65, EHEM_KEY_DESCR_KEEP, NULL, 0,
               "label must be");
    UPDATE_ARG(TEST_KID, "", EHEM_KEY_DESCR_REMOVE, NULL, 0, "label must be");
    UPDATE_ARG(TEST_KID, "tab\there", EHEM_KEY_DESCR_KEEP, NULL, 0,
               "label must be");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_SET, big, sizeof big,
               "at most 128");
    UPDATE_ARG(TEST_KID, "l", EHEM_KEY_DESCR_SET,
               (const uint8_t *)"EXTAID-x", 8, "EXTAID");
    UPDATE_ARG(TEST_KID, NULL, EHEM_KEY_DESCR_SET,
               (const uint8_t *)"EXTAID", 6, "EXTAID");
#undef UPDATE_ARG
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* The 64-byte label (KEEP) and the 128-byte SET pass, byte-exact. */
    push_login(fake, "kug");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(ehem_key_update(ctx, TEST_KID, LABEL64,
                                     EHEM_KEY_DESCR_KEEP, NULL, 0),
                     EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" TEST_KID "\",\"label\":\"" LABEL64 "\"}");
    assert_int_equal(ehem_key_update(ctx, TEST_KID, LABEL64,
                                     EHEM_KEY_DESCR_SET, big, 128),
                     EHEM_OK);
    w = ehem_b64_std_encode(big, 128, b64, sizeof b64);
    assert_int_equal((int)w, 172);
    snprintf(expect, sizeof expect,
             "{\"kid\":\"" TEST_KID "\",\"label\":\"" LABEL64 "\","
             "\"descr\":\"%s\"}", b64);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        expect);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* import (REQ-KEY-008)                                                       */
/* -------------------------------------------------------------------------- */

/* Minimal import: type+label+pubkey → body carries pubkey as std base64;
 * response {"kid"} lands in kid_out; scope is keymgmt:imp. */
static void test_import_minimal(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ki");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[] = {0x01, 0x02, 0x03};
    ehem_key_import_params p = {0};
    p.type = "CURVE25519";
    p.label = "peer";
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_OK);
    assert_string_equal(kid, TEST_KID);

    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/keymgmt/import");
    assert_string_equal((const char *)post->body,
        "{\"type\":\"CURVE25519\",\"label\":\"peer\",\"pubkey\":\"AQID\"}");
    assert_token_scope(fake, 1, "keymgmt:imp");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Full import body: mode and descr appended in order. */
static void test_import_full_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kif");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[]   = {0x01, 0x02, 0x03};
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    ehem_key_import_params p = {0};
    p.type = "SECP256R1";
    p.label = "peer p256";
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.mode = "ECDH,ExDSA";
    p.descr = descr;
    p.descr_len = sizeof descr;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"SECP256R1\",\"label\":\"peer p256\",\"pubkey\":\"AQID\","
        "\"mode\":\"ECDH,ExDSA\",\"descr\":\"AQID\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 — the key is already stored (the same KID: the same public key bytes;
 * OAS 1.3.1 5114-5118, firmware 1.2.2 answered 406) → EHEM_ERR_STATE with
 * http_status 409.
 * verifies: REQ-KEY-008, REQ-API-013 */
static void test_import_409_duplicate(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ki9");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[] = {0x01};
    ehem_key_import_params p = {0};
    p.type = "ED25519";
    p.label = "dup";
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "HTTP 409"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The rest of the import status table: 400 (a wrong length, a key the
 * public-key check rejects, a refused mode) → EHEM_ERR_ARG; 406 (a flash
 * write / repository read failure — no longer "dedup") → EHEM_ERR_DEVICE; 500
 * (out of memory) → EHEM_ERR_DEVICE; each with http_status, one request each.
 * verifies: REQ-KEY-008, REQ-API-013 */
static void test_import_status_table(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kis");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406,
        "{\"error\":\"flash write\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[32] = {0};
    ehem_key_import_params p = {0};
    p.type = "CURVE25519";
    p.label = "u0";
    p.pubkey = pub;                              /* u = 0: the device's 400 */
    p.pubkey_len = sizeof pub;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "rejected input"));
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    assert_non_null(strstr(ehem_last_error(ctx)->device_payload, "flash write"));
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The pubkey ceiling (REQ-KEY-008 rev 5; OAS 1.3.1 5091-5092): 2593 bytes →
 * EHEM_ERR_ARG with zero transport calls; 2592 bytes (an ML-DSA-87 public
 * key) is sent, its base64 in the body.
 * verifies: REQ-KEY-008 */
static void test_import_pubkey_cap(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    static uint8_t pub[EHEM_KEY_PUBKEY_MAX + 1];
    static char b64[3600];
    static char want[3700];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_import_params p = {0};

    memset(pub, 0x3C, sizeof pub);
    p.type = "MLDSA87";
    p.label = "pq";
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;                   /* 2593 */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "2592"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    push_login(fake, "kip2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    p.pubkey_len = EHEM_KEY_PUBKEY_MAX;          /* 2592 */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_OK);
    assert_int_not_equal(ehem_b64_std_encode(pub, EHEM_KEY_PUBKEY_MAX, b64,
                                             sizeof b64), (size_t)-1);
    snprintf(want, sizeof want,
             "{\"type\":\"MLDSA87\",\"label\":\"pq\",\"pubkey\":\"%s\"}", b64);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        want);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Pre-validation → EHEM_ERR_ARG with NO transport call (NULL / empty type,
 * label or pubkey; the REQ-KEY-005 label / descr policy incl. EXTAID); a
 * kid-less 200 is EHEM_ERR_PROTOCOL.
 * verifies: REQ-KEY-008, REQ-KEY-005 */
static void test_import_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[] = {0x01};
    uint8_t big[129] = {0};
    char kid[EHEM_KID_HEX_SIZE];
    ehem_key_import_params p = {0};

    assert_int_equal(ehem_key_import(ctx, NULL, kid), EHEM_ERR_ARG);
    p.type = NULL; p.label = "l"; p.pubkey = pub; p.pubkey_len = 1;
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.type = "";                                             /* empty type */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.type = "ED25519"; p.label = NULL;
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.label = "";                                            /* empty label */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.label = LABEL65;                                       /* 65 */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.label = "l"; p.pubkey = NULL;
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.pubkey = pub; p.pubkey_len = 0;
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.pubkey_len = 1; p.descr = big; p.descr_len = sizeof big;  /* 129 */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    p.descr = (const uint8_t *)"EXTAID"; p.descr_len = 6;      /* reserved */
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* Missing kid in an otherwise-good 200 → PROTOCOL. */
    push_login(fake, "kip");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"), 0);
    p.descr = NULL; p.descr_len = 0;
    assert_int_equal(ehem_key_import(ctx, &p, kid), EHEM_ERR_PROTOCOL);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Leave a device 409 in the context's last-error detail: one create the fake
 * device answers 409 (the cached token — no login exchange). */
static void leave_stale_409(ehem_transport *fake, ehem_ctx *ctx)
{
    ehem_key_create_params p = {0};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    p.type = "AES256";
    p.label = "k";
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_key_create(ctx, &p, kid, NULL), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
}

/* Assert the refusal just returned replaced the stale 409: http_status 0, a
 * message naming `what`, no "HTTP 409". */
static void assert_fresh_arg_detail(ehem_ctx *ctx, const char *what)
{
    const ehem_error *e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 0);
    assert_null(e->device_payload);
    assert_non_null(strstr(e->message, what));
    assert_null(strstr(e->message, "HTTP 409"));
}

/* A pre-check refusal of create / import / search / search_all with a non-NULL
 * ctx clears the previous call's detail first: after a device 409, a NULL
 * argument, an empty import type or a NULL out is EHEM_ERR_ARG with
 * http_status 0 and its own message (the headers' "no network I/O,
 * http_status 0"), never the stale 409; nothing is sent.
 * verifies: REQ-KEY-005, REQ-KEY-008, REQ-KEY-002 */
static void test_arg_refusal_clears_detail(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kcl");
    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[] = {0x01};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_create_params cp = {0};
    ehem_key_import_params ip = {0};
    ehem_key_search_params sp = {0};
    ehem_key_page *page = NULL;

    /* import: an empty type, then NULL params. */
    ip.type = ""; ip.label = "l"; ip.pubkey = pub; ip.pubkey_len = 1;
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_import(ctx, &ip, kid), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/import");
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_import(ctx, NULL, kid), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/import");

    /* create: a NULL label, then a NULL kid_out. */
    cp.type = "AES256"; cp.label = NULL;
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_create(ctx, &cp, kid, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/create");
    cp.label = "k";
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_create(ctx, &cp, NULL, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/create");

    /* search / search_all: a NULL out. */
    sp.pattern = (const uint8_t *)"k"; sp.pattern_len = 1;
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/search");
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_search_all(ctx, &sp, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/search");
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_search_all(ctx, NULL, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_fresh_arg_detail(ctx, "keymgmt/search");

    /* The login exchange (2) and the seven 409 creates; no refusal sent. */
    assert_int_equal((int)fake_transport_request_count(fake), 2 + 7);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Error-detail hygiene of ehem_key_update (REQ-API-004): with a non-NULL ctx
 * every EHEM_ERR_ARG refusal clears the previous call's detail first — after
 * a device 409, each refusal reads http_status 0, no payload, its own
 * "keymgmt/update" message, never the stale "HTTP 409"; nothing is sent.
 * verifies: REQ-KEY-007, REQ-API-004 */
static void test_update_arg_refusal_clears_detail(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kuc");
    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t one[] = {0x01};
    int n = 0;

#define UPDATE_FRESH(kid_, label_, op_, d_, n_)                               \
    do {                                                                      \
        leave_stale_409(fake, ctx);                                           \
        assert_int_equal(ehem_key_update(ctx, (kid_), (label_), (op_), (d_),  \
                                         (n_)), EHEM_ERR_ARG);                \
        assert_fresh_arg_detail(ctx, "keymgmt/update");                       \
        n++;                                                                  \
    } while (0)

    UPDATE_FRESH(NULL, "l", EHEM_KEY_DESCR_KEEP, NULL, 0);          /* kid */
    UPDATE_FRESH("xyz", "l", EHEM_KEY_DESCR_KEEP, NULL, 0);
    UPDATE_FRESH(TEST_KID, NULL, EHEM_KEY_DESCR_KEEP, NULL, 0);     /* nothing */
    UPDATE_FRESH(TEST_KID, "l", (ehem_key_descr_op)3, NULL, 0);     /* op */
    UPDATE_FRESH(TEST_KID, "l", EHEM_KEY_DESCR_KEEP, one, 1);
    UPDATE_FRESH(TEST_KID, "l", EHEM_KEY_DESCR_REMOVE, one, 1);
    UPDATE_FRESH(TEST_KID, "l", EHEM_KEY_DESCR_SET, NULL, 0);
    UPDATE_FRESH(TEST_KID, LABEL65, EHEM_KEY_DESCR_KEEP, NULL, 0);  /* label */
    UPDATE_FRESH(TEST_KID, NULL, EHEM_KEY_DESCR_SET,
                 (const uint8_t *)"EXTAID", 6);                     /* descr */
#undef UPDATE_FRESH

    /* The login exchange (2) and the 409 creates; no update sent. */
    assert_int_equal((int)fake_transport_request_count(fake), 2 + n);
    for (int i = 0; i < 2 + n; i++) {
        assert_string_not_equal(fake_transport_request(fake, (size_t)i)->path,
                                "/api/keymgmt/update");
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* derive (REQ-KEY-009)                                                       */
/* -------------------------------------------------------------------------- */

#define PEER_KID "aabbccddeeff00112233445566778899"

/* Zeroed derive params with the three required fields; the peer, mode,
 * descr and salt are left for the test. */
static ehem_key_derive_params derive_params(const char *type)
{
    ehem_key_derive_params p;
    memset(&p, 0, sizeof p);
    p.kid = PEER_KID;
    p.label = "d";
    p.type = type;
    return p;
}

/* ext_kid peer: body carries {kid,label,type,ext_kid}; response kid lands in
 * kid_out; scope is keymgmt:gen (shared with create).
 * verifies: REQ-KEY-009 */
static void test_derive_ext_kid_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kv");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("SHA2-256");
    p.label = "derived";
    p.ext_kid = TEST_KID;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal(kid, TEST_KID);

    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/keymgmt/derive");
    assert_string_equal((const char *)post->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"derived\","
        "\"type\":\"SHA2-256\",\"ext_kid\":\"" TEST_KID "\"}");
    assert_token_scope(fake, 1, "keymgmt:gen");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* pubkey peer + mode + descr: pubkey and descr ride as std base64, in order.
 * verifies: REQ-KEY-009 */
static void test_derive_pubkey_full_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kvf");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[]   = {0x01, 0x02, 0x03};
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("SECP256R1");
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.mode = "ECDH,ExDSA";
    p.descr = descr;
    p.descr_len = sizeof descr;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"SECP256R1\","
        "\"pubkey\":\"AQID\",\"mode\":\"ECDH,ExDSA\",\"descr\":\"AQID\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* No peer (firmware 1.3.x's HMAC SHA2 parent, OAS 1.3.1 5150-5152): the
 * body carries NO ext_kid and NO pubkey member — exactly {kid,label,type} —
 * and the reply's kid is parsed.
 * verifies: REQ-KEY-009 */
static void test_derive_hmac_parent_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kvh");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\",\"created\":1794824000,"
        "\"type\":\"SHA2-256\",\"label\":\"d\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("SHA2-256");
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal(kid, TEST_KID);

    const char *body = (const char *)fake_transport_request(fake, 2)->body;
    assert_string_equal(body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"SHA2-256\"}");
    assert_null(strstr(body, "ext_kid"));
    assert_null(strstr(body, "pubkey"));
    assert_token_scope(fake, 1, "keymgmt:gen");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* hkdf_salt rides as std base64, last: with a pubkey peer, mode and descr
 * (the OAS example salt "salt" = "c2FsdA==", OAS 1.3.1 5207) and with the
 * HMAC parent (no peer).
 * verifies: REQ-KEY-009 */
static void test_derive_salt_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kvs");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[]   = {0x01, 0x02, 0x03};
    const uint8_t descr[] = {0x01, 0x02, 0x03};
    const uint8_t salt[]  = {'s', 'a', 'l', 't'};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("AES256");
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.mode = "ECDH";
    p.descr = descr;
    p.descr_len = sizeof descr;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"AES256\","
        "\"pubkey\":\"AQID\",\"mode\":\"ECDH\",\"descr\":\"AQID\","
        "\"hkdf_salt\":\"c2FsdA==\"}");

    /* The HMAC parent with a salt — the key hierarchy of OAS 5150-5152. */
    p = derive_params("SHA2-256");
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"SHA2-256\","
        "\"hkdf_salt\":\"c2FsdA==\"}");
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 — the derived key is already stored (deriving the same key twice gives
 * the same KID, OAS 1.3.1 5170-5171, 5273-5277; firmware 1.2.2 answered
 * 406) → EHEM_ERR_STATE with http_status 409, one request.
 * verifies: REQ-KEY-009, REQ-API-013 */
static void test_derive_409_duplicate(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kv9");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[32] = {0x09};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("ED25519");
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "HTTP 409"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The rest of the derive status table: 400 (a malformed field; after the
 * IKM an ML-KEM / unknown target) → EHEM_ERR_ARG; 500 (the reply could not
 * be built — the key is stored) → EHEM_ERR_DEVICE; 403 (neither
 * keymgmt:derive nor keymgmt:gen) → EHEM_ERR_SCOPE_DENIED naming the
 * declared scope; each with http_status, one request each.
 * verifies: REQ-KEY-009, REQ-API-013 */
static void test_derive_status_table(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kvt");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[32] = {0x09};
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p = derive_params("MLKEM768");
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "rejected input"));
    p.type = "AES256";
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'keymgmt:gen'"));
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 406 (the IKM failed — an unusable parent or peer — or an HKDF / storage
 * failure) stays EHEM_ERR_DEVICE with the payload.
 * verifies: REQ-KEY-009, REQ-API-013 */
static void test_derive_406_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kv6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406,
        "{\"error\":\"not ecdh capable\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    char kid[EHEM_KID_HEX_SIZE];
    ehem_key_derive_params p = derive_params("AES256");
    p.ext_kid = TEST_KID;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    assert_non_null(strstr(ehem_last_error(ctx)->device_payload,
                           "not ecdh capable"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Pre-validation → EHEM_ERR_ARG with NO transport call and http_status 0
 * (decision D8): NULL params / kid_out / kid / label / type; both peers; a
 * 68-byte pubkey, a NULL pubkey with a length, a given pubkey of length 0; a
 * 17-char, an empty or a non-printable type; a 65-byte label; a 129-byte or
 * EXTAID… descr; a given salt of length 0, a NULL salt with a length, a
 * 129-byte salt; a malformed kid / ext_kid. A refusal after a device 409
 * carries its own detail (http_status 0), not the stale 409.
 * verifies: REQ-KEY-009, REQ-KEY-005 */
static void test_derive_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t pub[] = {0x01};
    uint8_t big68[EHEM_ECDH_PUBKEY_MAX + 1] = {0};
    uint8_t big129[EHEM_HKDF_SALT_MAX + 1] = {0};
    char kid[EHEM_KID_HEX_SIZE];
    ehem_key_derive_params p;

#define DERIVE_ARG(expr_setup, what)                                          \
    do {                                                                      \
        p = derive_params("AES128");                                          \
        expr_setup;                                                           \
        assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_ARG);        \
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);               \
        assert_non_null(strstr(ehem_last_error(ctx)->message, what));         \
    } while (0)

    /* NULL arguments. */
    assert_int_equal(ehem_key_derive(NULL, NULL, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_derive(ctx, NULL, kid, NULL), EHEM_ERR_ARG);
    p = derive_params("AES128");
    assert_int_equal(ehem_key_derive(ctx, &p, NULL, NULL), EHEM_ERR_ARG);
    DERIVE_ARG(p.kid = NULL, "required");
    DERIVE_ARG(p.label = NULL, "required");
    DERIVE_ARG(p.type = NULL, "required");
    /* Both peers (a given ext_kid with a pubkey, or with a NULL pubkey that
     * has a length). */
    DERIVE_ARG((p.ext_kid = TEST_KID, p.pubkey = pub, p.pubkey_len = 1),
               "not both");
    DERIVE_ARG((p.ext_kid = TEST_KID, p.pubkey_len = 1), "not both");
    /* The pubkey: 68 bytes, NULL with a length, a given one of length 0. */
    DERIVE_ARG((p.pubkey = big68, p.pubkey_len = sizeof big68), "1..67");
    DERIVE_ARG(p.pubkey_len = 32, "1..67");
    DERIVE_ARG((p.pubkey = pub, p.pubkey_len = 0), "1..67");
    /* Malformed kids. */
    DERIVE_ARG((p.kid = "xyz", p.ext_kid = TEST_KID), "kid must be");
    DERIVE_ARG(p.kid = PEER_KID "0", "kid must be");
    DERIVE_ARG(p.ext_kid = "xyz", "ext_kid must be");
    DERIVE_ARG(p.ext_kid = "zzbbccddeeff00112233445566778899",
               "ext_kid must be");
    /* The type: 17 chars, empty, a TAB, 0x7F. */
    DERIVE_ARG(p.type = "01234567890123456", "type must be");
    DERIVE_ARG(p.type = "", "type must be");
    DERIVE_ARG(p.type = "AES\t128", "type must be");
    DERIVE_ARG(p.type = "AES128\x7f", "type must be");
    /* The REQ-KEY-005 label / descr policy: a 65-byte label, a 129-byte
     * descr, the reserved EXTAID prefix. */
    DERIVE_ARG(p.label = LABEL65, "label must be");
    DERIVE_ARG((p.descr = big129, p.descr_len = sizeof big129),
               "descr must be");
    DERIVE_ARG((p.descr = (const uint8_t *)"EXTAIDxyz", p.descr_len = 9),
               "EXTAID");
    /* The salt: a given one of length 0, NULL with a length, 129 bytes. */
    DERIVE_ARG((p.hkdf_salt = pub, p.hkdf_salt_len = 0), "hkdf_salt");
    DERIVE_ARG(p.hkdf_salt_len = 16, "hkdf_salt");
    DERIVE_ARG((p.hkdf_salt = big129, p.hkdf_salt_len = sizeof big129),
               "hkdf_salt");
#undef DERIVE_ARG
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* After a device 409, a refusal shows its own detail. */
    push_login(fake, "kva");
    leave_stale_409(fake, ctx);
    assert_int_equal(ehem_key_derive(ctx, NULL, kid, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/derive");
    leave_stale_409(fake, ctx);
    p = derive_params("AES128");
    p.hkdf_salt_len = 1;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_ARG);
    assert_fresh_arg_detail(ctx, "keymgmt/derive");
    /* The login exchange (2) and the two 409 creates; no derive sent. */
    assert_int_equal((int)fake_transport_request_count(fake), 2 + 2);

    /* Missing / malformed kid in an otherwise-good 200 → PROTOCOL. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"xyz\"}"), 0);
    p = derive_params("AES128");
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_ERR_PROTOCOL);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "32 hex"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The bounds that reach the device: neither peer (the HMAC parent), a
 * 67-byte pubkey (EHEM_ECDH_PUBKEY_MAX, a compressed P-521 point) and a
 * 128-byte salt (EHEM_HKDF_SALT_MAX) are sent, byte-exact; a 1-byte salt
 * too.
 * verifies: REQ-KEY-009 */
static void test_derive_bounds_sent(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kvb");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t pub67[EHEM_ECDH_PUBKEY_MAX];
    uint8_t salt128[EHEM_HKDF_SALT_MAX];
    const uint8_t salt1[] = {0xff};
    char pub_b64[96], salt_b64[180];
    char want[512];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_derive_params p;

    memset(pub67, 0x02, sizeof pub67);
    memset(salt128, 0xA5, sizeof salt128);
    assert_int_not_equal(ehem_b64_std_encode(pub67, sizeof pub67, pub_b64,
                                             sizeof pub_b64), (size_t)-1);
    assert_int_not_equal(ehem_b64_std_encode(salt128, sizeof salt128,
                                             salt_b64, sizeof salt_b64),
                         (size_t)-1);

    p = derive_params("SECP521R1");
    p.pubkey = pub67;
    p.pubkey_len = sizeof pub67;
    p.hkdf_salt = salt128;
    p.hkdf_salt_len = sizeof salt128;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"SECP521R1\","
             "\"pubkey\":\"%s\",\"hkdf_salt\":\"%s\"}", pub_b64, salt_b64);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        want);

    p = derive_params("SHA2-512");
    p.label = LABEL64;
    p.hkdf_salt = salt1;
    p.hkdf_salt_len = sizeof salt1;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"" LABEL64 "\","
        "\"type\":\"SHA2-512\",\"hkdf_salt\":\"/w==\"}");
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* create / derive: the returned record (record_out, return_pubkey)           */
/* -------------------------------------------------------------------------- */

/* A second reply kid, so two calls in one test are told apart. */
#define PEER_KID_REC "0123456789abcdef0123456789abcdef"

/* A 1.3.1 create / derive reply {kid, created, type, label[, descr], updated
 * [, pubkey]} into a heap string (the caller frees it). `pub` is a pubkey
 * member value verbatim (NULL = none); `descr` likewise. */
static char *record_reply(const char *kid, const char *type,
                          const char *descr, const char *pub)
{
    size_t cap = 256 + (pub != NULL ? strlen(pub) : 0) +
                 (descr != NULL ? strlen(descr) : 0);
    char *buf = malloc(cap);
    size_t off;

    assert_non_null(buf);
    off = (size_t)snprintf(buf, cap, "{");
    if (kid != NULL) {
        off += (size_t)snprintf(buf + off, cap - off, "\"kid\":\"%s\",", kid);
    }
    off += (size_t)snprintf(buf + off, cap - off,
                            "\"created\":1794823000,\"type\":\"%s\","
                            "\"label\":\"rec label\"", type);
    if (descr != NULL) {
        off += (size_t)snprintf(buf + off, cap - off, ",\"descr\":\"%s\"",
                                descr);
    }
    off += (size_t)snprintf(buf + off, cap - off, ",\"updated\":1794823005");
    if (pub != NULL) {
        off += (size_t)snprintf(buf + off, cap - off, ",\"pubkey\":\"%s\"",
                                pub);
    }
    assert_true(off + 2 <= cap);
    snprintf(buf + off, cap - off, "}");
    return buf;
}

static void push_record_reply(ehem_transport *fake, const char *kid,
                              const char *type, const char *descr,
                              const char *pub)
{
    char *r = record_reply(kid, type, descr, pub);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, r), 0);
    free(r);
}

/* create with return_pubkey 1 and a record_out: `"return_pubkey":true` is the
 * LAST body member (after mode and descr), and the 1.3.1 reply {kid, created,
 * type, label, descr, updated, pubkey} lands in kid_out and in every record
 * field (no der — create makes no certificate); with return_pubkey 0 the body
 * has no such member (REQ-KEY-005's body exactly) and a reply without a
 * pubkey gives a record without one. The record frees with
 * ehem_key_details_free (ASan / LSan).
 * verifies: REQ-KEY-012 */
static void test_create_record_reply(void **state)
{
    static const uint8_t descr[] = {0x01, 0x02, 0x03};
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kcr");
    char *pub = b64_key(32, 21);
    push_record_reply(fake, TEST_KID, "ATT,PKEY,ExDSA,ED25519", "AQID", pub);
    free(pub);
    push_record_reply(fake, PEER_KID_REC, "ATT,AES256", NULL, NULL);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_create_params p;
    memset(&p, 0, sizeof p);
    p.type = "ED25519";
    p.label = "sign key";
    p.mode = "ECDH";
    p.descr = descr;
    p.descr_len = sizeof descr;
    p.return_pubkey = 1;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_details *rec = NULL;
    assert_int_equal(ehem_key_create(ctx, &p, kid, &rec), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"type\":\"ED25519\",\"label\":\"sign key\",\"mode\":\"ECDH\","
        "\"descr\":\"AQID\",\"return_pubkey\":true}");
    assert_token_scope(fake, 1, "keymgmt:gen");
    assert_non_null(rec);
    assert_string_equal(rec->type, "ATT,PKEY,ExDSA,ED25519");
    assert_string_equal(rec->label, "rec label");
    assert_int_equal((int)rec->created, 1794823000);
    assert_int_equal((int)rec->updated, 1794823005);
    assert_int_equal((int)rec->descr_len, 3);
    assert_memory_equal(rec->descr, descr, 3);
    assert_key_bytes(rec->pubkey, rec->pubkey_len, 32, 21);
    assert_null(rec->der);
    assert_int_equal((int)rec->der_len, 0);
    ehem_key_details_free(rec);
    rec = NULL;

    /* return_pubkey 0 with a record_out: no member, a record without pubkey. */
    memset(&p, 0, sizeof p);
    p.type = "AES256";
    p.label = "k";
    assert_int_equal(ehem_key_create(ctx, &p, kid, &rec), EHEM_OK);
    assert_string_equal(kid, PEER_KID_REC);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        "{\"type\":\"AES256\",\"label\":\"k\"}");
    assert_non_null(rec);
    assert_string_equal(rec->type, "ATT,AES256");
    assert_null(rec->pubkey);
    assert_int_equal((int)rec->pubkey_len, 0);
    assert_null(rec->descr);
    ehem_key_details_free(rec);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* derive with return_pubkey 1 and a record_out: `"return_pubkey":true` last,
 * after hkdf_salt; a CURVE25519 target's record (type without ATT) with its
 * 32-byte pubkey; return_pubkey 0 → no member, and a SHA2-256 target's record
 * has the bare type "SHA2-256" and no pubkey.
 * verifies: REQ-KEY-012 */
static void test_derive_record_reply(void **state)
{
    static const uint8_t peer[]  = {0x01, 0x02, 0x03};
    static const uint8_t salt[]  = {'s', 'a', 'l', 't'};
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kdr");
    char *pub = b64_key(32, 22);
    push_record_reply(fake, TEST_KID, "PKEY,ECDH,CURVE25519", NULL, pub);
    free(pub);
    push_record_reply(fake, PEER_KID_REC, "SHA2-256", "AQID", NULL);

    ehem_ctx *ctx = logged_in_ctx(fake);
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_details *rec = NULL;
    ehem_key_derive_params p = derive_params("CURVE25519");
    p.pubkey = peer;
    p.pubkey_len = sizeof peer;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    p.return_pubkey = 1;
    assert_int_equal(ehem_key_derive(ctx, &p, kid, &rec), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"CURVE25519\","
        "\"pubkey\":\"AQID\",\"hkdf_salt\":\"c2FsdA==\","
        "\"return_pubkey\":true}");
    assert_token_scope(fake, 1, "keymgmt:gen");
    assert_non_null(rec);
    assert_string_equal(rec->type, "PKEY,ECDH,CURVE25519");
    assert_string_equal(rec->label, "rec label");
    assert_int_equal((int)rec->created, 1794823000);
    assert_int_equal((int)rec->updated, 1794823005);
    assert_key_bytes(rec->pubkey, rec->pubkey_len, 32, 22);
    assert_null(rec->descr);
    ehem_key_details_free(rec);
    rec = NULL;

    p = derive_params("SHA2-256");          /* the HMAC parent, no peer */
    assert_int_equal(ehem_key_derive(ctx, &p, kid, &rec), EHEM_OK);
    assert_string_equal(kid, PEER_KID_REC);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"kid\":\"" PEER_KID "\",\"label\":\"d\",\"type\":\"SHA2-256\"}");
    assert_non_null(rec);
    assert_string_equal(rec->type, "SHA2-256");
    assert_null(rec->pubkey);
    assert_int_equal((int)rec->descr_len, 3);
    ehem_key_details_free(rec);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* create and derive in one shape, for the record cases they share. */
typedef ehem_rc (*new_key_call)(ehem_ctx *ctx, int return_pubkey,
                                char *kid_out, ehem_key_details **record_out);

static ehem_rc call_create(ehem_ctx *ctx, int return_pubkey, char *kid_out,
                           ehem_key_details **record_out)
{
    ehem_key_create_params p;
    memset(&p, 0, sizeof p);
    p.type = "ED25519";
    p.label = "k";
    p.return_pubkey = return_pubkey;
    return ehem_key_create(ctx, &p, kid_out, record_out);
}

static ehem_rc call_derive(ehem_ctx *ctx, int return_pubkey, char *kid_out,
                           ehem_key_details **record_out)
{
    ehem_key_derive_params p = derive_params("CURVE25519");
    p.ext_kid = TEST_KID;
    p.return_pubkey = return_pubkey;
    return ehem_key_derive(ctx, &p, kid_out, record_out);
}

/* A reply of the kid only (the device's flash read-back failed; the key is
 * stored) → EHEM_OK, kid_out set, *record_out NULL (a stale pointer the
 * caller left there is overwritten); a reply with a kid and record members
 * but no `type` reads the same. */
static void kid_only_case(new_key_call call)
{
    ehem_key_details sentinel;
    ehem_key_details *rec = &sentinel;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    memset(&sentinel, 0, sizeof sentinel);
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kko");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" TEST_KID "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"" PEER_KID_REC "\",\"created\":1,\"label\":\"x\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(call(ctx, 1, kid, &rec), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_null(rec);
    assert_non_null(strstr((const char *)fake_transport_request(fake, 2)->body,
                           ",\"return_pubkey\":true}"));
    rec = &sentinel;
    assert_int_equal(call(ctx, 0, kid, &rec), EHEM_OK);
    assert_string_equal(kid, PEER_KID_REC);
    assert_null(rec);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-KEY-012 */
static void test_create_kid_only_reply(void **state)
{
    (void)state;
    kid_only_case(call_create);
}

/* verifies: REQ-KEY-012 */
static void test_derive_kid_only_reply(void **state)
{
    (void)state;
    kid_only_case(call_derive);
}

/* record_out NULL: return_pubkey 1 → EHEM_ERR_ARG with zero transport calls
 * (no login either), http_status 0, a message naming the call and
 * return_pubkey; return_pubkey 0 → EHEM_OK on a full record reply (the record
 * not parsed — even an undecodable pubkey is not looked at) and a body
 * without the member. */
static void record_out_null_case(new_key_call call, const char *what)
{
    char kid[EHEM_KID_HEX_SIZE] = {0};
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);           /* lazy: no traffic yet */
    assert_int_equal(call(ctx, 1, kid, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, what));
    assert_non_null(strstr(ehem_last_error(ctx)->message, "return_pubkey"));
    assert_string_equal(kid, "");

    push_login(fake, "kron");
    push_record_reply(fake, TEST_KID, "ATT,PKEY,ExDSA,ED25519", NULL, "%%");
    assert_int_equal(call(ctx, 0, kid, NULL), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_null(strstr((const char *)fake_transport_request(fake, 2)->body,
                       "return_pubkey"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-KEY-012 */
static void test_create_record_out_null(void **state)
{
    (void)state;
    record_out_null_case(call_create, "keymgmt/create");
}

/* verifies: REQ-KEY-012 */
static void test_derive_record_out_null(void **state)
{
    (void)state;
    record_out_null_case(call_derive, "keymgmt/derive");
}

/* The record never fails a 200 with a valid kid: an undecodable base64
 * pubkey (and descr) reads as absent → EHEM_OK, kid_out set, the record
 * without them. A 200 without a kid, or with a malformed one, stays
 * EHEM_ERR_PROTOCOL with *record_out NULL; a device 409 → EHEM_ERR_STATE with
 * *record_out NULL (a stale pointer overwritten on every failure). */
static void record_tolerant_case(new_key_call call)
{
    ehem_key_details sentinel;
    ehem_key_details *rec = NULL;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    memset(&sentinel, 0, sizeof sentinel);
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "krt");
    push_record_reply(fake, TEST_KID, "ATT,PKEY,ExDSA,ED25519", "*bad*",
                      "not base64!");
    push_record_reply(fake, NULL, "ATT,PKEY,ExDSA,ED25519", NULL, NULL);
    push_record_reply(fake, "xyz", "ATT,PKEY,ExDSA,ED25519", NULL, NULL);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
                                                  "{\"busy\":1}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(call(ctx, 1, kid, &rec), EHEM_OK);
    assert_string_equal(kid, TEST_KID);
    assert_non_null(rec);
    assert_string_equal(rec->type, "ATT,PKEY,ExDSA,ED25519");
    assert_null(rec->pubkey);
    assert_int_equal((int)rec->pubkey_len, 0);
    assert_null(rec->descr);
    assert_int_equal((int)rec->descr_len, 0);
    ehem_key_details_free(rec);

    rec = &sentinel;
    assert_int_equal(call(ctx, 1, kid, &rec), EHEM_ERR_PROTOCOL);
    assert_null(rec);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "missing 'kid'"));
    rec = &sentinel;
    assert_int_equal(call(ctx, 1, kid, &rec), EHEM_ERR_PROTOCOL);
    assert_null(rec);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "32 hex"));
    rec = &sentinel;
    assert_int_equal(call(ctx, 1, kid, &rec), EHEM_ERR_STATE);
    assert_null(rec);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);

    /* A refusal before any I/O also leaves *record_out NULL. */
    rec = &sentinel;
    assert_int_equal(call(NULL, 1, kid, &rec), EHEM_ERR_ARG);
    assert_null(rec);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-KEY-012 */
static void test_create_record_tolerant(void **state)
{
    (void)state;
    record_tolerant_case(call_create);
}

/* verifies: REQ-KEY-012 */
static void test_derive_record_tolerant(void **state)
{
    (void)state;
    record_tolerant_case(call_derive);
}

/* -------------------------------------------------------------------------- */
/* search                                                                     */
/* -------------------------------------------------------------------------- */

/* base64("EXTAID") == "RVhUQUlE" (the doc's worked example). */
#define PAT     ((const uint8_t *)"EXTAID")
#define PAT_LEN 6
#define PAT_B64 "RVhUQUlE"

static const char SEARCH_HIT[] =
    "{\"offset\":0,\"deleted\":2,\"invalid\":0,\"total\":7,\"listed\":1,"
    "\"list\":[{\"kid\":\"" TEST_KID "\",\"created\":1794823000,"
    "\"updated\":1794823000,\"type\":\"ECDH,CURVE25519\","
    "\"label\":\"paired app\",\"descr\":\"" PAT_B64 "\"}]}";

/* The 1.3.1 no-match answer: a 200 with an empty list (OAS 1.3.1 4431). */
static const char SEARCH_EMPTY[] =
    "{\"offset\":0,\"deleted\":2,\"invalid\":0,\"total\":7,\"listed\":0,"
    "\"list\":[]}";

/* Zeroed params for `match` over the 6-byte "EXTAID" pattern. */
static ehem_key_search_params pat_params(ehem_key_search_mode match)
{
    ehem_key_search_params p;
    memset(&p, 0, sizeof p);
    p.pattern = PAT;
    p.pattern_len = PAT_LEN;
    p.match = match;
    return p;
}

/* PREFIX → descr "^<b64>"; body {descr,offset,limit} byte-exact; POST to
 * /api/keymgmt/search; scope keymgmt:search; page parses like list. */
static void test_search_prefix_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ks");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, SEARCH_HIT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 1);
    assert_int_equal((int)page->slots, 1);
    assert_int_equal((int)page->total, 7);   /* the storage, not the matches */
    assert_int_equal((int)page->deleted, 2);
    assert_string_equal(page->entries[0].kid, TEST_KID);
    assert_string_equal(page->entries[0].type, "ECDH,CURVE25519");

    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/keymgmt/search");
    assert_string_equal((const char *)post->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":15}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:search");

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* SUFFIX → descr "<b64>$". */
static void test_search_suffix_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kss");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, SEARCH_HIT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_SUFFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 5, 10, &page), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"descr\":\"" PAT_B64 "$\",\"offset\":5,\"limit\":10}");

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* SUBSTRING → descr "<b64>" (no anchor). */
static void test_search_substring_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ksu");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, SEARCH_HIT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_SUBSTRING);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"descr\":\"" PAT_B64 "\",\"offset\":0,\"limit\":15}");

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* No match on firmware 1.3.x is a 200 with an empty `list` (OAS 1.3.1
 * 4431): EHEM_OK with an empty page — listed 0, entries NULL, `total` the
 * storage's record count (not the matches); last-error clean.
 * verifies: REQ-KEY-002 */
static void test_search_200_empty(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k200e");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 0);
    assert_int_equal((int)page->slots, 0);
    assert_null(page->entries);
    assert_int_equal((int)page->total, 7);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 404 is a route mismatch on 1.3.1 (OAS 1.3.1 4529-4530), passed through
 * as EHEM_ERR_NOT_FOUND with http_status 404 — the 1.x remap to an empty page
 * is gone (it would hide the error); ehem_key_search_all likewise.
 * verifies: REQ-KEY-002, REQ-API-013 */
static void test_search_404_not_found(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k404");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page),
                     EHEM_ERR_NOT_FOUND);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "HTTP 404"));
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_NOT_FOUND);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 400 (malformed / descr decode fail) → EHEM_ERR_ARG with payload and
 * http_status 400.
 * verifies: REQ-API-013 */
static void test_search_400_arg(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ks4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400,
        "{\"error\":\"bad descr\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_non_null(strstr(ehem_last_error(ctx)->device_payload, "bad descr"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 500 — repository not ready, out of memory, a corrupted record length met by
 * the walk (firmware 1.2.2 answered 410, OAS 1.3.1 4538-4542) →
 * EHEM_ERR_DEVICE; 409 (self-test failure state, not initialised, busy) →
 * EHEM_ERR_STATE; each with http_status.
 * verifies: REQ-KEY-002, REQ-API-013 */
static void test_search_500_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ks500");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_null(page);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device state"));
    assert_null(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Full-walk search: the walk advances by each page's ENTRIES (search pages
 * hold no unreadable slots) and ends on a page with no entries — a 3-entry
 * page with limit 10 does NOT end it; `total` is the storage (40), not the
 * matches; the merged `invalid` is the latest page's (search repeats the
 * count from the start of the storage on every page — a sum would read 5),
 * `listed` and `slots` the entries gathered. Body offsets 0, 10, 13.
 * verifies: REQ-KEY-002 */
static void test_search_all_walk(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ksa");
    push_walk_page_ex(fake, 40, 0, 10, 10, 9, 1);
    push_walk_page_ex(fake, 40, 10, 3, 3, 9, 2);   /* 3 < limit 10: continue */
    push_walk_page_ex(fake, 40, 13, 0, 0, 9, 2);   /* no entries → stop */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->offset, 0);
    assert_int_equal((int)page->listed, 13);
    assert_int_equal((int)page->slots, 13);
    assert_int_equal((int)page->total, 40);
    assert_int_equal((int)page->deleted, 9);
    assert_int_equal((int)page->invalid, 2);     /* latest, not 1 + 2 + 2 */
    assert_distinct_kids(page);

    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10}");
    assert_non_null(strstr((const char *)fake_transport_request(fake, 3)->body, "\"offset\":10,"));
    assert_non_null(strstr((const char *)fake_transport_request(fake, 4)->body, "\"offset\":13,"));

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Full-walk search with no match (a 200 with an empty list) → an empty page
 * after one request.
 * verifies: REQ-KEY-002 */
static void test_search_all_no_match(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ksn");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_SUBSTRING);
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_OK);
    assert_non_null(page);
    assert_int_equal((int)page->listed, 0);
    assert_int_equal((int)page->slots, 0);
    assert_null(page->entries);
    assert_int_equal((int)page->total, 7);
    /* login(2) + one search page only. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_key_page_free(page);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The pattern and paging bounds (REQ-KEY-002 rev 2; OAS 1.3.1 4424,
 * 11437-11452): a 0- or 129-byte pattern, a NULL pattern, NULL params, a
 * `match` outside the enum, and offset or limit 65536 → EHEM_ERR_ARG with
 * http_status 0 and zero transport calls (no login either); a 128-byte
 * pattern with offset / limit 65535 reaches the device with the expected
 * body; ehem_key_search_all refuses the same params.
 * verifies: REQ-KEY-002 */
static void test_search_pattern_bounds(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    uint8_t pat[EHEM_KEY_SEARCH_PATTERN_MAX + 1];
    char b64[200];
    char want[320];
    ehem_key_search_params sp;

    for (size_t i = 0; i < sizeof pat; i++) {
        pat[i] = (uint8_t)(0x30 + i % 40);
    }
    memset(&sp, 0, sizeof sp);
    sp.pattern = pat;
    sp.match = EHEM_KEY_SEARCH_PREFIX;

    sp.pattern_len = 0;
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "1..128"));
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_ARG);
    sp.pattern_len = EHEM_KEY_SEARCH_PATTERN_MAX + 1;          /* 129 */
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_ARG);
    sp.pattern_len = 6;
    sp.pattern = NULL;
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_ARG);
    sp.pattern = pat;
    assert_int_equal(ehem_key_search(ctx, NULL, 0, 10, &page), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "params"));
    assert_int_equal(ehem_key_search_all(ctx, NULL, &page), EHEM_ERR_ARG);
    sp.match = (ehem_key_search_mode)99;
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_ARG);
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    assert_int_equal(ehem_key_search(ctx, &sp, 65536, 10, &page), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "65535"));
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 65536, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    push_login(fake, "ksb");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);
    sp.pattern_len = EHEM_KEY_SEARCH_PATTERN_MAX;               /* 128 */
    assert_int_equal(ehem_key_search(ctx, &sp, 65535, 65535, &page), EHEM_OK);
    assert_int_not_equal(ehem_b64_std_encode(pat, EHEM_KEY_SEARCH_PATTERN_MAX,
                                             b64, sizeof b64), (size_t)-1);
    snprintf(want, sizeof want,
             "{\"descr\":\"^%s\",\"offset\":65535,\"limit\":65535}", b64);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        want);
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_search_arg_guards(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);

    assert_int_equal(ehem_key_search(NULL, &sp, 0, 15, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search_all(NULL, &sp, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_search_all(ctx, &sp, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One ehem_key_search with `sp` against an empty 200 page; returns the body
 * the call sent (request `idx`). */
static const char *search_body(ehem_transport *fake, ehem_ctx *ctx,
                               const ehem_key_search_params *sp, size_t idx)
{
    ehem_key_page *page = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);
    assert_int_equal(ehem_key_search(ctx, sp, 0, 10, &page), EHEM_OK);
    assert_non_null(page);
    ehem_key_page_free(page);
    assert_int_equal((int)fake_transport_request_count(fake), (int)idx + 1);
    return (const char *)fake_transport_request(fake, idx)->body;
}

/* The REQ-KEY-011 filters, byte-exact: {descr, offset, limit} first, then
 * `type`, `mode` and `"return_pubkey":true` — each only when set — in that
 * order; NULL type / mode and a zero with_pubkey add no member (= REQ-KEY-002's
 * body); type and mode go verbatim (no allowlist — an unknown name, the
 * GENERIC_DER type and an empty mode are sent as given, the device decides);
 * search_all sends the same filters on every page.
 * verifies: REQ-KEY-011 */
static void test_search_type_mode_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kstm");
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);

    /* None: REQ-KEY-002's body exactly. */
    assert_string_equal(search_body(fake, ctx, &sp, 2),
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10}");
    /* type only. */
    sp.type = "SECP256R1";
    assert_string_equal(search_body(fake, ctx, &sp, 3),
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"type\":\"SECP256R1\"}");
    /* mode only. */
    sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.mode = "ECDH,ExDSA";
    assert_string_equal(search_body(fake, ctx, &sp, 4),
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"mode\":\"ECDH,ExDSA\"}");
    /* with_pubkey only (any nonzero value sends a JSON true). */
    sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.with_pubkey = 7;
    assert_string_equal(search_body(fake, ctx, &sp, 5),
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"return_pubkey\":true}");
    /* All three, in order. */
    sp = pat_params(EHEM_KEY_SEARCH_SUFFIX);
    sp.type = "MLDSA65";
    sp.mode = "ECDH_RAW";
    sp.with_pubkey = 1;
    assert_string_equal(search_body(fake, ctx, &sp, 6),
        "{\"descr\":\"" PAT_B64 "$\",\"offset\":0,\"limit\":10,"
        "\"type\":\"MLDSA65\",\"mode\":\"ECDH_RAW\",\"return_pubkey\":true}");
    /* Verbatim, no allowlist: GENERIC_DER, an unknown type, an empty mode. */
    sp = pat_params(EHEM_KEY_SEARCH_SUBSTRING);
    sp.type = "GENERIC_DER";
    sp.mode = "";
    assert_string_equal(search_body(fake, ctx, &sp, 7),
        "{\"descr\":\"" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"type\":\"GENERIC_DER\",\"mode\":\"\"}");
    sp.type = "SECP999R9";
    sp.mode = "ecdh";
    assert_string_equal(search_body(fake, ctx, &sp, 8),
        "{\"descr\":\"" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"type\":\"SECP999R9\",\"mode\":\"ecdh\"}");

    /* search_all: the filters on every page (a page of 2, then empty). */
    ehem_key_page *page = NULL;
    static const pk_entry TWO[] = {
        { "ATT,PKEY,ECDH,ExDSA,SECP256R1", 0, 0, NULL },
        { "ATT,PKEY,ExDSA,SECP256R1", 0, 0, NULL },
    };
    push_pk_page(fake, 9, 0, 2, TWO, 2);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);
    sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.type = "SECP256R1";
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_OK);
    assert_int_equal((int)page->listed, 2);
    assert_string_equal((const char *)fake_transport_request(fake, 9)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"type\":\"SECP256R1\"}");
    assert_string_equal((const char *)fake_transport_request(fake, 10)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":2,\"limit\":10,"
        "\"type\":\"SECP256R1\"}");
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An unknown `type` or `mode` (or GENERIC_DER as a type) is the device's 400
 * with an empty body (firmware api_keymgmt.c:369-426 at tag 1.3.1) →
 * EHEM_ERR_ARG with http_status 400 and no page — on search and on
 * search_all.
 * verifies: REQ-KEY-011, REQ-API-013 */
static void test_search_filter_device_400(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ks400f");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.type = "NOT_A_TYPE";
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);

    sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.mode = "SIGN";
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 10, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);

    sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.type = "GENERIC_DER";
    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* with_pubkey: matched entries' public keys decode to their bytes, an entry
 * without one (AES) has NULL / 0, an undecodable one NULL / 0 while the page
 * parses (the tolerant rule of REQ-KEY-010); a search_all whose first page
 * returns 3 ML-DSA matches against the walk's 10 (the PQC cut) continues at
 * offset 3 and gathers the next page too.
 * verifies: REQ-KEY-011 */
static void test_search_pubkey_decode(void **state)
{
    static const pk_entry P1[] = {
        { "ATT,PKEY,ECDH,ExDSA,SECP384R1", 49, 31, NULL },
        { "ATT,AES256", 0, 0, NULL },
        { "ATT,PKEY,ExDSA,ED448", 0, 0, "@@@@" },
        { "ATT,PKEY,ECDH,CURVE448", 56, 32, NULL },
    };
    static const pk_entry CUT[] = {
        { "ATT,PKEY,PQC,MLDSA44", 1312, 40, NULL },
        { "ATT,PKEY,PQC,MLDSA65", 1952, 41, NULL },
        { "ATT,PKEY,PQC,MLDSA87", 2592, 42, NULL },
    };
    static const pk_entry NEXT[] = {
        { "ATT,PKEY,PQC,MLDSA44", 1312, 43, NULL },
        { "ATT,PKEY,ExDSA,ED25519", 32, 44, NULL },
    };
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kspk");
    push_pk_page(fake, 20, 0, 4, P1, 4);
    push_pk_page(fake, 20, 0, 3, CUT, 3);
    push_pk_page(fake, 20, 3, 2, NEXT, 2);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEARCH_EMPTY), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_page *page = NULL;
    ehem_key_search_params sp = pat_params(EHEM_KEY_SEARCH_PREFIX);
    sp.with_pubkey = 1;
    assert_int_equal(ehem_key_search(ctx, &sp, 0, 15, &page), EHEM_OK);
    assert_int_equal((int)page->listed, 4);
    assert_key_bytes(page->entries[0].pubkey, page->entries[0].pubkey_len,
                     49, 31);
    assert_null(page->entries[1].pubkey);
    assert_int_equal((int)page->entries[1].pubkey_len, 0);
    assert_null(page->entries[2].pubkey);          /* undecodable */
    assert_int_equal((int)page->entries[2].pubkey_len, 0);
    assert_key_bytes(page->entries[3].pubkey, page->entries[3].pubkey_len,
                     56, 32);
    ehem_key_page_free(page);
    page = NULL;

    assert_int_equal(ehem_key_search_all(ctx, &sp, &page), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":0,\"limit\":10,"
        "\"return_pubkey\":true}");
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":3,\"limit\":10,"
        "\"return_pubkey\":true}");
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
        "{\"descr\":\"^" PAT_B64 "\",\"offset\":5,\"limit\":10,"
        "\"return_pubkey\":true}");
    assert_int_equal((int)page->listed, 5);
    assert_int_equal((int)page->slots, 5);
    assert_key_bytes(page->entries[0].pubkey, page->entries[0].pubkey_len,
                     1312, 40);
    assert_key_bytes(page->entries[1].pubkey, page->entries[1].pubkey_len,
                     1952, 41);
    assert_key_bytes(page->entries[2].pubkey, page->entries[2].pubkey_len,
                     2592, 42);
    assert_key_bytes(page->entries[3].pubkey, page->entries[3].pubkey_len,
                     1312, 43);
    assert_key_bytes(page->entries[4].pubkey, page->entries[4].pubkey_len,
                     32, 44);
    ehem_key_page_free(page);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* get (single key by kid)                                                    */
/* -------------------------------------------------------------------------- */

#define KID_A TEST_KID
#define KID_B "aabbccddeeff00112233445566778899"

/* The 1.3.1 get record of a generated key pair (OAS 1.3.1 4588-4596): created,
 * the flag-set type, label, descr, updated, pubkey — every field lands in the
 * struct; der absent; an unknown field ignored; the request carries the exact
 * scope keymgmt:use:<kid>. "AQID" = {1,2,3}, "aGVsbG8=" = "hello".
 * verifies: REQ-KEY-003 */
static void test_get_asymmetric(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kg");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"created\":1794823000,\"type\":\"ATT,PKEY,ECDH,ExDSA,SECP256R1\","
        "\"label\":\"k1\",\"descr\":\"aGVsbG8=\",\"updated\":1794823100,"
        "\"pubkey\":\"AQID\",\"junk\":\"x\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    assert_non_null(d);
    assert_string_equal(d->type, "ATT,PKEY,ECDH,ExDSA,SECP256R1");
    assert_non_null(d->label);
    assert_string_equal(d->label, "k1");
    assert_int_equal((int)d->created, 1794823000);
    assert_int_equal((int)d->updated, 1794823100);
    assert_int_equal((int)d->pubkey_len, 3);
    const uint8_t want_pub[] = {1, 2, 3};
    assert_memory_equal(d->pubkey, want_pub, 3);
    assert_null(d->der);
    assert_int_equal((int)d->der_len, 0);
    assert_int_equal((int)d->descr_len, 5);
    assert_memory_equal(d->descr, "hello", 5);

    const fake_captured_request *get = fake_transport_request(fake, 2);
    assert_int_equal(get->method, EHEM_HTTP_GET);
    assert_string_equal(get->path, "/api/keymgmt/get/" KID_A);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_token_scope(fake, 1, "keymgmt:use:" KID_A);

    ehem_key_details_free(d);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A certificate record (CERT,GENERIC_DER — the TLS certificate): der set,
 * pubkey absent, label and descr present (OAS 1.3.1 4597-4604).
 * verifies: REQ-KEY-003 */
static void test_get_cert(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kgc");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"created\":1794822410,\"type\":\"CERT,GENERIC_DER\","
        "\"label\":\"TLS Certificate\",\"descr\":\"RE5TOm15LmVuY2UuZG8=\","
        "\"updated\":1794822410,\"der\":\"MIIB\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    assert_string_equal(d->type, "CERT,GENERIC_DER");
    assert_string_equal(d->label, "TLS Certificate");
    assert_int_equal((int)d->created, 1794822410);
    assert_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, 0);
    assert_int_equal((int)d->der_len, 3);
    assert_int_equal(d->der[0], 0x30);            /* an ASN.1 SEQUENCE */
    assert_int_equal((int)d->descr_len, 14);
    assert_memory_equal(d->descr, "DNS:my.ence.do", 14);

    ehem_key_details_free(d);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A private-key DER record (PKEY,GENERIC_DER — the TLS / attestation key):
 * firmware 1.3.x exports no private key; get returns ONLY the compressed SEC1
 * point of its EC key as `pubkey` (OAS 1.3.1 437, 4555-4557) — der absent.
 * verifies: REQ-KEY-003 */
static void test_get_der_pkey(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kgd");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"created\":1794822400,\"type\":\"PKEY,GENERIC_DER\","
        "\"label\":\"TLS PrivateKey\",\"updated\":1794822400,"
        "\"pubkey\":\"AgECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    assert_string_equal(d->type, "PKEY,GENERIC_DER");
    assert_string_equal(d->label, "TLS PrivateKey");
    assert_int_equal((int)d->pubkey_len, 33);
    assert_int_equal(d->pubkey[0], 0x02);         /* compressed SEC1 point */
    assert_null(d->der);
    assert_int_equal((int)d->der_len, 0);
    assert_null(d->descr);

    ehem_key_details_free(d);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A symmetric key (ATT,AES256): metadata only — the label and timestamps, no
 * material (OAS 1.3.1 4605-4612).
 * verifies: REQ-KEY-003 */
static void test_get_symmetric(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kgs");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"created\":1794823050,\"type\":\"ATT,AES256\","
        "\"label\":\"data key\",\"updated\":1794823050}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    assert_string_equal(d->type, "ATT,AES256");
    assert_string_equal(d->label, "data key");
    assert_int_equal((int)d->created, 1794823050);
    assert_int_equal((int)d->updated, 1794823050);
    assert_null(d->pubkey);
    assert_null(d->der);
    assert_null(d->descr);

    ehem_key_details_free(d);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A minimal reply (type only): every optional field NULL / 0. */
static void test_get_minimal(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kgmin");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"type\":\"AES256\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    assert_string_equal(d->type, "AES256");
    assert_null(d->label);
    assert_int_equal((int)d->created, 0);
    assert_int_equal((int)d->updated, 0);
    assert_null(d->pubkey);
    assert_null(d->der);
    assert_null(d->descr);

    ehem_key_details_free(d);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Missing required 'type' → EHEM_ERR_PROTOCOL. */
static void test_get_missing_type(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kgm");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"pubkey\":\"AQID\",\"updated\":1}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_PROTOCOL);
    assert_null(d);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "type"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 404 (kid not found, 1.3.1) → EHEM_ERR_NOT_FOUND; 406 (a storage / CRC
 * failure) → EHEM_ERR_DEVICE — no longer remapped to NOT_FOUND.
 * verifies: REQ-API-013 */
static void test_get_404_not_found_406_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kg6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_NOT_FOUND);
    assert_null(d);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "not found"));
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_DEVICE);
    assert_null(d);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "operation failed"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 (self-test failure state, not initialised, busy) → EHEM_ERR_STATE;
 * 500 (out of memory) → EHEM_ERR_DEVICE; each with http_status.
 * verifies: REQ-KEY-003, REQ-API-013 */
static void test_get_409_state_500_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kg95");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_STATE);
    assert_null(d);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_DEVICE);
    assert_null(d);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 403 (wrong scope) → EHEM_ERR_SCOPE_DENIED. */
static void test_get_403_scope(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kg3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
        "{\"error\":\"forbidden\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Per-kid scope cache: two kids → two token acquisitions; a repeat get of the
 * first kid reuses its cached token (no re-login). */
static void test_get_per_kid_scope_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ka");                                    /* req 0,1 (use:A) */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"type\":\"ED25519\",\"pubkey\":\"AQID\",\"updated\":1}"), 0);   /* req 2 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"type\":\"ED25519\",\"pubkey\":\"AQID\",\"updated\":1}"), 0);   /* req 3 (A cached) */
    push_login(fake, "kb");                                    /* req 4,5 (use:B) */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"type\":\"AES256\",\"updated\":2}"), 0);            /* req 6 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;

    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);   /* login + get */
    ehem_key_details_free(d); d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);   /* cache hit → get only */
    ehem_key_details_free(d); d = NULL;
    assert_int_equal(ehem_key_get(ctx, KID_B, &d), EHEM_OK);   /* new scope → login + get */
    ehem_key_details_free(d);

    /* login(2)+getA(1)+getA(1)+login(2)+getB(1) = 7 */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_token_scope(fake, 1, "keymgmt:use:" KID_A);
    assert_token_scope(fake, 5, "keymgmt:use:" KID_B);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Malformed kid → EHEM_ERR_ARG with no transport call; NULL guards. */
static void test_get_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_key_details *d = NULL;

    assert_int_equal(ehem_key_get(ctx, "short", &d), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_get(ctx, KID_A "0", &d), EHEM_ERR_ARG);   /* 33 chars */
    assert_int_equal(ehem_key_get(NULL, KID_A, &d), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_get(ctx, NULL, &d), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_get(ctx, KID_A, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* misc                                                                       */
/* -------------------------------------------------------------------------- */

static void test_arg_guards(void **state)
{
    (void)state;
    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(NULL, 0, 0, 0, &page), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list_all(NULL, 0, &page), EHEM_ERR_ARG);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_list_all(ctx, 0, NULL), EHEM_ERR_ARG);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_free_null_safe(void **state)
{
    (void)state;
    ehem_key_page_free(NULL);
    ehem_key_details_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_list_full_and_minimal_entry),
        cmocka_unit_test(test_list_path_with_offset_and_limit),
        cmocka_unit_test(test_list_entry_missing_type),
        cmocka_unit_test(test_list_entry_missing_kid),
        cmocka_unit_test(test_list_401_reacquire_then_success),
        cmocka_unit_test(test_list_403_scope),
        cmocka_unit_test(test_list_400_device),
        cmocka_unit_test(test_list_500_device),
        cmocka_unit_test(test_list_409_state),
        cmocka_unit_test(test_list_envelope_counters),
        cmocka_unit_test(test_list_flags_and_bounds),
        cmocka_unit_test(test_list_all_multipage_walk),
        cmocka_unit_test(test_list_all_single_page),
        cmocka_unit_test(test_list_all_invalid_slots),
        cmocka_unit_test(test_list_all_all_invalid_page),
        cmocka_unit_test(test_list_all_zero_slots_ends),
        cmocka_unit_test(test_list_pubkey_path),
        cmocka_unit_test(test_list_pubkey_entry_decode),
        cmocka_unit_test(test_list_all_pubkey_pqc_cut),
        cmocka_unit_test(test_create_minimal),
        cmocka_unit_test(test_create_full_body),
        cmocka_unit_test(test_create_label_too_long),
        cmocka_unit_test(test_create_label_max_ok),
        cmocka_unit_test(test_limit_macros),
        cmocka_unit_test(test_create_descr_too_long),
        cmocka_unit_test(test_create_descr_max_ok),
        cmocka_unit_test(test_create_label_nonprintable),
        cmocka_unit_test(test_create_400_arg),
        cmocka_unit_test(test_create_406_device),
        cmocka_unit_test(test_create_409_full),
        cmocka_unit_test(test_create_raw_mode_and_sha1_body),
        cmocka_unit_test(test_create_extaid_reserved),
        cmocka_unit_test(test_create_missing_kid),
        cmocka_unit_test(test_create_arg_guards),
        cmocka_unit_test(test_delete_empty_200_ok),
        cmocka_unit_test(test_delete_200_with_body_ok),
        cmocka_unit_test(test_delete_malformed_kid),
        cmocka_unit_test(test_delete_404_406_409),
        cmocka_unit_test(test_delete_401_after_retry),
        cmocka_unit_test(test_delete_403_scope),
        cmocka_unit_test(test_delete_success_is_route_2xx),
        /* REQ-KEY-007: update. */
        cmocka_unit_test(test_update_label_only),
        cmocka_unit_test(test_update_label_and_descr),
        cmocka_unit_test(test_update_descr_only),
        cmocka_unit_test(test_update_descr_remove),
        cmocka_unit_test(test_update_nothing_arg),
        cmocka_unit_test(test_update_404_not_found_406_device),
        cmocka_unit_test(test_update_409_state),
        cmocka_unit_test(test_update_400_arg_403_scope),
        cmocka_unit_test(test_update_success_is_route_2xx),
        cmocka_unit_test(test_update_arg_guards),
        /* REQ-KEY-008: import. */
        cmocka_unit_test(test_import_minimal),
        cmocka_unit_test(test_import_full_body),
        cmocka_unit_test(test_import_409_duplicate),
        cmocka_unit_test(test_import_status_table),
        cmocka_unit_test(test_import_pubkey_cap),
        cmocka_unit_test(test_import_arg_guards),
        cmocka_unit_test(test_arg_refusal_clears_detail),
        cmocka_unit_test(test_update_arg_refusal_clears_detail),
        /* REQ-KEY-009: derive. */
        cmocka_unit_test(test_derive_ext_kid_body),
        cmocka_unit_test(test_derive_pubkey_full_body),
        cmocka_unit_test(test_derive_hmac_parent_body),
        cmocka_unit_test(test_derive_salt_body),
        cmocka_unit_test(test_derive_409_duplicate),
        cmocka_unit_test(test_derive_status_table),
        cmocka_unit_test(test_derive_406_device),
        cmocka_unit_test(test_derive_arg_guards),
        cmocka_unit_test(test_derive_bounds_sent),
        cmocka_unit_test(test_create_record_reply),
        cmocka_unit_test(test_create_kid_only_reply),
        cmocka_unit_test(test_create_record_out_null),
        cmocka_unit_test(test_create_record_tolerant),
        cmocka_unit_test(test_derive_record_reply),
        cmocka_unit_test(test_derive_kid_only_reply),
        cmocka_unit_test(test_derive_record_out_null),
        cmocka_unit_test(test_derive_record_tolerant),
        cmocka_unit_test(test_search_prefix_body),
        cmocka_unit_test(test_search_suffix_body),
        cmocka_unit_test(test_search_substring_body),
        cmocka_unit_test(test_search_200_empty),
        cmocka_unit_test(test_search_404_not_found),
        cmocka_unit_test(test_search_400_arg),
        cmocka_unit_test(test_search_500_device),
        cmocka_unit_test(test_search_all_walk),
        cmocka_unit_test(test_search_all_no_match),
        cmocka_unit_test(test_search_pattern_bounds),
        cmocka_unit_test(test_search_arg_guards),
        cmocka_unit_test(test_search_type_mode_body),
        cmocka_unit_test(test_search_filter_device_400),
        cmocka_unit_test(test_search_pubkey_decode),
        cmocka_unit_test(test_get_asymmetric),
        cmocka_unit_test(test_get_cert),
        cmocka_unit_test(test_get_der_pkey),
        cmocka_unit_test(test_get_symmetric),
        cmocka_unit_test(test_get_minimal),
        cmocka_unit_test(test_get_missing_type),
        cmocka_unit_test(test_get_404_not_found_406_device),
        cmocka_unit_test(test_get_409_state_500_device),
        cmocka_unit_test(test_get_403_scope),
        cmocka_unit_test(test_get_per_kid_scope_cache),
        cmocka_unit_test(test_get_arg_guards),
        cmocka_unit_test(test_arg_guards),
        cmocka_unit_test(test_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
