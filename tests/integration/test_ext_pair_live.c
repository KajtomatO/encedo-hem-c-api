/*
 * test_ext_pair_live.c — live ExtAuth pairing against the real device via the
 * simulated authenticator: init → locally-built reply → validate → local code
 * verification → key inspection → dedup probe → mac → cleanup. No broker, no
 * phone (REQ-TEST-006).
 *
 * verifies: REQ-AUTH-006 (all three pairing bindings live on firmware
 *           1.3.x: the request JWT's signature verifies with ECDH(our
 *           ephemeral, eid) proving the documented construction + the
 *           standard-base64 claim convention; validate imports our key under
 *           "EXTAID"+pid with our label and returns a code equal to the
 *           locally-computed HMAC-SHA256(reply, ECDH(confirm_epk, EIDkey));
 *           keymgmt/get returns the pairing record's label (ehem_key_details
 *           .label, 2.0) and its 38-byte descr (the 1.2.2 quirk of an
 *           omitted descr is gone); re-pairing the SAME
 *           identity key under a fresh pid → 409 → EHEM_ERR_STATE with the
 *           already-paired detail and no second key; mac verifies locally
 *           against HMAC-SHA256(nonce, ECDH(ephemeral, EIDkey)); code /
 *           nonce / mac / eid are standard base64 with padding),
 *           REQ-KEY-007 (keymgmt/update on the pairing record: a rename to
 *           another EHEMTEST label → EHEM_OK; a descr SET, a REMOVE and a
 *           label + SET → EHEM_ERR_STATE / 409 with nothing written — get
 *           shows the new label and the unchanged EXTAID + pid descr),
 *           REQ-TEST-006 (the simulated-authenticator cycle runs unattended
 *           with zero broker traffic; EHEMTEST-labeled, tracked, cleaned)
 *
 * Internal-linking exception (like test_auth_live): the simulated
 * authenticator needs the crypto shim, so this links the static lib via
 * ehem_test_support. Label stays `integration`.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/keymgmt.h"
#include "crypto_shim.h"      /* internal: HMAC for code/mac verification */
#include "ext_sim.h"          /* simulated authenticator */
#include "json.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

#define SIM_LABEL "EHEMTEST-extsim"

static ehem_ctx *g_ctx;
static ehem_test_keyreg g_reg;

/* One init exchange: fresh ephemeral → ehem_ext_init → verify the request
 * JWT with ECDH(ephemeral, eid) and hand back its jti (raw) + eid (raw). */
static void run_init(const ehem_sim_keypair *eph, ehem_ext_init_info **info,
                     uint8_t jti_raw[32], uint8_t eid_raw[32])
{
    char *epk_b64 = ehem_sim_b64(eph->pub, 32);
    assert_non_null(epk_b64);
    assert_int_equal(ehem_ext_init(g_ctx, epk_b64, info), EHEM_OK);
    assert_non_null(*info);

    /* eid: standard base64 of a 32-byte Curve25519 point. */
    assert_int_equal(ehem_sim_b64_key((*info)->eid, eid_raw), 0);

    /* The request JWT is HS256 over ECDH(EIDkey, our ephemeral): verify with
     * our side of the same secret — proves the documented construction AND
     * the claim base64 convention in one stroke. */
    uint8_t secret[32];
    assert_int_equal(ehem_sim_shared(eph, eid_raw, secret), 0);
    ehem_json *payload = ehem_sim_jwt_open((*info)->request, secret);
    assert_non_null(payload);

    const char *jti_b64 = NULL, *aud = NULL, *iss = NULL;
    assert_true(ehem_json_get_string(payload, "jti", &jti_b64));
    assert_int_equal(ehem_sim_b64_key(jti_b64, jti_raw), 0);
    assert_true(ehem_json_get_string(payload, "aud", &aud));
    assert_string_equal(aud, epk_b64);          /* our epk echoed */
    assert_true(ehem_json_get_string(payload, "iss", &iss));
    assert_string_equal(iss, (*info)->eid);     /* device identity */
    ehem_json_free(payload);
    free(epk_b64);
}

/* Build the authenticator's reply for a request: echo the jti, present the
 * identity pubkey as iss, our label, and the confirmation epk. */
static char *build_reply(const uint8_t jti_raw[32],
                         const uint8_t eid_raw[32],
                         const ehem_sim_keypair *identity,
                         const ehem_sim_keypair *confirm)
{
    char *jti_b64 = ehem_sim_b64(jti_raw, 32);
    char *iss_b64 = ehem_sim_b64(identity->pub, 32);
    char *epk_b64 = ehem_sim_b64(confirm->pub, 32);
    assert_non_null(jti_b64);
    assert_non_null(iss_b64);
    assert_non_null(epk_b64);

    ehem_json *claims = ehem_json_new_object();
    assert_non_null(claims);
    assert_true(ehem_json_add_string(claims, "jti", jti_b64));
    assert_true(ehem_json_add_string(claims, "iss", iss_b64));
    assert_true(ehem_json_add_string(claims, "label", SIM_LABEL));
    assert_true(ehem_json_add_string(claims, "epk", epk_b64));

    uint8_t sign_key[32];
    assert_int_equal(ehem_sim_shared(identity, eid_raw, sign_key), 0);
    char *reply = NULL;
    assert_int_equal(ehem_sim_jwt_build(claims, sign_key, &reply), 0);

    ehem_json_free(claims);
    free(jti_b64);
    free(iss_b64);
    free(epk_b64);
    return reply;
}

/* Search the EXTAID records (descr prefix): assert ours (`kid`) is there
 * exactly once with our label and the descr "EXTAID" + `our_pid`; count the
 * records whose descr suffix is `probe_pid` into *probe_hits (when given);
 * return the number of EXTAID records. Other pairings on the device are only
 * counted, never touched. */
static size_t count_extaid(const char *kid, const uint8_t our_pid[32],
                           const uint8_t *probe_pid, size_t *probe_hits)
{
    ehem_key_page *page = NULL;
    ehem_key_search_params sp;
    size_t found = 0, total;
    memset(&sp, 0, sizeof sp);
    sp.pattern = (const uint8_t *)"EXTAID";
    sp.pattern_len = 6;
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    assert_int_equal(ehem_key_search(g_ctx, &sp, 0, 15, &page), EHEM_OK);
    assert_non_null(page);
    if (probe_hits != NULL) {
        *probe_hits = 0;
    }
    for (size_t i = 0; i < page->listed; i++) {
        ehem_key_entry *e = &page->entries[i];
        if (probe_pid != NULL && probe_hits != NULL && e->descr_len == 38 &&
            memcmp(e->descr + 6, probe_pid, 32) == 0) {
            (*probe_hits)++;
        }
        if (strcmp(e->kid, kid) != 0) {
            continue;   /* other EXTAID pairings may exist on the device */
        }
        found++;
        assert_non_null(e->label);
        assert_string_equal(e->label, SIM_LABEL);
        assert_int_equal(e->descr_len, 6 + 32);
        assert_memory_equal(e->descr, "EXTAID", 6);
        assert_memory_equal(e->descr + 6, our_pid, 32);
    }
    assert_int_equal(found, 1);
    total = page->listed;
    ehem_key_page_free(page);
    return total;
}

static void test_pair_validate_mac_cycle(void **state)
{
    (void)state;
    ehem_sim_keypair eph, identity, confirm, pid_src;
    uint8_t jti_raw[32], eid_raw[32];

    assert_int_equal(ehem_sim_keypair_gen(&eph), 0);
    assert_int_equal(ehem_sim_keypair_gen(&identity), 0);
    assert_int_equal(ehem_sim_keypair_gen(&confirm), 0);
    assert_int_equal(ehem_sim_keypair_gen(&pid_src), 0);  /* 32 unique bytes */

    /* --- init + request JWT verification --------------------------------- */
    ehem_ext_init_info *init = NULL;
    run_init(&eph, &init, jti_raw, eid_raw);

    /* --- validate --------------------------------------------------------- */
    char *reply = build_reply(jti_raw, eid_raw, &identity, &confirm);
    char *pid_b64 = ehem_sim_b64(pid_src.pub, 32);
    assert_non_null(pid_b64);

    ehem_ext_validate_info *val = NULL;
    assert_int_equal(ehem_ext_validate(g_ctx, pid_b64, reply, &val), EHEM_OK);
    assert_non_null(val);
    ehem_test_track(&g_reg, val->kid);

    /* code == HMAC-SHA256(reply-string, ECDH(confirm, EIDkey)) in standard
     * base64 — the open REQ-AUTH-006 criterion on the base64 alphabet. */
    uint8_t code_key[32], code_tag[32];
    assert_int_equal(ehem_sim_shared(&confirm, eid_raw, code_key), 0);
    assert_int_equal(ehem_hmac_sha256(code_key, 32, (const uint8_t *)reply,
                                      strlen(reply), code_tag), EHEM_OK);
    char *code_expect = ehem_sim_b64(code_tag, 32);
    assert_non_null(code_expect);
    assert_string_equal(val->code, code_expect);
    free(code_expect);

    /* --- the imported key is real and carries our material ---------------- */
    ehem_key_details *det = NULL;
    assert_int_equal(ehem_key_get(g_ctx, val->kid, &det), EHEM_OK);
    assert_non_null(det);
    assert_non_null(det->pubkey);
    assert_int_equal(det->pubkey_len, 32);
    assert_memory_equal(det->pubkey, identity.pub, 32);
    /* Firmware 1.3.1: keymgmt/get returns the list-style record, label and
     * descr included (OAS 1158-1162, 4546-4640) — the 1.2.2 quirk of a get
     * that omitted the descr is gone. label = the reply's label claim, descr
     * = "EXTAID" + the 32-byte pid; the type is an imported X25519 key's
     * (ECDH, no ATT / PKEY). */
    assert_non_null(det->label);
    assert_string_equal(det->label, SIM_LABEL);
    printf("[test_ext_pair_live] get of the pairing record: type=%s label=%s "
           "descr_len=%d\n", det->type, det->label, (int)det->descr_len);
    assert_non_null(det->descr);
    assert_int_equal(det->descr_len, 6 + 32);
    assert_memory_equal(det->descr, "EXTAID", 6);
    assert_memory_equal(det->descr + 6, pid_src.pub, 32);
    ehem_key_details_free(det);

    /* descriptor = "EXTAID" + the decoded pid and our label — via SEARCH
     * (descr prefix), the same repo filter the /ext/request enumeration
     * uses. */
    size_t extaid_before = count_extaid(val->kid, pid_src.pub, NULL, NULL);

    /* --- dedup probe: same identity key, fresh pid → 409 STATE ------------ */
    ehem_ext_init_info *init2 = NULL;
    uint8_t jti2[32], eid2[32];
    ehem_sim_keypair eph2, pid2;
    assert_int_equal(ehem_sim_keypair_gen(&eph2), 0);
    assert_int_equal(ehem_sim_keypair_gen(&pid2), 0);
    run_init(&eph2, &init2, jti2, eid2);
    assert_memory_equal(eid_raw, eid2, 32);   /* stable device identity */

    char *reply2 = build_reply(jti2, eid2, &identity, &confirm);
    char *pid2_b64 = ehem_sim_b64(pid2.pub, 32);
    ehem_ext_validate_info *val2 = NULL;
    ehem_rc rc = ehem_ext_validate(g_ctx, pid2_b64, reply2, &val2);
    fprintf(stderr, "[test_ext_pair_live] re-pair of the same key: %s, "
            "HTTP %ld (%s)\n", ehem_rc_str(rc),
            ehem_last_error(g_ctx)->http_status,
            ehem_last_error(g_ctx)->message);
    if (val2 != NULL) {
        ehem_test_track(&g_reg, val2->kid);   /* removed in the teardown */
    }
    /* Firmware 1.3.1 maps the repository dedup to 409 (REPO_ImportKey_status,
     * OAS 1220-1222; 1.2.2 answered 406) → EHEM_ERR_STATE, already-paired
     * detail. */
    assert_int_equal(rc, EHEM_ERR_STATE);
    assert_null(val2);
    assert_int_equal(ehem_last_error(g_ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(g_ctx)->message,
                           "authenticator key already paired"));
    /* ... and no second key: the EXTAID records are the same, none with the
     * fresh pid. */
    {
        size_t with_pid2 = 0;
        assert_int_equal(count_extaid(val->kid, pid_src.pub, pid2.pub,
                                      &with_pid2), extaid_before);
        assert_int_equal(with_pid2, 0);
    }

    /* --- keymgmt/update on the pairing record (REQ-KEY-007) --------------- */
    /* A pairing record (descr "EXTAID" + pid) takes a new label, but any
     * descr in the request — a new one, "" (REMOVE), with or without a label
     * — is 409 → EHEM_ERR_STATE, and the record is read first, so nothing is
     * written (OAS 1.3.1 4911-4915, 4989-4995; api_keymgmt.c:1661-1668,
     * DEV-519). Runs after the label / descr / dedup pins above, which check
     * what validate stored; the rename keeps the EHEMTEST prefix (REQ-TEST-003)
     * and the record stays tracked for the teardown's delete.
     * verifies: REQ-KEY-007 */
    {
        static const uint8_t other_descr[] = "EHEMTEST-descr";
        char renamed[48];
        ehem_rc urc;

        snprintf(renamed, sizeof renamed, "%s-renamed", SIM_LABEL);
        urc = ehem_key_update(g_ctx, val->kid, renamed, EHEM_KEY_DESCR_KEEP,
                              NULL, 0);
        printf("[test_ext_pair_live] rename of the pairing record: %s, HTTP "
               "%ld\n", ehem_rc_str(urc), ehem_last_error(g_ctx)->http_status);
        assert_int_equal(urc, EHEM_OK);

        urc = ehem_key_update(g_ctx, val->kid, NULL, EHEM_KEY_DESCR_SET,
                              other_descr, sizeof other_descr - 1);
        printf("[test_ext_pair_live] descr SET on the pairing record: %s, "
               "HTTP %ld\n", ehem_rc_str(urc),
               ehem_last_error(g_ctx)->http_status);
        assert_int_equal(urc, EHEM_ERR_STATE);
        assert_int_equal(ehem_last_error(g_ctx)->http_status, 409);

        urc = ehem_key_update(g_ctx, val->kid, NULL, EHEM_KEY_DESCR_REMOVE,
                              NULL, 0);
        printf("[test_ext_pair_live] descr REMOVE on the pairing record: %s, "
               "HTTP %ld\n", ehem_rc_str(urc),
               ehem_last_error(g_ctx)->http_status);
        assert_int_equal(urc, EHEM_ERR_STATE);
        assert_int_equal(ehem_last_error(g_ctx)->http_status, 409);

        /* a label WITH a descr: refused as a whole — the label not taken */
        urc = ehem_key_update(g_ctx, val->kid, SIM_LABEL, EHEM_KEY_DESCR_SET,
                              other_descr, sizeof other_descr - 1);
        assert_int_equal(urc, EHEM_ERR_STATE);
        assert_int_equal(ehem_last_error(g_ctx)->http_status, 409);

        /* the record: the new label, the pairing descr and key unchanged */
        det = NULL;
        assert_int_equal(ehem_key_get(g_ctx, val->kid, &det), EHEM_OK);
        assert_non_null(det->label);
        assert_string_equal(det->label, renamed);
        assert_non_null(det->descr);
        assert_int_equal(det->descr_len, 6 + 32);
        assert_memory_equal(det->descr, "EXTAID", 6);
        assert_memory_equal(det->descr + 6, pid_src.pub, 32);
        assert_int_equal(det->pubkey_len, 32);
        assert_memory_equal(det->pubkey, identity.pub, 32);
        ehem_key_details_free(det);
        det = NULL;
    }

    /* --- mac: liveness proof verified locally ----------------------------- */
    ehem_sim_keypair mac_eph;
    assert_int_equal(ehem_sim_keypair_gen(&mac_eph), 0);
    char *mac_epk_b64 = ehem_sim_b64(mac_eph.pub, 32);
    ehem_ext_mac_info *mac = NULL;
    assert_int_equal(ehem_ext_mac(g_ctx, mac_epk_b64, &mac), EHEM_OK);
    assert_non_null(mac);
    assert_string_equal(mac->eid, init->eid);

    uint8_t nonce_raw[32], mac_key[32], mac_tag[32];
    assert_int_equal(ehem_sim_b64_key(mac->nonce, nonce_raw), 0);
    /* eid and nonce are STANDARD base64 with padding: byte-equal to the
     * shim's std-b64 re-encoding of the decoded bytes (code and mac are
     * compared the same way). */
    {
        char *eid_std = ehem_sim_b64(eid_raw, 32);
        char *nonce_std = ehem_sim_b64(nonce_raw, 32);
        assert_non_null(eid_std);
        assert_non_null(nonce_std);
        assert_string_equal(init->eid, eid_std);
        assert_string_equal(mac->nonce, nonce_std);
        free(eid_std);
        free(nonce_std);
    }
    assert_int_equal(ehem_sim_shared(&mac_eph, eid_raw, mac_key), 0);
    assert_int_equal(ehem_hmac_sha256(mac_key, 32, nonce_raw, 32, mac_tag),
                     EHEM_OK);
    char *mac_expect = ehem_sim_b64(mac_tag, 32);
    assert_non_null(mac_expect);
    assert_string_equal(mac->mac, mac_expect);
    free(mac_expect);

    ehem_ext_mac_free(mac);
    free(mac_epk_b64);
    free(reply2);
    free(pid2_b64);
    ehem_ext_init_free(init2);
    ehem_ext_validate_free(val);
    free(reply);
    free(pid_b64);
    ehem_ext_init_free(init);
}

static int setup(void **state)
{
    (void)state;
    memset(&g_reg, 0, sizeof g_reg);
    if (ehem_test_ctx(&g_ctx) != EHEM_OK) {
        return -1;
    }
    if (ehem_login(g_ctx, ehem_test_passphrase()) != EHEM_OK) {
        return -1;
    }
    return 0;
}

static int teardown(void **state)
{
    (void)state;
    ehem_test_cleanup(g_ctx, &g_reg);
    ehem_ctx_destroy(g_ctx);
    g_ctx = NULL;
    return 0;
}

int main(void)
{
    ehem_require_test_url();   /* skip, firmware gate, optional reboot */
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return 77;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_pair_validate_mac_cycle,
                                        setup, teardown),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
