/*
 * test_keytype.c — the key-type classifier (src/keytype.c), pure/offline.
 *
 * verifies: REQ-KEY-006 (every documented bare algorithm name and the four
 *           live-observed flag-set strings classify to the correct family,
 *           modes, and roles; unknown tokens are skipped without error; size
 *           metadata matches the wire reality — compressed-x963 NIST pubkeys,
 *           and the EXACT signature length sig_len of every signing family:
 *           raw r || s ECDSA 64 / 96 / 132 / 64 (firmware 1.3.x, decision
 *           D6), Ed25519 64, Ed448 114, ML-DSA 2420 / 3309 / 4627 per
 *           RFC 8032 / FIPS 204, 0 for every family that cannot sign; the
 *           2.0 struct is family, modes, roles, pubkey_len, sig_len — the
 *           1.x DER flag and DER maximum are gone; the firmware 1.3.1
 *           vocabulary: the SHA1 family, the ECDH_RAW / HPKE mode bits and
 *           the PQC role bit, each set exactly when its token is present;
 *           EHEM_KEY_FAMILY_HMAC_SHA1 appended after every 1.x value, which
 *           keeps its number)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/keymgmt.h"

/*
 * Compile-time: every 1.x family value keeps its number (the enum is
 * append-only, REQ-KEY-006 rev 2 / decision D16) and the 2.0 family
 * EHEM_KEY_FAMILY_HMAC_SHA1 comes right after the last 1.x value. C99 has no
 * _Static_assert, so a negative array size fails the build instead.
 */
#define FAMILY_PINNED(name, value) \
    typedef char family_pinned_##name[(EHEM_KEY_FAMILY_##name == (value)) ? 1 : -1]
FAMILY_PINNED(UNKNOWN, 0);
FAMILY_PINNED(SECP256R1, 1);
FAMILY_PINNED(SECP384R1, 2);
FAMILY_PINNED(SECP521R1, 3);
FAMILY_PINNED(SECP256K1, 4);
FAMILY_PINNED(ED25519, 5);
FAMILY_PINNED(ED448, 6);
FAMILY_PINNED(CURVE25519, 7);
FAMILY_PINNED(CURVE448, 8);
FAMILY_PINNED(AES128, 9);
FAMILY_PINNED(AES192, 10);
FAMILY_PINNED(AES256, 11);
FAMILY_PINNED(HMAC_SHA2_256, 12);
FAMILY_PINNED(HMAC_SHA2_384, 13);
FAMILY_PINNED(HMAC_SHA2_512, 14);
FAMILY_PINNED(HMAC_SHA3_256, 15);
FAMILY_PINNED(HMAC_SHA3_384, 16);
FAMILY_PINNED(HMAC_SHA3_512, 17);
FAMILY_PINNED(MLKEM512, 18);
FAMILY_PINNED(MLKEM768, 19);
FAMILY_PINNED(MLKEM1024, 20);
FAMILY_PINNED(MLDSA44, 21);
FAMILY_PINNED(MLDSA65, 22);
FAMILY_PINNED(MLDSA87, 23);
FAMILY_PINNED(CERT, 24);
FAMILY_PINNED(DER_PKEY, 25);
FAMILY_PINNED(HMAC_SHA1, EHEM_KEY_FAMILY_DER_PKEY + 1);

/* The 1.3.1 bits (decision D16): ECDH_RAW = mode bit 2, HPKE = mode bit 3,
 * PQC = role bit 4; the 1.x bits unchanged. */
typedef char mode_bits_pinned[(EHEM_KEY_MODE_EXDSA == 1u &&
                               EHEM_KEY_MODE_ECDH == 2u &&
                               EHEM_KEY_MODE_ECDH_RAW == 4u &&
                               EHEM_KEY_MODE_HPKE == 8u) ? 1 : -1];
typedef char role_bits_pinned[(EHEM_KEY_ROLE_ATT == 1u &&
                               EHEM_KEY_ROLE_PKEY == 2u &&
                               EHEM_KEY_ROLE_CERT == 4u &&
                               EHEM_KEY_ROLE_GENERIC_DER == 8u &&
                               EHEM_KEY_ROLE_PQC == 16u) ? 1 : -1];

/* Parse `str` and assert the full size facts. */
static void expect_info(const char *str, ehem_key_family family,
                        size_t pubkey_len, size_t sig_len)
{
    ehem_key_type_info info;
    assert_int_equal(ehem_key_type_parse(str, &info), EHEM_OK);
    assert_int_equal(info.family, family);
    assert_int_equal(info.pubkey_len, pubkey_len);
    assert_int_equal(info.sig_len, sig_len);
}

/* --- every bare name: the 24 creatable types + CERT / DER_PKEY ------------- */
static void test_bare_names(void **state)
{
    (void)state;
    /* ECDSA: raw r || s, 2 x the curve size (OAS 11949-11953). */
    expect_info("SECP256R1", EHEM_KEY_FAMILY_SECP256R1, 33, 64);
    expect_info("SECP384R1", EHEM_KEY_FAMILY_SECP384R1, 49, 96);
    expect_info("SECP521R1", EHEM_KEY_FAMILY_SECP521R1, 67, 132);
    expect_info("SECP256K1", EHEM_KEY_FAMILY_SECP256K1, 33, 64);
    expect_info("ED25519", EHEM_KEY_FAMILY_ED25519, 32, 64);
    expect_info("ED448", EHEM_KEY_FAMILY_ED448, 57, 114);
    expect_info("CURVE25519", EHEM_KEY_FAMILY_CURVE25519, 32, 0);
    expect_info("CURVE448", EHEM_KEY_FAMILY_CURVE448, 56, 0);
    expect_info("AES128", EHEM_KEY_FAMILY_AES128, 0, 0);
    expect_info("AES192", EHEM_KEY_FAMILY_AES192, 0, 0);
    expect_info("AES256", EHEM_KEY_FAMILY_AES256, 0, 0);
    expect_info("SHA2-256", EHEM_KEY_FAMILY_HMAC_SHA2_256, 0, 0);
    expect_info("SHA2-384", EHEM_KEY_FAMILY_HMAC_SHA2_384, 0, 0);
    expect_info("SHA2-512", EHEM_KEY_FAMILY_HMAC_SHA2_512, 0, 0);
    expect_info("SHA3-256", EHEM_KEY_FAMILY_HMAC_SHA3_256, 0, 0);
    expect_info("SHA3-384", EHEM_KEY_FAMILY_HMAC_SHA3_384, 0, 0);
    expect_info("SHA3-512", EHEM_KEY_FAMILY_HMAC_SHA3_512, 0, 0);
    expect_info("SHA1", EHEM_KEY_FAMILY_HMAC_SHA1, 0, 0);   /* the OTP seed */
    expect_info("MLKEM512", EHEM_KEY_FAMILY_MLKEM512, 800, 0);
    expect_info("MLKEM768", EHEM_KEY_FAMILY_MLKEM768, 1184, 0);
    expect_info("MLKEM1024", EHEM_KEY_FAMILY_MLKEM1024, 1568, 0);
    expect_info("MLDSA44", EHEM_KEY_FAMILY_MLDSA44, 1312, 2420);
    expect_info("MLDSA65", EHEM_KEY_FAMILY_MLDSA65, 1952, 3309);
    expect_info("MLDSA87", EHEM_KEY_FAMILY_MLDSA87, 2592, 4627);
    expect_info("CERT", EHEM_KEY_FAMILY_CERT, 0, 0);
    expect_info("DER_PKEY", EHEM_KEY_FAMILY_DER_PKEY, 0, 0);
}

/* --- the four flag-set strings observed live (my.ence.do, fw v1.2.2) ------- */
static void test_live_flag_sets(void **state)
{
    (void)state;
    ehem_key_type_info info;

    assert_int_equal(ehem_key_type_parse("ATT,PKEY,ECDH,ExDSA,SECP256R1",
                                         &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_SECP256R1);
    assert_int_equal(info.modes, EHEM_KEY_MODE_ECDH | EHEM_KEY_MODE_EXDSA);
    assert_int_equal(info.roles, EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);
    assert_int_equal(info.pubkey_len, 33);
    assert_int_equal(info.sig_len, 64);       /* raw r || s, not DER 72 */

    assert_int_equal(ehem_key_type_parse("PKEY,GENERIC_DER", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_DER_PKEY);
    assert_int_equal(info.modes, 0);
    assert_int_equal(info.roles,
                     EHEM_KEY_ROLE_PKEY | EHEM_KEY_ROLE_GENERIC_DER);

    assert_int_equal(ehem_key_type_parse("CERT,GENERIC_DER", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_CERT);
    assert_int_equal(info.roles,
                     EHEM_KEY_ROLE_CERT | EHEM_KEY_ROLE_GENERIC_DER);

    assert_int_equal(ehem_key_type_parse("ECDH,CURVE25519", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_CURVE25519);
    assert_int_equal(info.modes, EHEM_KEY_MODE_ECDH);
    assert_int_equal(info.roles, 0);
    assert_int_equal(info.pubkey_len, 32);
    assert_int_equal(info.sig_len, 0);
}

/* Parse `str` and assert family + exact mode / role bits. */
static void expect_flags(const char *str, ehem_key_family family,
                         unsigned modes, unsigned roles)
{
    ehem_key_type_info info;
    assert_int_equal(ehem_key_type_parse(str, &info), EHEM_OK);
    assert_int_equal(info.family, family);
    assert_int_equal(info.modes, modes);
    assert_int_equal(info.roles, roles);
}

/* --- the firmware 1.3.1 flag-set vocabulary (OAS 1.3.1 11227-11280) -------- */
static void test_fw131_flag_sets(void **state)
{
    (void)state;
    ehem_key_type_info info;

    /* The SHA1 OTP seed: created (ATT) and bare (derived). */
    expect_flags("ATT,SHA1", EHEM_KEY_FAMILY_HMAC_SHA1, 0, EHEM_KEY_ROLE_ATT);
    expect_flags("SHA1", EHEM_KEY_FAMILY_HMAC_SHA1, 0, 0);

    /* ECDH_RAW: only ever with ECDH, which precedes it (OAS 11270-11273). */
    expect_flags("ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1",
                 EHEM_KEY_FAMILY_SECP256R1,
                 EHEM_KEY_MODE_ECDH | EHEM_KEY_MODE_ECDH_RAW |
                     EHEM_KEY_MODE_EXDSA,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);
    expect_flags("ATT,PKEY,ECDH,ECDH_RAW,SECP256R1", EHEM_KEY_FAMILY_SECP256R1,
                 EHEM_KEY_MODE_ECDH | EHEM_KEY_MODE_ECDH_RAW,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);

    /* A NIST key created without a mode has no usage flag (OAS 4743-4745). */
    expect_flags("ATT,PKEY,SECP256R1", EHEM_KEY_FAMILY_SECP256R1, 0,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);

    /* HPKE-only keys: neither ECDH nor ExDSA. */
    expect_flags("ATT,PKEY,HPKE,CURVE25519", EHEM_KEY_FAMILY_CURVE25519,
                 EHEM_KEY_MODE_HPKE, EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);
    expect_flags("ATT,PKEY,PQC,HPKE,MLKEM768", EHEM_KEY_FAMILY_MLKEM768,
                 EHEM_KEY_MODE_HPKE,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY | EHEM_KEY_ROLE_PQC);
    assert_int_equal(ehem_key_type_parse("ATT,PKEY,PQC,HPKE,MLKEM768", &info),
                     EHEM_OK);
    assert_int_equal(info.pubkey_len, 1184);
    assert_int_equal(info.sig_len, 0);

    /* PQC role; ML-DSA keys carry no ExDSA flag — sig_len tells signability. */
    expect_flags("ATT,PKEY,PQC,MLDSA65", EHEM_KEY_FAMILY_MLDSA65, 0,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY | EHEM_KEY_ROLE_PQC);
    assert_int_equal(ehem_key_type_parse("ATT,PKEY,PQC,MLDSA65", &info),
                     EHEM_OK);
    assert_int_equal(info.sig_len, 3309);
    assert_int_equal(info.pubkey_len, 1952);
    /* An imported PQC public key: PQC without ATT / PKEY. */
    expect_flags("PQC,MLDSA44", EHEM_KEY_FAMILY_MLDSA44, 0, EHEM_KEY_ROLE_PQC);

    /* An imported key or a pairing record: ECDH, no role. */
    expect_flags("ECDH,CURVE25519", EHEM_KEY_FAMILY_CURVE25519,
                 EHEM_KEY_MODE_ECDH, 0);
    /* An imported ED25519 key with mode ECDH (OAS 5033-5035). */
    expect_flags("ECDH,ExDSA,ED25519", EHEM_KEY_FAMILY_ED25519,
                 EHEM_KEY_MODE_ECDH | EHEM_KEY_MODE_EXDSA, 0);
    /* A derived symmetric key: the bare name, no flag (OAS 5169). */
    expect_flags("AES256", EHEM_KEY_FAMILY_AES256, 0, 0);

    /* The DER records of 1.3.1. */
    expect_flags("ATT,PKEY,GENERIC_DER", EHEM_KEY_FAMILY_DER_PKEY, 0,
                 EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY |
                     EHEM_KEY_ROLE_GENERIC_DER);
    expect_flags("CERT,GENERIC_DER", EHEM_KEY_FAMILY_CERT, 0,
                 EHEM_KEY_ROLE_CERT | EHEM_KEY_ROLE_GENERIC_DER);

    /* An unknown subtype leaves the name empty (OAS 11278-11279). */
    expect_flags("PKEY,", EHEM_KEY_FAMILY_UNKNOWN, 0, EHEM_KEY_ROLE_PKEY);
    assert_int_equal(ehem_key_type_parse("PKEY,", &info), EHEM_OK);
    assert_int_equal(info.pubkey_len, 0);
    assert_int_equal(info.sig_len, 0);

    /* A prefix of a new token is not that token. */
    expect_flags("ECDH_RA,HPK,PQ,SECP384R1", EHEM_KEY_FAMILY_SECP384R1, 0, 0);
}

/* --- tolerance: unknown tokens skipped, order never matters ---------------- */
static void test_tolerant_parsing(void **state)
{
    (void)state;
    ehem_key_type_info info;

    /* A token the firmware might add later must not disturb the known ones. */
    assert_int_equal(ehem_key_type_parse("NEWFLAG,ED25519", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_ED25519);
    assert_int_equal(info.modes, 0);
    assert_int_equal(info.roles, 0);
    assert_int_equal(info.sig_len, 64);

    /* No recognizable algorithm: family unknown, still EHEM_OK. */
    assert_int_equal(ehem_key_type_parse("FOO,BAR", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_UNKNOWN);
    assert_int_equal(info.pubkey_len, 0);
    assert_int_equal(info.sig_len, 0);

    /* Empty string and stray commas are harmless. */
    assert_int_equal(ehem_key_type_parse("", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_UNKNOWN);
    assert_int_equal(ehem_key_type_parse(",ED25519,", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_ED25519);

    /* Token order must not change DER-container resolution. */
    assert_int_equal(ehem_key_type_parse("GENERIC_DER,CERT", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_CERT);
    assert_int_equal(ehem_key_type_parse("GENERIC_DER,PKEY", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_DER_PKEY);

    /* A prefix of a known token is NOT that token. */
    assert_int_equal(ehem_key_type_parse("SECP256", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_UNKNOWN);

    /* NULL arguments are the only error. */
    assert_int_equal(ehem_key_type_parse(NULL, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_key_type_parse("ED25519", NULL), EHEM_ERR_ARG);
}

/* --- the 2.0 struct: exactly family, modes, roles, pubkey_len, sig_len -------
 * 1.x carried a DER maximum and an `int` DER flag after pubkey_len; 2.0 has
 * one exact length, `sig_len`, as the LAST member (the two 1.x member names
 * no longer compile — the deliberate break of decision D6). The layout is
 * caller-allocated and fixed for all of 2.x (REQ-API-012). */
static void test_struct_layout(void **state)
{
    (void)state;
    ehem_key_type_info info;

    assert_int_equal(offsetof(ehem_key_type_info, family), 0);
    assert_true(offsetof(ehem_key_type_info, modes) >=
                sizeof(ehem_key_family));
    assert_true(offsetof(ehem_key_type_info, roles) >
                offsetof(ehem_key_type_info, modes));
    assert_true(offsetof(ehem_key_type_info, pubkey_len) >
                offsetof(ehem_key_type_info, roles));
    assert_int_equal(offsetof(ehem_key_type_info, sig_len),
                     offsetof(ehem_key_type_info, pubkey_len) + sizeof(size_t));
    /* Nothing after sig_len: the 1.x trailing int flag is gone. */
    assert_int_equal(sizeof(ehem_key_type_info),
                     offsetof(ehem_key_type_info, sig_len) + sizeof(size_t));

    /* Every member is written: a parse over a dirty struct leaves no
     * stale byte behind (the classifier clears the whole struct). */
    memset(&info, 0xA5, sizeof info);
    assert_int_equal(ehem_key_type_parse("SECP384R1", &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_SECP384R1);
    assert_int_equal(info.modes, 0);
    assert_int_equal(info.roles, 0);
    assert_int_equal(info.pubkey_len, 49);
    assert_int_equal(info.sig_len, 96);
}

/* --- display names ---------------------------------------------------------- */
static void test_family_str(void **state)
{
    (void)state;
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_SECP256R1),
                        "SECP256R1");
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_ED25519),
                        "ED25519");
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_HMAC_SHA2_256),
                        "SHA2-256");
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_CERT), "CERT");
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_HMAC_SHA1), "SHA1");
    assert_string_equal(ehem_key_family_str(EHEM_KEY_FAMILY_UNKNOWN),
                        "unknown");
    assert_string_equal(ehem_key_family_str((ehem_key_family)999), "unknown");
    /* HMAC_SHA1 is the last family: the value after it has no name. */
    assert_string_equal(
        ehem_key_family_str((ehem_key_family)(EHEM_KEY_FAMILY_HMAC_SHA1 + 1)),
        "unknown");

    /* Round-trip: every family's display name parses back to itself — the
     * 2.0 SHA1 family included. */
    for (int f = EHEM_KEY_FAMILY_SECP256R1; f <= EHEM_KEY_FAMILY_HMAC_SHA1;
         f++) {
        ehem_key_type_info info;
        assert_int_equal(
            ehem_key_type_parse(ehem_key_family_str((ehem_key_family)f),
                                &info), EHEM_OK);
        assert_int_equal(info.family, f);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_bare_names),
        cmocka_unit_test(test_live_flag_sets),
        cmocka_unit_test(test_fw131_flag_sets),
        cmocka_unit_test(test_tolerant_parsing),
        cmocka_unit_test(test_struct_layout),
        cmocka_unit_test(test_family_str),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
