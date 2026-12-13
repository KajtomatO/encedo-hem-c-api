/*
 * test_otp_ref.c — the reference helpers the KDF / OTP live tests judge the
 * device with, proven offline first: crypto_ref's ref_hmac and kdf_ref.c's
 * SP 800-108 counter mode, HOTP and TOTP, on the build's crypto backend.
 *
 * supports: REQ-OPS-011, REQ-OPS-012 (a helper self-check, not a binding
 *           test):
 *           - ref_hmac: RFC 2202 / RFC 4231 test case 1 (HMAC-SHA-1 / 256 /
 *             384 / 512, key 20 x 0x0b, "Hi There"), and the RFC 4226
 *             Appendix D HMAC-SHA-1 of count 0;
 *           - ref_hotp: RFC 4226 Appendix D, seed "12345678901234567890",
 *             counters 0..9 → 755224, 287082, …, 520489;
 *           - ref_totp: RFC 6238 Appendix B, all 18 rows (SHA-1 / 256 / 512,
 *             8 digits, period 30) — T = 59 → 94287082 (SHA-1) — with the
 *             step T;
 *           - ref_sp800_108_counter: fixed vectors computed with Python's
 *             stdlib hmac (HMAC-SHA-256 40 B — two blocks —, HMAC-SHA-512
 *             128 B, HMAC-SHA-384 16 B with no info), the first block equal
 *             to one HMAC over [1]32 ‖ info ‖ [L]32, and — on OpenSSL — equal
 *             to the library's KBKDF (counter mode, label ‖ 0x00 ‖ context)
 *             at 16 / 32 / 33 / 64 / 128 B for SHA-256 / 384 / 512;
 *             CRYPTO_REF_UNSUPPORTED (wolfSSL) is printed and skipped.
 * No crypto library header (the tests_backend_free gate).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "crypto_ref.h"
#include "kdf_ref.h"

/* Hex string → bytes (test data only). */
static size_t unhex(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex) / 2;
    size_t i;
    assert_true(n <= cap);
    for (i = 0; i < n; i++) {
        unsigned v = 0;
        assert_int_equal(sscanf(hex + 2 * i, "%2x", &v), 1);
        out[i] = (uint8_t)v;
    }
    return n;
}

/* ref_hmac on RFC 2202 / 4231 test case 1, and the RFC 4226 Appendix D
 * HMAC-SHA-1 of count 0. */
static void test_ref_hmac_vectors(void **state)
{
    static const struct {
        ref_hash    h;
        const char *mac;
    } TC1[] = {
        { REF_SHA1,   "b617318655057264e28bc0b6fb378c8ef146be00" },
        { REF_SHA256, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7" },
        { REF_SHA384, "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
                      "faea9ea9076ede7f4af152e8b2fa9cb6" },
        { REF_SHA512, "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                      "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" },
    };
    static const uint8_t SEED[] = "12345678901234567890";
    uint8_t key[20];
    uint8_t mac[64], want[64];
    uint8_t c0[8] = { 0 };
    size_t i;

    (void)state;
    memset(key, 0x0b, sizeof key);
    for (i = 0; i < sizeof TC1 / sizeof TC1[0]; i++) {
        size_t n = unhex(TC1[i].mac, want, sizeof want);
        int rc = ref_hmac(TC1[i].h, key, sizeof key,
                          (const uint8_t *)"Hi There", 8, mac);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("SKIP: %s has no HMAC hash %d\n", ref_backend(),
                   (int)TC1[i].h);
            continue;
        }
        assert_int_equal(rc, 0);
        assert_int_equal((int)ref_hash_len(TC1[i].h), (int)n);
        assert_memory_equal(mac, want, n);
    }
    unhex("cc93cf18508d94934c64b65d8ba7667fb7cde4b0", want, sizeof want);
    assert_int_equal(ref_hmac(REF_SHA1, SEED, 20, c0, sizeof c0, mac), 0);
    assert_memory_equal(mac, want, 20);
    assert_int_equal((int)ref_hash_len((ref_hash)99), 0);
}

/* RFC 4226 Appendix D. */
static void test_ref_hotp_rfc4226(void **state)
{
    static const char *const WANT[10] = {
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489",
    };
    static const uint8_t SEED[] = "12345678901234567890";
    char code[REF_OTP_CODE_SIZE];
    uint64_t c;

    (void)state;
    for (c = 0; c < 10; c++) {
        assert_int_equal(ref_hotp(REF_SHA1, SEED, 20, c, 6, code), 0);
        assert_string_equal(code, WANT[c]);
    }
    /* 8 digits of count 0 keep the same low six. */
    assert_int_equal(ref_hotp(REF_SHA1, SEED, 20, 0, 8, code), 0);
    assert_int_equal((int)strlen(code), 8);
    assert_string_equal(code + 2, "755224");
    assert_int_equal(ref_hotp(REF_SHA1, SEED, 20, 0, 9, code), -1);
    assert_int_equal(ref_hotp(REF_SHA1, SEED, 20, 0, 0, code), -1);
}

/* RFC 6238 Appendix B: every row, 8 digits, period 30. */
static void test_ref_totp_rfc6238(void **state)
{
    static const uint8_t K20[] = "12345678901234567890";
    static const uint8_t K32[] = "12345678901234567890123456789012";
    static const uint8_t K64[] =
        "1234567890123456789012345678901234567890123456789012345678901234";
    static const struct {
        uint64_t    time;
        uint64_t    step;
        const char *sha1, *sha256, *sha512;
    } ROWS[] = {
        { 59u,          1u,          "94287082", "46119246", "90693936" },
        { 1111111109u,  37037036u,   "07081804", "68084774", "25091201" },
        { 1111111111u,  37037037u,   "14050471", "67062674", "99943326" },
        { 1234567890u,  41152263u,   "89005924", "91819424", "93441116" },
        { 2000000000u,  66666666u,   "69279037", "90698825", "38618901" },
        { UINT64_C(20000000000), 666666666u,
                                     "65353130", "77737706", "47863826" },
    };
    char code[REF_OTP_CODE_SIZE];
    uint64_t step = 0;
    size_t i;

    (void)state;
    for (i = 0; i < sizeof ROWS / sizeof ROWS[0]; i++) {
        int rc;
        assert_int_equal(ref_totp(REF_SHA1, K20, 20, ROWS[i].time, 30, 8,
                                  code, &step), 0);
        assert_string_equal(code, ROWS[i].sha1);
        assert_true(step == ROWS[i].step);
        assert_int_equal(ref_totp(REF_SHA256, K32, 32, ROWS[i].time, 30, 8,
                                  code, NULL), 0);
        assert_string_equal(code, ROWS[i].sha256);
        rc = ref_totp(REF_SHA512, K64, 64, ROWS[i].time, 30, 8, code, NULL);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("SKIP: %s has no SHA-512\n", ref_backend());
            continue;
        }
        assert_int_equal(rc, 0);
        assert_string_equal(code, ROWS[i].sha512);
    }
    assert_int_equal(ref_totp(REF_SHA1, K20, 20, 59, 0, 6, code, NULL), -1);
}

/* SP 800-108 counter mode: fixed vectors (Python hashlib / hmac), the first
 * block by hand, and OpenSSL's own KBKDF where the backend has one. */
static void test_ref_sp800_108(void **state)
{
    static const uint8_t INFO[] = "label\0context";   /* 13 B with the 0x00 */
    static const char W256_40[] =
        "c5115a8e2c9cf655fabbfecbe725e440a9838838f5b46130c654f368f780edd6"
        "50d532c0fdeb6a35";
    static const char W512_128[] =
        "e0a6c920a5d2313c0acd673bca836655aab1754a5e0a9f6cb5cb9ed9fe5498d1"
        "350fb22268a26ec6573fb473f62ab621a9630d630c85498aaa7d7020d70c37e9"
        "1ee175ad43a7e2ffa04f02bc2a783ace4ccfbe9faeddbb6adea6fd979792245"
        "005b2763eed344359313dd705762d82df8ab6b6817ab957da284b64f7b4dd9b61";
    static const char W384_16[] = "1239b24768c5219dfdae007c328db153";
    static const size_t LENS[] = { 16, 32, 33, 64, 128 };
    static const ref_hash HS[] = { REF_SHA256, REF_SHA384, REF_SHA512 };
    uint8_t key[64];
    uint8_t out[128], want[128], lib[128];
    uint8_t one[4 + 13 + 4];
    size_t i, j, n;
    int rc;

    (void)state;
    for (i = 0; i < sizeof key; i++) {
        key[i] = (uint8_t)i;
    }
    n = unhex(W256_40, want, sizeof want);
    assert_int_equal(ref_sp800_108_counter(REF_SHA256, key, 32, INFO, 13, out,
                                           n), 0);
    assert_memory_equal(out, want, n);
    n = unhex(W384_16, want, sizeof want);
    assert_int_equal(ref_sp800_108_counter(REF_SHA384, key, 48, NULL, 0, out,
                                           n), 0);
    assert_memory_equal(out, want, n);
    n = unhex(W512_128, want, sizeof want);
    rc = ref_sp800_108_counter(REF_SHA512, key, 64, INFO, 13, out, n);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("SKIP: %s has no SHA-512\n", ref_backend());
    } else {
        assert_int_equal(rc, 0);
        assert_memory_equal(out, want, n);
    }

    /* Block 1 of a 32-byte output is HMAC(key, [1]32 ‖ info ‖ [256]32). */
    memcpy(one, "\x00\x00\x00\x01", 4);
    memcpy(one + 4, INFO, 13);
    memcpy(one + 17, "\x00\x00\x01\x00", 4);
    assert_int_equal(ref_hmac(REF_SHA256, key, 32, one, sizeof one, want), 0);
    assert_int_equal(ref_sp800_108_counter(REF_SHA256, key, 32, INFO, 13, out,
                                           32), 0);
    assert_memory_equal(out, want, 32);

    /* Argument refusals. */
    assert_int_equal(ref_sp800_108_counter(REF_SHA256, key, 32, NULL, 1, out,
                                           32), -1);
    assert_int_equal(ref_sp800_108_counter(REF_SHA256, key, 32, INFO, 13, out,
                                           0), -1);

    /* The library's KBKDF (OpenSSL), label "label", context "context". */
    rc = ref_kbkdf_counter_hmac(REF_SHA256, key, 32,
                                (const uint8_t *)"label", 5,
                                (const uint8_t *)"context", 7, lib, 16);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("SKIP: %s has no SP 800-108 KBKDF — the library cross-check "
               "is left out (the fixed vectors above stand)\n", ref_backend());
        return;
    }
    assert_int_equal(rc, 0);
    for (i = 0; i < sizeof HS / sizeof HS[0]; i++) {
        size_t klen = ref_hash_len(HS[i]);
        for (j = 0; j < sizeof LENS / sizeof LENS[0]; j++) {
            memset(lib, 0, sizeof lib);
            assert_int_equal(ref_kbkdf_counter_hmac(HS[i], key, klen,
                                                    (const uint8_t *)"label",
                                                    5,
                                                    (const uint8_t *)"context",
                                                    7, lib, LENS[j]), 0);
            assert_int_equal(ref_sp800_108_counter(HS[i], key, klen, INFO, 13,
                                                   out, LENS[j]), 0);
            assert_memory_equal(out, lib, LENS[j]);
        }
    }
    printf("%s KBKDF (counter, HMAC-SHA-256 / 384 / 512, 16..128 B) equals "
           "kdf_ref\n", ref_backend());
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ref_hmac_vectors),
        cmocka_unit_test(test_ref_hotp_rfc4226),
        cmocka_unit_test(test_ref_totp_rfc6238),
        cmocka_unit_test(test_ref_sp800_108),
    };
    printf("reference crypto: %s\n", ref_backend());
    return cmocka_run_group_tests(tests, NULL, NULL);
}
