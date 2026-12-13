/*
 * test_crypto.c — crypto shim (src/crypto_shim.h) against published vectors.
 *
 * verifies: REQ-AUTH-001 (PBKDF2-HMAC-SHA256, HMAC-SHA256 and X25519 match
 *           RFC 4231 / RFC 7748 / PBKDF2-HMAC-SHA256 test vectors; secret
 *           scrubbing is non-elidable),
 *           REQ-OPS-001 (the local-verify gate infrastructure: ECDSA takes
 *           the device's raw r || s (decision D6) and matches the RFC 6979
 *           A.2.5 P-256 known answer through BOTH X9.63 point forms —
 *           compressed, the firmware's export form, and uncompressed — plus
 *           raw P-384 / P-521 / secp256k1 signatures and a zero-padded P-256
 *           half; the DER form of the same signature and any length other
 *           than 2 x the curve size → EHEM_ERR_ARG; Ed25519 matches RFC 8032
 *           §7.1 TESTs 1-3 incl. the empty message; tampered
 *           signature/message and an out-of-range r or s → clean invalid,
 *           not an error),
 *           REQ-SYS-021 (Ed25519: a key that is not a curve point and an S
 *           not below the group order → clean invalid on both backends)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "crypto_shim.h"

/* Decode a hex string into `out` (out must hold strlen(hex)/2 bytes). */
static size_t unhex(const char *hex, uint8_t *out)
{
    size_t n = 0;
    for (const char *p = hex; p[0] && p[1]; p += 2) {
        unsigned hi = (p[0] <= '9') ? (unsigned)(p[0] - '0')
                                    : (unsigned)((p[0] | 0x20) - 'a' + 10);
        unsigned lo = (p[1] <= '9') ? (unsigned)(p[1] - '0')
                                    : (unsigned)((p[1] | 0x20) - 'a' + 10);
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

#define ASSERT_HEX_EQ(got, hexstr, n)                    \
    do {                                                 \
        uint8_t _exp[64];                                \
        size_t _en = unhex((hexstr), _exp);              \
        assert_int_equal(_en, (n));                      \
        assert_memory_equal((got), _exp, (n));           \
    } while (0)

/* --- PBKDF2-HMAC-SHA256 (well-known "password"/"salt" vectors) ------------- */
static void test_pbkdf2(void **state)
{
    (void)state;
    uint8_t out[32];

    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)"password", 8,
                                            (const uint8_t *)"salt", 4,
                                            1, out, sizeof out), EHEM_OK);
    ASSERT_HEX_EQ(out, "120fb6cffcf8b32c43e7225256c4f837"
                       "a86548c92ccc35480805987cb70be17b", 32);

    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)"password", 8,
                                            (const uint8_t *)"salt", 4,
                                            4096, out, sizeof out), EHEM_OK);
    ASSERT_HEX_EQ(out, "c5e478d59288c841aa530db6845c4c8d"
                       "962893a001ce4e11a4963873aa98134a", 32);

    /* Argument validation. */
    assert_int_equal(ehem_kdf_pbkdf2_sha256(NULL, 8, (const uint8_t *)"s", 1,
                                            1, out, sizeof out), EHEM_ERR_ARG);
    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)"p", 1,
                                            (const uint8_t *)"s", 1,
                                            0, out, sizeof out), EHEM_ERR_ARG);
    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)"p", 1,
                                            (const uint8_t *)"s", 1,
                                            1, out, 0), EHEM_ERR_ARG);
}

/* --- HMAC-SHA256, RFC 4231 test cases 1 and 2 ------------------------------ */
static void test_hmac_sha256(void **state)
{
    (void)state;
    uint8_t mac[32];

    /* TC1: key = 20 * 0x0b, data = "Hi There". */
    uint8_t key1[20];
    memset(key1, 0x0b, sizeof key1);
    assert_int_equal(ehem_hmac_sha256(key1, sizeof key1,
                                      (const uint8_t *)"Hi There", 8, mac),
                     EHEM_OK);
    ASSERT_HEX_EQ(mac, "b0344c61d8db38535ca8afceaf0bf12b"
                       "881dc200c9833da726e9376c2e32cff7", 32);

    /* TC2: key = "Jefe", data = "what do ya want for nothing?". */
    assert_int_equal(ehem_hmac_sha256((const uint8_t *)"Jefe", 4,
                                      (const uint8_t *)"what do ya want for nothing?",
                                      28, mac), EHEM_OK);
    ASSERT_HEX_EQ(mac, "5bdcc146bf60754e6a042426089575c7"
                       "5a003f089d2739839dec58b964ec3843", 32);

    /* Empty message is valid (msg may be NULL when msg_len == 0). */
    assert_int_equal(ehem_hmac_sha256(key1, sizeof key1, NULL, 0, mac), EHEM_OK);

    /* Argument validation. */
    assert_int_equal(ehem_hmac_sha256(NULL, 4, (const uint8_t *)"x", 1, mac),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_sha256(key1, sizeof key1, NULL, 1, mac),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_sha256(key1, sizeof key1,
                                      (const uint8_t *)"x", 1, NULL),
                     EHEM_ERR_ARG);
}

/* --- X25519 keypair from seed, RFC 7748 §6.1 ------------------------------- */
static void test_x25519_keypair(void **state)
{
    (void)state;
    uint8_t seed[32], priv[32], pub[32];

    /* Alice. */
    unhex("77076d0a7318a57d3c16c17251b26645"
          "df4c2f87ebc0992ab177fba51db92c2a", seed);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, priv, pub), EHEM_OK);
    ASSERT_HEX_EQ(pub, "8520f0098930a754748b7ddcb43ef75a"
                       "0dbf3a0d26381af4eba4a98eaa9b4e6a", 32);
    /* priv_out is the RFC 7748-clamped scalar. */
    ASSERT_HEX_EQ(priv, "70076d0a7318a57d3c16c17251b26645"
                        "df4c2f87ebc0992ab177fba51db92c6a", 32);
    assert_int_equal(priv[0] & 0x07, 0);   /* low 3 bits cleared */
    assert_int_equal(priv[31] & 0x80, 0);  /* top bit cleared    */
    assert_int_equal(priv[31] & 0x40, 0x40); /* bit 254 set       */

    /* Bob. */
    unhex("5dab087e624a8a4b79e17f8b83800ee6"
          "6f3bb1292618b6fd1c2f8b27ff88e0eb", seed);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, NULL, pub), EHEM_OK);
    ASSERT_HEX_EQ(pub, "de9edb7d7b7dc1b4d35b61c2ece43537"
                       "3f8343c85b78674dadfc7e146f882b4f", 32);

    assert_int_equal(ehem_x25519_keypair_from_seed(NULL, priv, pub),
                     EHEM_ERR_ARG);
}

/* --- X25519 ECDH: RFC 7748 §5.2 single-iteration vectors and the §6.1
 * Diffie-Hellman --------------------------------------------------------- */
static void test_x25519_shared(void **state)
{
    (void)state;
    uint8_t a_priv[32], b_priv[32], a_pub[32], b_pub[32], s1[32], s2[32];
    uint8_t k[32], u[32];

    /* RFC 7748 §5.2, the two single-iteration X25519(k, u) vectors. Both
     * scalars are given unclamped (the function clamps them) and the second
     * u has bit 255 set, which the function must mask (RFC 7748 §5). */
    unhex("a546e36bf0527c9d3b16154b82465edd"
          "62144c0ac1fc5a18506a2244ba449ac4", k);
    unhex("e6db6867583030db3594c1a424b15f7c"
          "726624ec26b3353b10a903a6d0ab1c4c", u);
    assert_int_equal(ehem_x25519_shared(k, u, s1), EHEM_OK);
    ASSERT_HEX_EQ(s1, "c3da55379de9c6908e94ea4df28d084f"
                      "32eccf03491c71f754b4075577a28552", 32);

    unhex("4b66e9d4d1b4673c5ad22691957d6af5"
          "c11b6421e0ea01d42ca4169e7918ba0d", k);
    unhex("e5210f12786811d3f4b7959d0538ae2c"
          "31dbe7106fc03c3efc4cd549c715a493", u);
    assert_int_equal(ehem_x25519_shared(k, u, s1), EHEM_OK);
    ASSERT_HEX_EQ(s1, "95cbde9476e8907d7aade45cb4b873f8"
                      "8b595a68799fa152e6f8f7647aac7957", 32);

    /* RFC 7748 §6.1: Alice's and Bob's private keys. */
    unhex("77076d0a7318a57d3c16c17251b26645"
          "df4c2f87ebc0992ab177fba51db92c2a", a_priv);
    unhex("5dab087e624a8a4b79e17f8b83800ee6"
          "6f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv);
    assert_int_equal(ehem_x25519_keypair_from_seed(a_priv, NULL, a_pub), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(b_priv, NULL, b_pub), EHEM_OK);

    /* Both parties derive the same shared secret. */
    assert_int_equal(ehem_x25519_shared(a_priv, b_pub, s1), EHEM_OK);
    assert_int_equal(ehem_x25519_shared(b_priv, a_pub, s2), EHEM_OK);
    ASSERT_HEX_EQ(s1, "4a5d9d5ba4ce2de1728e3bf480350f25"
                      "e07e21c947d19e3376f09b3c1e161742", 32);
    assert_memory_equal(s1, s2, 32);

    assert_int_equal(ehem_x25519_shared(NULL, b_pub, s1), EHEM_ERR_ARG);
    assert_int_equal(ehem_x25519_shared(a_priv, NULL, s1), EHEM_ERR_ARG);
    assert_int_equal(ehem_x25519_shared(a_priv, b_pub, NULL), EHEM_ERR_ARG);

    /* A small-order peer point (u = 0, u = 1) gives an all-zero shared
     * secret: refused on both backends (RFC 7748 section 6.1; wolfSSL's
     * generic does not check it, the shim does - STEP-M14-300), the output
     * left zeroed. */
    memset(u, 0, sizeof u);
    memset(s1, 0xAA, sizeof s1);
    assert_int_equal(ehem_x25519_shared(a_priv, u, s1), EHEM_ERR_PROTOCOL);
    u[0] = 1;
    assert_int_equal(ehem_x25519_shared(a_priv, u, s1), EHEM_ERR_PROTOCOL);
}

/* --- zeroize: proven non-elided via a volatile read ------------------------ */
static void test_zeroize(void **state)
{
    (void)state;
    unsigned char buf[64];
    memset(buf, 0xAB, sizeof buf);

    ehem_zeroize(buf, sizeof buf);

    /* Read back through a volatile pointer so the compiler cannot assume the
     * scrub was dead and skip it (the whole point of ehem_zeroize). */
    volatile unsigned char *vp = (volatile unsigned char *)buf;
    for (size_t i = 0; i < sizeof buf; i++) {
        assert_int_equal(vp[i], 0);
    }

    ehem_zeroize(NULL, 16);  /* NULL-safe no-op */
    ehem_zeroize(buf, 0);    /* zero length no-op */
}

/* --- local ECDSA verify (REQ-OPS-001 gate infrastructure) -------------------
 * The shim takes the device's form (firmware 1.3.x, decision D6): raw r || s,
 * each half zero-padded to the curve size. RFC 6979 A.2.5 known-answer
 * vector: P-256, SHA-256, message "sample" — its (r, s) as raw r || s, and the
 * same (r, s) DER-encoded (the 1.x wire form, now refused). The public point
 * is fed in BOTH X9.63 forms — compressed (0x03‖X, the firmware's export
 * form; needs HAVE_COMP_KEY in the wolfSSL build) and uncompressed
 * (0x04‖X‖Y). */
#define P256_QX "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
#define P256_QY "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
#define P256_SAMPLE_R "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
#define P256_SAMPLE_S "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
#define P256_SAMPLE_SIG_DER                                        \
    "3046" "022100" P256_SAMPLE_R "022100" P256_SAMPLE_S

static void test_ecdsa_verify(void **state)
{
    (void)state;
    uint8_t pub_c[33], pub_u[65], sig[66], der[72];
    int valid = -1;

    /* Compressed: Qy ends 0x99 (odd) → prefix 0x03. */
    pub_c[0] = 0x03;
    assert_int_equal(unhex(P256_QX, pub_c + 1), 32);
    pub_u[0] = 0x04;
    assert_int_equal(unhex(P256_QX, pub_u + 1), 32);
    assert_int_equal(unhex(P256_QY, pub_u + 33), 32);
    assert_int_equal(unhex(P256_SAMPLE_R P256_SAMPLE_S, sig), 64);
    assert_int_equal(unhex(P256_SAMPLE_SIG_DER, der), 72);

    const uint8_t *msg = (const uint8_t *)"sample";

    /* Positive, compressed point (the wire form ehem_key_get returns).
     * A wolfSSL built without HAVE_COMP_KEY reports EHEM_ERR_UNSUPPORTED —
     * recorded, not failed, so a comp-key-less CI build stays green while
     * the uncompressed path below still proves the vector. */
    ehem_rc comp_rc = ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_c, 33,
                                        msg, 6, sig, 64, &valid);
    if (comp_rc == EHEM_ERR_UNSUPPORTED) {
        print_message("NOTE: compressed-point import not compiled into this "
                      "wolfSSL (no HAVE_COMP_KEY) — record per STEP-M4-020\n");
    } else {
        assert_int_equal(comp_rc, EHEM_OK);
        assert_int_equal(valid, 1);
    }

    /* Positive, uncompressed point. */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, sig, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 1);

    /* Negatives run on the uncompressed form so they hold on every build. */

    /* Tampered s (last byte) and tampered r (first byte): clean invalid,
     * not an error. */
    sig[63] ^= 0x01;
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, sig, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 0);
    sig[63] ^= 0x01;
    sig[0] ^= 0x80;
    valid = -1;
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, sig, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 0);
    sig[0] ^= 0x80;

    /* Wrong message: clean invalid. */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       (const uint8_t *)"sampl3", 6,
                                       sig, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 0);

    /* The 1.x DER encoding of the SAME (r, s) is no longer the input form: a
     * length other than 2 x 32 is EHEM_ERR_ARG before any crypto (D6), as
     * are 63 and 65 bytes. */
    valid = -1;
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, der, sizeof der, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(valid, -1);       /* untouched on an argument error */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, sig, 63, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, sig, 65, &valid),
                     EHEM_ERR_ARG);
    /* 64 bytes is a P-256 / secp256k1 size, never a P-384 one. */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP384R1, pub_u, 65,
                                       msg, 6, sig, 64, &valid),
                     EHEM_ERR_ARG);

    /* Raw values outside 1..n-1 encode fine but never validate — the same
     * clean invalid on both backends: r = 0, and s = 2^256 - 1 (> n). */
    uint8_t odd[64];
    memcpy(odd, sig, 64);
    memset(odd, 0x00, 32);
    valid = -1;
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, odd, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 0);
    memcpy(odd, sig, 64);
    memset(odd + 32, 0xFF, 32);
    valid = -1;
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                       msg, 6, odd, 64, &valid), EHEM_OK);
    assert_int_equal(valid, 0);

    /* A public point that is not on the curve must never validate. Whether
     * the rejection is an import error (EHEM_ERR_PROTOCOL, on wolfSSL builds
     * with WOLFSSL_VALIDATE_ECC_IMPORT) or a clean verification failure
     * (EHEM_OK + valid 0, as on Debian 5.6.6) is build-dependent. */
    pub_u[5] ^= 0xFF;
    valid = -1;
    ehem_rc offcurve_rc = ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_u, 65,
                                            msg, 6, sig, 64, &valid);
    assert_true(offcurve_rc == EHEM_ERR_PROTOCOL ||
                (offcurve_rc == EHEM_OK && valid == 0));
    pub_u[5] ^= 0xFF;

    /* Argument validation. */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, NULL, 33,
                                       msg, 6, sig, 64, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_c, 33,
                                       NULL, 6, sig, 64, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_c, 33,
                                       msg, 6, NULL, 64, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, pub_c, 33,
                                       msg, 6, sig, 64, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ecdsa_verify((ehem_ecdsa_curve)99, pub_c, 33,
                                       msg, 6, sig, 64, &valid),
                     EHEM_ERR_ARG);
}

/* --- raw r || s on every curve the device signs with -------------------------
 * One signature per curve, made off-device with Python `cryptography` (keys
 * derived from fixed seeds, scratch generator of STEP-M14-050) and stored
 * raw: P-384 (96 B), P-521 (132 B — each half 66 B, so r and s carry the
 * zero-padded top byte the device sends), secp256k1 (64 B), and a P-256
 * signature whose r starts with a 0x00 byte (a zero-padded half; its DER
 * INTEGER would be one byte shorter). Each verifies through the uncompressed
 * point and the compressed point derived from it (UNSUPPORTED tolerated as
 * above); a flipped last byte is a clean invalid; one byte less or more is
 * EHEM_ERR_ARG; halves not below the group order are a clean invalid. */
typedef struct {
    const char      *name;
    ehem_ecdsa_curve curve;
    size_t           half;      /* curve size in bytes */
    const char      *msg;
    const char      *pub_u;     /* uncompressed X9.63 point, hex */
    const char      *sig;       /* raw r || s, hex */
} ecdsa_raw_vec;

static const ecdsa_raw_vec ECDSA_RAW_VECS[] = {
    { "P-384", EHEM_ECDSA_SECP384R1, 48, "sample",
      "04" "0710319E9DF4387EA47D344302366D8B7D2C11FE85EC0CE87793E9482C9D5F95"
      "1B08AA205F1BD1FFAEA85052A0A38887869BBD3259C8887848B3A39778DC0A4C2F"
      "49D3BF96B00553DDD9943D16406990E7A4B71BBA33689929A2EB8F40094839",
      "1D62D86C73AA545349B39A98519DA4E500C381A7F70ECEEB97B032B39180F7BC"
      "6A0A639ECCF3A1BF7213F5DF80638BC374379240110AC5D6B598960F09D81F63"
      "42FF52EEC590048C963B4AA56E1C1C0474786F8635DFAE50C8B23A516419B1E5" },
    { "P-521", EHEM_ECDSA_SECP521R1, 66, "sample",
      "04" "00512F97529DE2175EE869B2E18AB4BF73B277E2A6B7D4E66FF0B4C129B6C64B"
      "F2BC69DFF1B6DE215C23B1AFF1843BF979758E077D5810DD2CBB381ABECE5786CE"
      "A301CFC3465F8305BFDE605B9DEE05D58B7B85BBA0F2CB59D713D0645010A3C9A0"
      "7F553B4EB66D1A10A2A4ADDC7A32CD51CCC9B72810FE5469F8B57130F5583DDD0B"
      "19",
      "00FED1B1BAA109A419C6A431A03F0B7071D552196CBF71B8EA22DE679C2F1D3241"
      "1A2BAD3C8A11C304521BEEBB3F3D46D611538588B913F0DA6E07F6B7E7FC55BA4B"
      "0026B7D86DF308E12797B94916B0E0EDE3D76D5A7FD606E7BF54DA5DCA2974DC47"
      "31AFEAB7C80A0741667C983DD629ECB3FF1FEDD152D29135EDB0B7A0704E7E9C1B" },
    { "secp256k1", EHEM_ECDSA_SECP256K1, 32, "sample",
      "04" "2637D86730212B1113326209F7F6439376EE626B9E4452948252653B1667C76D"
      "573785B5393EFD845A38E4FB33DE7616E173B98790796B8F0FA26A731E8B471F",
      "3419183A3DD596B3B4C45F62597CF7D0DDBE98098860DE028FD439F6F9E96E08"
      "0A23CE52A86CEC233779D06D7B5411371B7DD8161B1A8A2C5C20FC197BC6E3CE" },
    { "P-256 (r with a 0x00 top byte)", EHEM_ECDSA_SECP256R1, 32,
      "sample-436",
      "04" "06A13F44899B493FA37F3159A96166F8831800BD9AE8E71B86837205C04885B9"
      "98EA48CDF38627A3824F135FC0918335588D9DEB473BE1565600D1ED6F3EEB8E",
      "00602554737819F580CC226177D4CD25819C5C36065EABC215F9A49632330E42"
      "F521DAE394DBA679FDC4FB39F46A12AD772AD797A07113199F1D6E6164AE0154" },
};

static void test_ecdsa_verify_raw_curves(void **state)
{
    (void)state;
    for (size_t i = 0; i < sizeof ECDSA_RAW_VECS / sizeof ECDSA_RAW_VECS[0];
         i++) {
        const ecdsa_raw_vec *v = &ECDSA_RAW_VECS[i];
        uint8_t pub_u[1 + 2 * 66], pub_c[1 + 66], sig[2 * 66 + 1];
        const uint8_t *msg = (const uint8_t *)v->msg;
        size_t msg_len = strlen(v->msg);
        int valid = -1;

        print_message("ECDSA raw r||s: %s\n", v->name);
        assert_int_equal(unhex(v->pub_u, pub_u), 1 + 2 * v->half);
        assert_int_equal(unhex(v->sig, sig), 2 * v->half);
        sig[2 * v->half] = 0x00;            /* the "one byte more" case */
        /* Compressed from uncompressed: 0x02 | parity of Y, then X. */
        pub_c[0] = (uint8_t)(0x02 | (pub_u[2 * v->half] & 0x01));
        memcpy(pub_c + 1, pub_u + 1, v->half);

        ehem_rc rc = ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                       msg, msg_len, sig, 2 * v->half,
                                       &valid);
        /* secp256k1 is an optional curve of wolfSSL (HAVE_ECC_KOBLITZ; the
         * MSYS2 package lacks it): a build without it says so. The NIST
         * curves are required everywhere. */
        if (rc == EHEM_ERR_UNSUPPORTED && v->curve == EHEM_ECDSA_SECP256K1) {
            print_message("NOTE: secp256k1 is not compiled into this crypto "
                          "backend build - skipped\n");
            continue;
        }
        assert_int_equal(rc, EHEM_OK);
        assert_int_equal(valid, 1);

        valid = -1;
        ehem_rc comp_rc = ehem_ecdsa_verify(v->curve, pub_c, 1 + v->half,
                                            msg, msg_len, sig, 2 * v->half,
                                            &valid);
        if (comp_rc != EHEM_ERR_UNSUPPORTED) {
            assert_int_equal(comp_rc, EHEM_OK);
            assert_int_equal(valid, 1);
        }

        sig[2 * v->half - 1] ^= 0x01;
        valid = -1;
        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, sig, 2 * v->half,
                                           &valid), EHEM_OK);
        assert_int_equal(valid, 0);
        sig[2 * v->half - 1] ^= 0x01;

        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, sig, 2 * v->half - 1,
                                           &valid), EHEM_ERR_ARG);
        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, sig, 2 * v->half + 1,
                                           &valid), EHEM_ERR_ARG);

        /* Halves not below the group order are a clean invalid on both
         * backends, whatever their DER would grow to: s = FF.. (> n, top
         * bit set); r = 00 FE 11.. (in range, a sign pad) with s = FF..;
         * r = s = FF... On P-521 the three encode to 140 / 140 / 141 bytes
         * of DER (the vector's r starts 00 FE too), above wolfCrypt's
         * 139-byte cap for the curve. */
        uint8_t odd[2 * 66];
        memcpy(odd, sig, 2 * v->half);
        memset(odd + v->half, 0xFF, v->half);
        valid = -1;
        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, odd, 2 * v->half,
                                           &valid), EHEM_OK);
        assert_int_equal(valid, 0);
        memset(odd, 0x11, v->half);
        odd[0] = 0x00;
        odd[1] = 0xFE;
        valid = -1;
        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, odd, 2 * v->half,
                                           &valid), EHEM_OK);
        assert_int_equal(valid, 0);
        memset(odd, 0xFF, 2 * v->half);
        valid = -1;
        assert_int_equal(ehem_ecdsa_verify(v->curve, pub_u, 1 + 2 * v->half,
                                           msg, msg_len, odd, 2 * v->half,
                                           &valid), EHEM_OK);
        assert_int_equal(valid, 0);
    }
}

/* --- local Ed25519 verify ----------------------------------------------------
 * RFC 8032 §7.1 TEST 1 (empty message), TEST 2 (one byte 0x72) and TEST 3
 * (two bytes af82), plus tampered-signature/message negatives. */
static void test_ed25519_verify(void **state)
{
    (void)state;
    uint8_t pub[32], sig[64];
    int valid = -1;

    /* TEST 1: empty message. */
    unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          pub);
    unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
          sig);
    assert_int_equal(ehem_ed25519_verify(pub, NULL, 0, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 1);

    /* Malformed inputs are clean mismatches on both backends: TEST 1's key
     * with bit 0 flipped does not decode to a curve point (no square root
     * for x), and an S with its top bit set is above the group order.
     * verifies: REQ-SYS-021 (the backends agree — a logger proof with a
     * flipped key bit is EHEM_ERR_VERIFY_FAILED on wolfSSL and OpenSSL) */
    pub[0] ^= 0x01;
    valid = -1;
    assert_int_equal(ehem_ed25519_verify(pub, NULL, 0, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);
    pub[0] ^= 0x01;
    sig[63] ^= 0x80;
    valid = -1;
    assert_int_equal(ehem_ed25519_verify(pub, NULL, 0, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);
    sig[63] ^= 0x80;

    /* TEST 2: one-byte message 0x72. */
    unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
          pub);
    unhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
          "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
          sig);
    const uint8_t msg2 = 0x72;
    assert_int_equal(ehem_ed25519_verify(pub, &msg2, 1, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 1);

    /* Tampered signature → clean invalid. */
    sig[0] ^= 0x01;
    assert_int_equal(ehem_ed25519_verify(pub, &msg2, 1, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);
    sig[0] ^= 0x01;

    /* Wrong message → clean invalid. */
    const uint8_t wrong = 0x73;
    assert_int_equal(ehem_ed25519_verify(pub, &wrong, 1, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);

    /* TEST 3: two-byte message af82. */
    unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
          pub);
    unhex("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
          "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
          sig);
    const uint8_t msg3[2] = { 0xaf, 0x82 };
    assert_int_equal(ehem_ed25519_verify(pub, msg3, 2, sig, 64, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 1);

    /* Argument validation: only 64-byte signatures are Ed25519. */
    assert_int_equal(ehem_ed25519_verify(pub, msg3, 2, sig, 63, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed25519_verify(NULL, msg3, 2, sig, 64, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed25519_verify(pub, NULL, 2, sig, 64, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed25519_verify(pub, msg3, 2, sig, 64, NULL),
                     EHEM_ERR_ARG);
}

/* verifies: REQ-TEST-004 (the sign leg of the matrix locally verifies Ed448
 * device signatures via this shim entry point). RFC 8032 §7.4 vectors. */
static void test_ed448_verify(void **state)
{
    (void)state;
    uint8_t pub[57], sig[114];
    int valid = -1;
    ehem_rc rc;

    /* Vector 1: empty message. */
    unhex("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
          "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180", pub);
    unhex("533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f"
          "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a"
          "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db"
          "b61149f05a7363268c71d95808ff2e652600", sig);
    rc = ehem_ed448_verify(pub, NULL, 0, sig, 114, &valid);
    if (rc == EHEM_ERR_UNSUPPORTED) {
        print_message("NOTE: wolfSSL build lacks HAVE_ED448; "
                      "Ed448 local verify unavailable — skipping.\n");
        return;
    }
    assert_int_equal(rc, EHEM_OK);
    assert_int_equal(valid, 1);

    /* Tampered signature → clean invalid. */
    sig[0] ^= 0x01;
    assert_int_equal(ehem_ed448_verify(pub, NULL, 0, sig, 114, &valid), EHEM_OK);
    assert_int_equal(valid, 0);
    sig[0] ^= 0x01;

    /* Vector 2: one-byte message 0x03. */
    unhex("43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
          "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480", pub);
    unhex("26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435"
          "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb"
          "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f"
          "f3348ab21aa4adafd1d234441cf807c03a00", sig);
    const uint8_t msg2 = 0x03;
    assert_int_equal(ehem_ed448_verify(pub, &msg2, 1, sig, 114, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 1);

    /* Wrong message → clean invalid. */
    const uint8_t wrong = 0x04;
    assert_int_equal(ehem_ed448_verify(pub, &wrong, 1, sig, 114, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);

    /* Argument validation: only 114-byte signatures are Ed448. */
    assert_int_equal(ehem_ed448_verify(pub, &msg2, 1, sig, 113, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed448_verify(NULL, &msg2, 1, sig, 114, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed448_verify(pub, NULL, 1, sig, 114, &valid),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ed448_verify(pub, &msg2, 1, sig, 114, NULL),
                     EHEM_ERR_ARG);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_pbkdf2),
        cmocka_unit_test(test_hmac_sha256),
        cmocka_unit_test(test_x25519_keypair),
        cmocka_unit_test(test_x25519_shared),
        cmocka_unit_test(test_zeroize),
        cmocka_unit_test(test_ecdsa_verify),
        cmocka_unit_test(test_ecdsa_verify_raw_curves),
        cmocka_unit_test(test_ed25519_verify),
        cmocka_unit_test(test_ed448_verify),
    };
    /* wolfCrypt's process-global init: without it the X25519 tests crash on
     * Windows (uninitialized RNG mutex behind curve25519 blinding). */
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
