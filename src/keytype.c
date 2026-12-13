/*
 * keytype.c — client-side key-type classifier: device type strings → typed
 * metadata (family, mode/role flags, wire sizes).
 *
 * implements: REQ-KEY-006
 *
 * Pure string processing — no network, no allocation, no crypto backend. The
 * vocabulary is the device's own: firmware 1.3.1's type string (OAS 1.3.1
 * 11264-11280; Firmware/src/repo.c __repo_keytype2string) — flag tokens ATT,
 * PKEY, ECDH, ECDH_RAW, ExDSA, CERT, PQC, HPKE, then the type name, or the
 * bare name for a key without flags — and the 24 creatable type names plus
 * the DER record kinds (OAS 11417-11420).
 * Size facts mirror what the other bindings put on the wire: ehem_key_get
 * exports NIST-EC public keys as COMPRESSED X9.63 points (1 + ⌈bits/8⌉ bytes)
 * and firmware 1.3.x returns ECDSA signatures from /api/crypto/exdsa/sign as
 * raw r || s, each half zero-padded to the curve size (OAS 436, 11949-11953);
 * Ed25519/Ed448 and ML-DSA signatures are fixed-size raw bytes too, so every
 * signing family's length is exact.
 */
#include <string.h>

#include "ehem/keymgmt.h"

/* One family's static facts. */
typedef struct family_info {
    const char     *token;        /* device vocabulary name (also display name) */
    ehem_key_family family;
    size_t          pubkey_len;
    size_t          sig_len;      /* exact signature length, 0 = cannot sign */
} family_info;

/*
 * ECDSA signatures are raw r || s: 2 x the curve size of 32 / 48 / 66 / 32
 * bytes (OAS 5743-5744, 11949-11953; exdsa/verify takes exactly that length,
 * OAS 11982-11985). EdDSA sizes are RFC 8032; ML-DSA sizes are FIPS 204;
 * ML-KEM encapsulation-key sizes are FIPS 203.
 *
 * implements: REQ-KEY-006 (the exact per-family sig_len, raw r || s for ECDSA)
 */
static const family_info FAMILIES[] = {
    { "SECP256R1",  EHEM_KEY_FAMILY_SECP256R1,     33,   64 },
    { "SECP384R1",  EHEM_KEY_FAMILY_SECP384R1,     49,   96 },
    { "SECP521R1",  EHEM_KEY_FAMILY_SECP521R1,     67,  132 },
    { "SECP256K1",  EHEM_KEY_FAMILY_SECP256K1,     33,   64 },
    { "ED25519",    EHEM_KEY_FAMILY_ED25519,       32,   64 },
    { "ED448",      EHEM_KEY_FAMILY_ED448,         57,  114 },
    { "CURVE25519", EHEM_KEY_FAMILY_CURVE25519,    32,    0 },
    { "CURVE448",   EHEM_KEY_FAMILY_CURVE448,      56,    0 },
    { "AES128",     EHEM_KEY_FAMILY_AES128,         0,    0 },
    { "AES192",     EHEM_KEY_FAMILY_AES192,         0,    0 },
    { "AES256",     EHEM_KEY_FAMILY_AES256,         0,    0 },
    { "SHA2-256",   EHEM_KEY_FAMILY_HMAC_SHA2_256,  0,    0 },
    { "SHA2-384",   EHEM_KEY_FAMILY_HMAC_SHA2_384,  0,    0 },
    { "SHA2-512",   EHEM_KEY_FAMILY_HMAC_SHA2_512,  0,    0 },
    { "SHA3-256",   EHEM_KEY_FAMILY_HMAC_SHA3_256,  0,    0 },
    { "SHA3-384",   EHEM_KEY_FAMILY_HMAC_SHA3_384,  0,    0 },
    { "SHA3-512",   EHEM_KEY_FAMILY_HMAC_SHA3_512,  0,    0 },
    /* The HOTP / TOTP seed (20 bytes, firmware 1.3.x): no material on the
     * wire, cannot sign. */
    { "SHA1",       EHEM_KEY_FAMILY_HMAC_SHA1,      0,    0 },
    { "MLKEM512",   EHEM_KEY_FAMILY_MLKEM512,     800,    0 },
    { "MLKEM768",   EHEM_KEY_FAMILY_MLKEM768,    1184,    0 },
    { "MLKEM1024",  EHEM_KEY_FAMILY_MLKEM1024,   1568,    0 },
    { "MLDSA44",    EHEM_KEY_FAMILY_MLDSA44,     1312, 2420 },
    { "MLDSA65",    EHEM_KEY_FAMILY_MLDSA65,     1952, 3309 },
    { "MLDSA87",    EHEM_KEY_FAMILY_MLDSA87,     2592, 4627 },
    /* Generic DER containers: material is variable-length (details.der). */
    { "CERT",       EHEM_KEY_FAMILY_CERT,           0,    0 },
    { "DER_PKEY",   EHEM_KEY_FAMILY_DER_PKEY,       0,    0 },
};
#define FAMILY_COUNT (sizeof FAMILIES / sizeof FAMILIES[0])

static int tok_is(const char *tok, size_t len, const char *lit)
{
    return strlen(lit) == len && memcmp(tok, lit, len) == 0;
}

static const family_info *family_lookup(ehem_key_family family)
{
    for (size_t i = 0; i < FAMILY_COUNT; i++) {
        if (FAMILIES[i].family == family) {
            return &FAMILIES[i];
        }
    }
    return NULL;
}

ehem_rc ehem_key_type_parse(const char *type, ehem_key_type_info *out)
{
    if (type == NULL || out == NULL) {
        if (out != NULL) {
            memset(out, 0, sizeof *out);
        }
        return EHEM_ERR_ARG;
    }

    memset(out, 0, sizeof *out);

    const char *p = type;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);

        /* implements: REQ-KEY-006 (the 1.3.1 tokens: ECDH_RAW and HPKE are
         * mode bits, PQC a role bit — each set exactly when present) */
        if (tok_is(p, len, "ExDSA")) {
            out->modes |= EHEM_KEY_MODE_EXDSA;
        } else if (tok_is(p, len, "ECDH")) {
            out->modes |= EHEM_KEY_MODE_ECDH;
        } else if (tok_is(p, len, "ECDH_RAW")) {
            out->modes |= EHEM_KEY_MODE_ECDH_RAW;
        } else if (tok_is(p, len, "HPKE")) {
            out->modes |= EHEM_KEY_MODE_HPKE;
        } else if (tok_is(p, len, "PQC")) {
            out->roles |= EHEM_KEY_ROLE_PQC;
        } else if (tok_is(p, len, "ATT")) {
            out->roles |= EHEM_KEY_ROLE_ATT;
        } else if (tok_is(p, len, "PKEY")) {
            out->roles |= EHEM_KEY_ROLE_PKEY;
        } else if (tok_is(p, len, "CERT")) {
            out->roles |= EHEM_KEY_ROLE_CERT;
        } else if (tok_is(p, len, "GENERIC_DER")) {
            out->roles |= EHEM_KEY_ROLE_GENERIC_DER;
        } else if (out->family == EHEM_KEY_FAMILY_UNKNOWN) {
            for (size_t i = 0; i < FAMILY_COUNT; i++) {
                if (tok_is(p, len, FAMILIES[i].token)) {
                    out->family = FAMILIES[i].family;
                    break;
                }
            }
            /* Unrecognized token: skipped (tolerant parsing, REQ-KEY-006). */
        }

        p = (comma != NULL) ? comma + 1 : p + len;
    }

    /*
     * DER containers name themselves through role tokens: the flag-set form is
     * "CERT,GENERIC_DER" and "PKEY,GENERIC_DER" / "ATT,PKEY,GENERIC_DER" (the
     * 1.2.2 get form, the bare "CERT" / "DER_PKEY", is handled by the table).
     * Resolved after the walk so token order cannot matter.
     */
    if (out->family == EHEM_KEY_FAMILY_UNKNOWN) {
        if (out->roles & EHEM_KEY_ROLE_CERT) {
            out->family = EHEM_KEY_FAMILY_CERT;
        } else if (out->roles & EHEM_KEY_ROLE_GENERIC_DER) {
            out->family = EHEM_KEY_FAMILY_DER_PKEY;
        }
    }

    const family_info *fi = family_lookup(out->family);
    if (fi != NULL) {
        out->pubkey_len = fi->pubkey_len;
        out->sig_len    = fi->sig_len;
    }
    return EHEM_OK;
}

const char *ehem_key_family_str(ehem_key_family family)
{
    const family_info *fi = family_lookup(family);
    return (fi != NULL && family != EHEM_KEY_FAMILY_UNKNOWN) ? fi->token
                                                             : "unknown";
}
