/*
 * kdf_ref.h — reference computations for the crypto/kdf and hmac/otp live
 * cross-checks, built on crypto_ref's HMAC (ref_hmac) with no crypto library
 * header (kdf_ref.c; the tests_backend_free gate):
 *   - the NIST SP 800-108r1 KDF in counter mode with an HMAC PRF, framed as
 *     the device frames it (OAS 1.3.1 12378-12385; firmware crypto.c
 *     CRYPTO_KDF at tag 1.3.1): K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32),
 *     i = 1, 2, …, L = out_len × 8, both 32-bit big-endian, the output
 *     K(1) ‖ K(2) ‖ … cut to out_len;
 *   - HOTP (RFC 4226: HMAC over the 8-byte big-endian counter, dynamic
 *     truncation, mod 10^digits) and TOTP (RFC 6238: the counter is
 *     T = floor(time / period)) — the device's CRYPTO_OTP on HMAC-SHA1; the
 *     SHA-256 / SHA-512 forms of RFC 6238 too, for the self-check.
 * tests/unit/test_otp_ref.c proves them offline against the RFC 4226
 * Appendix D and RFC 6238 Appendix B vectors (and SP 800-108 against
 * fixed vectors and, on OpenSSL, the library's own KBKDF) before the live
 * tests trust them.
 *
 * Every function returns 0 on success, CRYPTO_REF_UNSUPPORTED when the
 * library lacks the hash (ref_hmac's answer), -1 on any other failure.
 *
 * supports: REQ-OPS-011, REQ-OPS-012
 */
#ifndef EHEM_KDF_REF_H
#define EHEM_KDF_REF_H

#include <stddef.h>
#include <stdint.h>

#include "crypto_ref.h"

/* The largest `info` ref_sp800_108_counter takes (the device's is 128). */
#define REF_KDF_INFO_MAX 256

/* SP 800-108 counter mode over HMAC-`h` (SHA-1 / 256 / 384 / 512): out_len
 * (1..2^29 - 1) bytes into `out`; `info` may be NULL / 0. */
int ref_sp800_108_counter(ref_hash h, const uint8_t *key, size_t key_len,
                          const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len);

/* A code buffer: up to 8 digits + the NUL. */
#define REF_OTP_CODE_SIZE 9

/* HOTP (RFC 4226) over HMAC-`h`: `digits` (1..8) decimal digits, leading
 * zeros kept, NUL-terminated, into `code`. */
int ref_hotp(ref_hash h, const uint8_t *key, size_t key_len,
             uint64_t counter, unsigned digits,
             char code[REF_OTP_CODE_SIZE]);

/* TOTP (RFC 6238): ref_hotp at T = floor(unix_time / period) (period > 0);
 * *step (may be NULL) receives T. */
int ref_totp(ref_hash h, const uint8_t *key, size_t key_len,
             uint64_t unix_time, unsigned period, unsigned digits,
             char code[REF_OTP_CODE_SIZE], uint64_t *step);

#endif /* EHEM_KDF_REF_H */
