---
id: STEP-M14-060
title: "Cipher 1.3.1 — ehem_derive_args (hkdf_ctx + hkdf_salt), a 7-literal alg allowlist with CHACHA20-POLY1305 (ECB removed), IV 12/16, aad 256, the device-ignored inputs refused, crypto_ref HKDF-SHA256/384/512 + ChaCha20-Poly1305 for byte-exact live cross-checks"
milestone: M14
implements: ["REQ-OPS-006"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_encrypt` / `ehem_decrypt` follow firmware 1.3.1 (D13): the
derived-mode inputs travel in one `ehem_derive_args` (peer +
`hkdf_ctx` + `hkdf_salt`, 1..128 B each; NULL = the stored key), the alg is
one of seven literals (AES128/192/256-CBC, AES128/192/256-GCM,
CHACHA20-POLY1305 — ECB gone), the reply IV is 12 B (GCM / ChaCha) or 16 B
(CBC), a GCM decrypt takes 12 or 16 B, aad is up to 256 B and AEAD-only, and
the inputs the device validates then ignores are refused client-side (D8). On
the virtual HEM the ECDH-derived keys are reproduced byte for byte by
`tests/support/crypto_ref` as HKDF-SHA512 with info
`encedo-encrypt:v1:<alg lowercase>:` ‖ hkdf_ctx (baseline root causes 2 and
4, finding N3).

**Notes:**

*Device facts* — the field is `hkdf_ctx` (firmware comment "C13: was ctx",
`Firmware/src/api_crypto.c:1885, 2310`; an unknown `ctx` is silently
ignored, OAS 85); `hkdf_salt` new; both strict base64 of 1..128 B, validated
also in mode 0, a decoded value starting `encedo-` → 400 (OAS 385-387,
11662-11679). Modes 1 / 2: key = HKDF-SHA512(IKM = full Z, salt = hkdf_salt
or none, info = `encedo-encrypt:v1:<alg>:` ‖ hkdf_ctx, L = 16 / 24 / 32, 32
for ChaCha) (OAS 6008-6009, 6165-6166). The device makes the IV: CBC 16,
GCM 12, ChaCha 12 (OAS 5996-5998); decrypt iv: CBC 16, GCM 12 or 16, ChaCha
12, else 400 (OAS 12108-12115). ECB compiled out → 400 (OAS 11708-11709).
aad 1..256 B, CBC ignores but validates it (OAS 12045-12052). Mode 0: the alg
size must equal the stored AES key size, else 400 (OAS 497-499, 11704-11709;
baseline N3); ChaCha in mode 0 needs an AES256 key (OAS 6094-6095). CBC
padding failure → 406 and the output is zeroed; CBC is unauthenticated (OAS
6151-6156, 6257-6259).

*Public API (D13)* — `include/ehem/crypto.h`:
`typedef struct ehem_derive_args { const char *ext_kid; const uint8_t
*pubkey; size_t pubkey_len; const uint8_t *hkdf_ctx; size_t hkdf_ctx_len;
const uint8_t *hkdf_salt; size_t hkdf_salt_len; } ehem_derive_args;`
`EHEM_API ehem_rc ehem_encrypt(ehem_ctx *ctx, const char *kid, const char
*alg, const uint8_t *msg, size_t msg_len, const uint8_t *aad, size_t
aad_len, const ehem_derive_args *derive /* NULL = stored key */,
ehem_ciphertext **out);`
`EHEM_API ehem_rc ehem_decrypt(ehem_ctx *ctx, const char *kid, const char
*alg, const uint8_t *msg, size_t msg_len, const uint8_t *iv, size_t iv_len,
const uint8_t *tag, size_t tag_len, const uint8_t *aad, size_t aad_len,
const ehem_derive_args *derive, ehem_plaintext **out);`
`ehem_ciphertext` = `{ uint8_t *ciphertext; size_t ciphertext_len; uint8_t
iv[EHEM_CIPHER_IV_MAX]; size_t iv_len; uint8_t tag[EHEM_CIPHER_TAG_LEN];
size_t tag_len; }` (`has_iv` / `has_tag` dropped; tag_len 0 for CBC, 16 for
AEAD). Constants: `EHEM_CIPHER_ALG_AES128/192/256_ECB` removed;
`EHEM_CIPHER_ALG_CHACHA20_POLY1305 "CHACHA20-POLY1305"` added;
`EHEM_CIPHER_IV_LEN` removed → `EHEM_CIPHER_IV_MAX 16`,
`EHEM_CIPHER_GCM_IV_LEN 12`, `EHEM_CIPHER_CBC_IV_LEN 16`,
`EHEM_CIPHER_CHACHA_NONCE_LEN 12`; `EHEM_CIPHER_TAG_LEN 16` kept;
`EHEM_CIPHER_AAD_MAX` 16 → 256; `EHEM_CIPHER_HKDF_CTX_MAX` (64) removed →
`EHEM_HKDF_CTX_MAX 128` and `EHEM_HKDF_SALT_MAX 128` (the names REQ-OPS-006
fixes), shared with wrap (STEP-M14-070), `ehem_ecdh_hkdf` (STEP-M14-170)
and derive's hkdf_salt (STEP-M14-120); `EHEM_CIPHER_MSG_MAX` 2048 and
`EHEM_CIPHER_CT_MAX` 2064 stay. `ehem_derive_args` has no `abi_size`, so
its layout is fixed for 2.x (REQ-API-012, L11).

*Code* — `src/proto_crypto.c` `cipher_build` (:689-787) and the encrypt /
decrypt paths: send `hkdf_ctx` + `hkdf_salt`; the allowlist replaces the
length-10 rule (:689-696) — ECB or any other string → ARG with no I/O;
encrypt decodes the reply iv per alg (CBC 16, GCM / ChaCha 12; any other →
PROTOCOL — today `decode_fixed_field(…, 16)` at :807-825, :894-899 turns every
GCM reply into PROTOCOL) and requires the 16-byte tag of an AEAD reply;
decrypt: msg 1..2064 and, with a CBC alg, a multiple of 16 (L8); iv
required (NULL → ARG) with the per-alg length, tag required (16) for GCM /
ChaCha, a tag with a CBC alg → ARG (L8); aad ≤ 256, a NULL aad with a
length or any aad with a -CBC alg → ARG; `derive != NULL` needs exactly one
of ext_kid / pubkey (both or neither → ARG), a given ext_kid 32 hex, a
pubkey of 1..67 B (`EHEM_ECDH_PUBKEY_MAX`), hkdf_ctx / hkdf_salt 1..128 B
with no NULL pointer behind a length, and a decoded hkdf_ctx whose first 7
bytes are `encedo-` → ARG; hkdf inputs in mode 0 cannot be expressed (they
live in `derive`). The mode-0 key-size rule is documented, not pre-checked
(the SDK does not know the stored key's size). The plaintext-bearing
buffers follow REQ-API-014 when STEP-M14-190 lands.
`ehem_random` (:1695-1747) still calls the internal encrypt with AES128-CBC:
keep it compiling (derive NULL); it is replaced in STEP-M14-200.
`implements: REQ-OPS-006` at the encrypt / decrypt bindings.

*Headers* — crypto.h :255-360: the derivation (HKDF-SHA256 `encedo-aes` →
HKDF-SHA512 with the per-alg label, salt, L), the "AES-256 key serves
AES128-*" text (:301-303) → exact size, the ECB mechanics and "ECB shape"
(:278-281, :310-311) gone, CBC padding / no integrity, the ChaCha key rule,
the statuses (400 → ARG, 404 → NOT_FOUND, 406 = crypto failure, 409 →
STATE; OAS 6043-6047).

*crypto_ref (test support, D13)* — `tests/support/crypto_ref.h`,
`crypto_ref_wolfssl.c`, `crypto_ref_openssl.c`: `typedef enum { REF_SHA256,
REF_SHA384, REF_SHA512 } ref_hash` (or wider, as later steps need) and
`int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len, const uint8_t
*salt, size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *out,
size_t out_len)` (`ref_hkdf_sha256` kept as a wrapper or replaced);
`int ref_chacha20_poly1305_encrypt(const uint8_t key[32], const uint8_t
nonce[12], const uint8_t *pt, size_t pt_len, const uint8_t *aad, size_t
aad_len, uint8_t *ct, uint8_t tag[16])`; `ref_aes_gcm_encrypt` reused with
12- and 16-byte IVs. wolfSSL: `wc_HKDF(WC_SHA384 / WC_SHA512)`,
`wc_ChaCha20Poly1305_Encrypt`; OpenSSL: `EVP_KDF` "HKDF" with a digest
parameter, `EVP_chacha20_poly1305`. A primitive a backend lacks returns
`CRYPTO_REF_UNSUPPORTED` and the live leg skips that part (MSYS2 wolfSSL's
ChaCha / Poly1305 availability is unverified — guard it). Only these files
include crypto headers (the tests_backend_free gate). REQ-BUILD-007 record
(crypto_ref grows) is unchanged.

*Unit tests* — `tests/unit/test_cipher.c` (`verifies: REQ-OPS-006`):
`test_encrypt_gcm_body_and_shape` → a reply with a 12-byte iv (iv_len 12,
tag_len 16), a CBC reply with 16 (tag_len 0); a GCM iv of 16 or 13, a CBC iv
of 12, a missing iv or an AEAD reply without a 16-byte tag → PROTOCOL;
`test_encrypt_ecb_shape_and_derived_body` → the derived body carries
`hkdf_ctx` and `hkdf_salt` (no `ctx`, no `iv`), an ECB literal → ARG with
zero requests; a ChaCha body and 12-byte nonce shape; body bytes for CBC,
GCM and ChaCha in mode 0 and mode 2; `test_decrypt_body_and_token_share` →
GCM iv 12 and 16 accepted, 15 refused, a 12-byte CBC iv and a 16-byte ChaCha
nonce refused, NULL iv → ARG, an AEAD tag missing or of 15 bytes → ARG, a
tag with CBC → ARG, a 17-byte CBC msg → ARG, a zero-length plaintext legal,
no second token acquisition after an encrypt with the same kid;
`test_cipher_arg_guards` → the allowlist (`AES256-ECB`, `aes256-gcm`,
`AES-GCM`, NULL → ARG), encrypt msg 0 / 2049 and decrypt msg 2065 → ARG, aad
256 sent / 257 → ARG, aad with AES256-CBC → ARG, hkdf_ctx and hkdf_salt 128
sent / 129 → ARG, `encedo-x` ctx → ARG and `encedo` (6 B) sent, derive with
both or no peer, a 68-byte pubkey, a NULL pointer with a length → ARG;
`test_cipher_device_errors` → 400 → ARG, 403 → SCOPE_DENIED, 404 →
NOT_FOUND, 406 → DEVICE, 409 → STATE.

*Live tests (virtual HEM, EHEMTEST keys, local X25519 peer via the shim)* —
`tests/integration/test_cipher_live.c`: `test_gcm_roundtrip_tamper_iv`
(:95-) → `iv_len == 12`, a 16-byte tag, decrypt with the 12-byte iv, the
tamper and wrong-aad 406 kept (OAS 6258), two encrypts of one message give
different IVs; `test_cbc_ecb_and_width_quirk` (:161-) → ECB is ARG locally
(no request), a 40-byte AES256-CBC round trip (48-byte ciphertext, 16-byte
iv, no tag), bit 0 of the 32nd ciphertext byte flipped → 406 (padding) and a
decrypt under another iv → OK with only the first block changed (no
integrity, OAS 6152-6155); AES128-GCM on an AES256 key and AES256-GCM on an
AES128 key → ARG / 400 (were OK / 406, :203-218), AES128-GCM on the AES128
key round-trips; `test_derived_hkdf_info_probe` (:255-) → byte-exact: local
key = `ref_hkdf(REF_SHA512, Z, salt, "encedo-encrypt:v1:aes256-gcm:" ‖ ctx)`
with both inputs, with neither and with only ctx, likewise `AES128-CBC`
(label `aes128-cbc`, 16-byte key) and ChaCha (label `chacha20-poly1305`),
and a decrypt with the wrong ctx → 406 (the regression test for the silent
drop). New: ChaCha mode-0 round trip + tamper on an AES256 key; ChaCha on an
AES128 key → ARG / 400; a GCM round trip with a 256-byte aad; a legacy
16-byte-IV GCM ciphertext made locally under a mode-2 derived key →
decrypts on the device; an unknown kid → NOT_FOUND / 404.

*Docs* — API-GUIDE entries for `ehem_derive_args` and every new macro
(docs_coverage); the crypto rows (:320-324: ECB, "exactly 10 chars",
IV_LEN, AAD_MAX, HKDF_CTX_MAX). "Migrating from 1.x": the encrypt / decrypt
signatures (positional peer / ctx → `ehem_derive_args`), ECB constants
removed, `EHEM_CIPHER_IV_LEN` removed and GCM IV 12, `has_iv` / `has_tag`
removed, aad 256, hkdf_ctx 128, the derived-key KDF changed (ciphertexts
under 1.2.2-derived keys do not decrypt; 1.2.2 key storage is unreadable on
1.3.1 anyway, OAS 452-463). Cross-repo: encedo-pkcs11 and encedo-hem-tool
callers.

*Difference log* — the iv lengths, ECB 400, the key-size 400, the
HKDF-SHA512 label match, ChaCha availability and the 16-byte GCM IV
acceptance as the virtual HEM shows them.

*Size:* L.

**Definition of done**
- [ ] `ehem_derive_args`, the new encrypt / decrypt signatures, the
      allowlist, the IV / tag / aad rules, the reserved-prefix and peer
      checks implemented; `implements: REQ-OPS-006`.
- [ ] `ehem_ciphertext` reshaped; the ECB and IV_LEN constants removed; the
      new constants defined.
- [ ] crypto_ref: `ref_hkdf` (SHA-256 / 384 / 512) and
      `ref_chacha20_poly1305_encrypt` on both backends,
      `CRYPTO_REF_UNSUPPORTED` where missing; tests_backend_free green.
- [ ] Unit cases listed above green (`verifies: REQ-OPS-006`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_crypto.c`.
- [ ] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_cipher_live` green including the byte-exact HKDF-SHA512 legs and
      the ChaCha legs (a backend's `CRYPTO_REF_UNSUPPORTED` skip printed and
      recorded); no integration test green before this step fails after it.
- [ ] crypto.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written.
- [ ] REQ-OPS-006 criteria this step meets ticked with evidence;
      difference-log rows added; TRACE regenerated.
