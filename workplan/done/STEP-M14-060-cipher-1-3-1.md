---
id: STEP-M14-060
title: "Cipher 1.3.1 — ehem_derive_args (hkdf_ctx + hkdf_salt), a 7-literal alg allowlist with CHACHA20-POLY1305 (ECB removed), IV 12/16, aad 256, the device-ignored inputs refused, crypto_ref HKDF-SHA256/384/512 + ChaCha20-Poly1305 for byte-exact live cross-checks"
milestone: M14
implements: ["REQ-OPS-006"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["ab11b6b", "cc282b7"]   # start; the implementation (the 1.3.1 cipher binding, ehem_derive_args, crypto_ref HKDF / ChaCha; cherry-picked from m14/060); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport, `verifies: REQ-OPS-006`): tests/unit/test_cipher.c 9/9 (8/8 before the review fix; test_decrypt_cbc_from_ciphertext added, see the review-fix entry) — test_encrypt_gcm_body_and_shape (mode-0 bodies byte-exact for AES256-GCM + aad, AES128-CBC, CHACHA20-POLY1305 + aad; GCM / ChaCha replies → iv_len 12 / tag_len 16, CBC → iv_len 16 / tag_len 0, bytes compared; 11 reply shapes → PROTOCOL / http 200 with no output: GCM iv 16 and 13, CBC iv 12, CBC and GCM without iv, GCM without tag and with a 15-byte tag, ChaCha without tag and with a 16-byte nonce, a non-base64 iv, no ciphertext), test_encrypt_ecb_shape_and_derived_body (AES128-ECB → ARG, http 0, 0 requests; mode-2 GCM / CBC / ChaCha bodies with pubkey + hkdf_ctx + hkdf_salt, mode 1 ext_kid + hkdf_ctx, mode 2 with neither — a non-NULL pointer with length 0 omits —, the 6-byte `encedo` sent; no `\"ctx\"` / `\"iv\"` member), test_decrypt_body_and_token_share (encrypt + decrypt of one kid = 4 requests, one token; decrypt bodies for GCM iv 12 + tag + aad, GCM iv 16, CBC iv only, ChaCha iv + tag, mode-2 GCM with derive; `plaintext: \"\"` → len 0; 15 iv / tag / CBC-length cases → ARG, http 0, no request), test_cipher_arg_guards (NULL args, bad kid, 12 refused alg strings incl. AES256-ECB / aes256-gcm / AES-GCM / NULL on both calls, msg 0 / 2049 / 2065, aad 257 / NULL-with-length / with CBC, 13 derive cases on both calls — each ARG with http_status 0 asserted (helper assert_arg_http0; the NULL-ctx call ARG only), 0 requests; then aad 256, hkdf_ctx + hkdf_salt 128, msg 2048 and a 2064-byte CBC decrypt sent), test_cipher_device_errors (encrypt and decrypt: 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE, http_status kept); the three wrap cases unchanged plus a 129-byte wrap hkdf_ctx → ARG."
    - "2026-11-27, mutation check (scratchpad step-m14-060/mut, a copy of the tree, gcc): seven edits of src/proto_crypto.c each fail test_cipher — hkdf_ctx sent as `ctx`, hkdf_salt not sent (body asserts in the derived and decrypt cases), the GCM reply iv read as 16 B, the AEAD reply tag not required (three cases), the CBC aad check and the reserved-prefix check removed (test_cipher_arg_guards: `encrypt derive encedo-x: rc=EHEM_ERR_NETWORK`), the 16-byte GCM decrypt iv refused; the restored source 8/8 (mut/summary.txt)."
    - "2026-11-27, crypto_ref (tests/support): ref_hkdf (SHA-256/384/512), ref_aes_cbc_encrypt, ref_chacha20_poly1305_encrypt on both backends; a scratch program linked once per backend gives identical output and the published vectors — RFC 5869 A.1 OKM 3cb25f25…5865, RFC 8439 §2.8.2 tag 1ae10b594f09e26a7e902ecbd0600691 / ciphertext d31a8d34648e60db… —, an absent HKDF salt equal to a 64-byte zero salt (scratchpad step-m14-060/refcheck)."
    - "2026-11-27, verification matrix (scratchpad step-m14-060/ci.log, ci_openssl.log, asan.log, matrix.rc): `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40; export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg (14 + 14 + 7); 0 warning lines; examples/ built in each tree. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_crypto.c, include/ehem/crypto.h alone, tests/unit/test_cipher.c, tests/integration/test_cipher_live.c (cmocka.h from step010/mingw-inc), and tests/support/crypto_ref_wolfssl.c / crypto_ref_openssl.c against the host's wolfSSL 5.6.6 / OpenSSL 3.0.13 headers (step-m14-060/mingw.log)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`), test_cipher_live alone under the hem.lock — gcc / wolfSSL 06:45:48-06:46:20Z (live/cipher_gcc2.log; the first run at 06:44Z passed with the derived cross-check vacuous — the result code collided with CRYPTO_REF_UNSUPPORTED — fixed before this run) and OpenSSL 07:01:41-07:02:14Z (live/cipher_openssl.log), 3/3 each: test_gcm_roundtrip_tamper_iv — AES256-GCM iv 12 / tag 16 / 40 B, round trip ± aad, flipped tag and wrong aad → DEVICE / 406, a fresh IV per encrypt, a 256-byte aad round trip and its last byte changed → 406; test_cbc_ecb_and_width_quirk — AES256-ECB → ARG / http 0, AES256-CBC 40 → 48 B / iv 16 / no tag round trip, the 32nd byte's bit 0 flipped → DEVICE / 406, another iv → OK with only block 1 changed, CHACHA20-POLY1305 mode 0 (AES256 key) nonce 12 / tag 16 round trip and flipped tag → 406, AES128-GCM on AES256 and AES256-GCM / CHACHA20-POLY1305 on AES128 → ARG / 400, AES128-GCM on AES128 round trip, ehem_random on the AES128 key OK, a deleted kid → NOT_FOUND / 404; test_derived_hkdf_info_probe — 13 byte-exact HKDF-SHA512 matches per backend (AES256-GCM, AES128-CBC, CHACHA20-POLY1305 × both / neither / ctx only / salt only; AES192-GCM × both), the HKDF-SHA256 negative control differs, the device decrypts its own derived ciphertexts, `encedo` (6 B) accepted and reproduced, another hkdf_ctx and a missing salt → DEVICE / 406, a local 16-byte-IV GCM ciphertext → device decrypt OK. No CRYPTO_REF_UNSUPPORTED skip on either backend."
    - "2026-11-27, full integration runs under the hem.lock: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc / wolfSSL, 302.1 s, ~06:51-06:56Z; live/it_gcc.log) and `… --virtual --openssl` (275.4 s, 06:56-07:01Z; live/it_openssl.log): 13 pass / 8 fail on both — test_cipher_live passes for the first time on 1.3.x; every binary green in the STEP-M14-040 run is green (system, checkin, keymgmt, keymgmt_mutate, keymgmt_search, notify_session, derive, verify, hmac, pqc, auth) plus test_config_live (STEP-M14-080); the eight failing binaries fail at exactly the STEP-M14-040 run's file:line set (keymgmt_get :116, update_import :151/164/193/268, wrap :129/153/246, ext_pair :157, ext_login :270, logger :52, sign :187, ecdh :124/161/195 — compared by grep of the logs). Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-060 …)' and five rows. No disruptive test, no wipe / init."
    - "2026-11-27, review fix (scratchpad step-m14-060/fix): ehem_decrypt refused every CBC ehem_ciphertext passed as ct->iv, ct->iv_len, ct->tag, ct->tag_len (the tag array is never NULL; `tag != NULL || tag_len != 0` → ARG), against the API-GUIDE migration row and the aad / hkdf_ctx / hkdf_salt rule that a non-NULL pointer with length 0 omits. Now CBC refuses only a nonzero tag_len (src/proto_crypto.c; the pointer is ignored at tag_len 0 and add_b64_field sends no `tag`); crypto.h decrypt doc and the two API-GUIDE decrypt rows say so; the live workaround `dev->tag_len ? dev->tag : NULL` (test_cipher_live.c test_derived_hkdf_info_probe) dropped. New unit case test_decrypt_cbc_from_ciphertext: AES256-CBC encrypt (fake CBC reply) → decrypt with ct->tag / tag_len 0 → OK, plaintext 3 B, body byte-exact {kid, msg, alg, iv} without `tag`; TAG16 with tag_len 0 → OK, same body; ct->tag with tag_len 16 and NULL with tag_len 1 → ARG / http 0; 5 requests. test_cipher_arg_guards asserts http_status 0 on every refusal that has a ctx (allowlist, msg bounds, aad and derive cases, both calls). Mutations (fix/mut/summary.txt): the reviewed strict check → test_decrypt_cbc_from_ciphertext fails (test_cipher.c:601, rc ARG); the CBC check removed → that case and test_decrypt_body_and_token_share fail (`decrypt tag with CBC: rc=EHEM_ERR_NETWORK`); restored 9/9. Matrix rerun (fix/ci.log, ci_openssl.log, asan.log, matrix.rc ci=0 ci_openssl=0 asan=0): gcc, clang, gcc-openssl, clang-openssl and asan 40/40 each, the seven gates and test_cipher Passed on every leg, 0 warning lines. MinGW -fsyntax-only clean for src/proto_crypto.c, tests/unit/test_cipher.c, tests/integration/test_cipher_live.c and include/ehem/crypto.h alone (fix/mingw.log). Live, test_cipher_live alone under the hem.lock on the virtual HEM (`v1.3.1-sim`): gcc / wolfSSL 07:24:56-07:26:06Z (fix/live_cipher_gcc.log), OpenSSL 07:26:20-07:26:51Z (fix/live_cipher_openssl.log), 3/3 each, 13 HKDF-SHA512 probe matches + the `encedo` match per backend, no skip — the derived AES128-CBC leg now decrypts on the device from dev->tag / tag_len 0. Only test_cipher_live calls ehem_decrypt among the integration binaries (grep), so the full runs above stand."
  notes: "Public API (include/ehem/crypto.h): new `ehem_derive_args` {ext_kid; pubkey, pubkey_len; hkdf_ctx, hkdf_ctx_len; hkdf_salt, hkdf_salt_len} (no abi_size, layout fixed for 2.x) and `EHEM_HKDF_CTX_MAX` / `EHEM_HKDF_SALT_MAX` 128 in a shared block before the cipher section (wrap 070, derive 120, ecdh_hkdf 170 and kdf 210 reuse them); `ehem_encrypt(ctx, kid, alg, msg, msg_len, aad, aad_len, const ehem_derive_args *derive, out)` / `ehem_decrypt(ctx, kid, alg, msg, msg_len, iv, iv_len, tag, tag_len, aad, aad_len, derive, out)` exactly as REQ-OPS-006; `ehem_ciphertext` = ciphertext/len + iv[EHEM_CIPHER_IV_MAX] + iv_len + tag[EHEM_CIPHER_TAG_LEN] + tag_len; removed `EHEM_CIPHER_ALG_AES128/192/256_ECB`, `EHEM_CIPHER_IV_LEN`, `EHEM_CIPHER_HKDF_CTX_MAX`, has_iv / has_tag; added `EHEM_CIPHER_ALG_CHACHA20_POLY1305`, `EHEM_CIPHER_IV_MAX` 16, `_CBC_IV_LEN` 16, `_GCM_IV_LEN` 12, `_CHACHA_NONCE_LEN` 12; `EHEM_CIPHER_AAD_MAX` 16 → 256; MSG_MAX / CT_MAX / TAG_LEN kept. No exported function added or removed (macros and a typedef only) — tests/unit/exports_baseline_2.0.txt unchanged, export gate green. Code (src/proto_crypto.c): `check_derive_args` (exactly one peer via check_peer_args(allow_none 0), hkdf_ctx / hkdf_salt ≤ 128 with no NULL behind a length, a non-NULL pointer with length 0 = omitted, the 7-byte `encedo-` prefix → ARG) and `add_derive_fields` (peer, `hkdf_ctx`, `hkdf_salt` — never `ctx`) as static helpers for STEP-M14-070 to reuse; the 7-literal table `k_cipher_algs` (mode CBC / GCM / CHACHA) replaces the length-10 rule; `cipher_check` (kid, allowlist, msg 1..max, aad ≤ 256 / NULL-with-length / any aad with CBC) + `cipher_body` ({kid, msg, alg, iv?, tag?, aad?, derive members}); encrypt decodes the reply iv with `decode_reply_exact` to exactly 16 (CBC) / 12 (GCM, ChaCha) and requires the 16-byte tag for AEAD (else PROTOCOL / 200), a CBC reply's tag is not read (tag_len 0); decrypt adds CBC msg % 16, iv required (CBC 16, GCM 12 or 16, ChaCha 12), AEAD tag 16 required, a tag with CBC (a nonzero tag_len; at tag_len 0 the pointer is ignored, so a CBC ehem_ciphertext's tag / tag_len pass unchanged) → ARG (L8); `implements: REQ-OPS-006` at both bindings. The mode-0 key-size rule is documented, not pre-checked. Wrap / unwrap keep their 1.x signatures and `ctx` field (STEP-M14-070); their hkdf_ctx guard now uses `EHEM_HKDF_CTX_MAX` (128, the device's limit) because EHEM_CIPHER_HKDF_CTX_MAX is removed (REQ-OPS-006 names the limit as shared with wrap; test_wrap_guards_and_406 gains a 129-byte → ARG line) and their header text drops the now-wrong reference to encrypt's `encedo-aes`. `ehem_random` calls `ehem_encrypt(…, NULL, &ct)` and takes ≤ ct->iv_len bytes (the has_iv branch is gone: encrypt guarantees 16 for CBC); its header and API-GUIDE row say it needs an AES128 key on 1.3.x (N3); STEP-M14-200 replaces it. Plaintext-bearing buffers are unchanged (REQ-API-014 is STEP-M14-190's). crypto_ref (tests/support, both backends): `ref_hash` {REF_SHA256, REF_SHA384, REF_SHA512} + `ref_hkdf` (wolfSSL wc_HKDF WC_SHA256/384/512 guarded by WOLFSSL_SHA384 / WOLFSSL_SHA512; OpenSSL EVP_KDF HKDF with the digest name), `ref_hkdf_sha256` kept as a wrapper, `ref_aes_cbc_encrypt` (PKCS#7; wolfSSL wc_AesCbcEncrypt under !NO_AES_CBC, OpenSSL EVP_aes_*_cbc), `ref_chacha20_poly1305_encrypt` (wolfSSL wc_ChaCha20Poly1305_Encrypt under HAVE_CHACHA && HAVE_POLY1305, OpenSSL EVP_chacha20_poly1305 under !OPENSSL_NO_CHACHA && !OPENSSL_NO_POLY1305), each answering CRYPTO_REF_UNSUPPORTED without its primitive; the two backends give identical bytes for RFC 5869 A.1 (HKDF-SHA256 OKM as published), HKDF-SHA384 / -512, RFC 8439 §2.8.2 (tag 1ae10b594f09e26a7e902ecbd0600691 as published), AES-CBC and 12 / 16-byte-IV GCM (scratchpad step-m14-060/refcheck). Only the two crypto_ref_*.c include library headers (tests_backend_free green). tests/README.md lists the new primitives and the skip rule. examples/ do not call ehem_encrypt / ehem_decrypt (they build in ./dev ci). Cross-repo, not changed here: encedo-hem-tool and encedo-pkcs11 callers of ehem_encrypt / ehem_decrypt move to `ehem_derive_args` and iv_len / tag_len (API-GUIDE migration row); hem-tool's `random` needs an AES128 transient key on 1.3.x. Difference log: five rows (reply iv / tag, ECB / ChaCha, the mode-0 key size, the HKDF-SHA512 derivation, decrypt GCM-16 IV / CBC integrity / aad 256 / unknown kid) and a run section. TRACE not regenerated, REQ status unchanged (the lead's)."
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
- [x] `ehem_derive_args`, the new encrypt / decrypt signatures, the
      allowlist, the IV / tag / aad rules, the reserved-prefix and peer
      checks implemented; `implements: REQ-OPS-006`.
      — include/ehem/crypto.h + src/proto_crypto.c (`check_derive_args`,
      `add_derive_fields`, `k_cipher_algs`, `cipher_check`, `cipher_body`,
      `decode_reply_exact`; the decrypt iv / tag / CBC-length rules);
      `implements: REQ-OPS-006` at both bindings and their header docs;
      `ehem_random` follows the new signature (evidence.notes).
- [x] `ehem_ciphertext` reshaped; the ECB and IV_LEN constants removed; the
      new constants defined.
      — iv[EHEM_CIPHER_IV_MAX] + iv_len, tag[EHEM_CIPHER_TAG_LEN] +
      tag_len; the three ECB macros, `EHEM_CIPHER_IV_LEN` and
      `EHEM_CIPHER_HKDF_CTX_MAX` gone (no exported function changed, the
      export baseline is unchanged); `EHEM_CIPHER_ALG_CHACHA20_POLY1305`,
      `EHEM_CIPHER_IV_MAX`, `_CBC_IV_LEN`, `_GCM_IV_LEN`,
      `_CHACHA_NONCE_LEN`, `EHEM_HKDF_CTX_MAX`, `EHEM_HKDF_SALT_MAX`
      defined, `EHEM_CIPHER_AAD_MAX` 256.
- [x] crypto_ref: `ref_hkdf` (SHA-256 / 384 / 512) and
      `ref_chacha20_poly1305_encrypt` on both backends,
      `CRYPTO_REF_UNSUPPORTED` where missing; tests_backend_free green.
      — plus `ref_aes_cbc_encrypt` (the CBC cross-check) and
      `ref_hkdf_sha256` kept as a wrapper; guards WOLFSSL_SHA384 /
      WOLFSSL_SHA512 / NO_AES_CBC / HAVE_CHACHA && HAVE_POLY1305 and
      OPENSSL_NO_CHACHA / OPENSSL_NO_POLY1305; both backends byte-equal on
      the RFC 5869 / RFC 8439 vectors (evidence.tests 3);
      tests_backend_free Passed on all five local legs.
- [x] Unit cases listed above green (`verifies: REQ-OPS-006`).
      — test_cipher 9/9: the five named cases as the Notes list them
      (evidence.tests 1) plus test_decrypt_cbc_from_ciphertext (the review
      fix: a CBC ehem_ciphertext decrypts via its own tag / tag_len 0);
      seven binding mutations caught (entry 2) and two more on the CBC tag
      check (review-fix entry).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_crypto.c`.
      — 40/40 on gcc, clang, gcc-openssl, clang-openssl and asan; the
      seven gates Passed on every leg; MinGW clean for proto_crypto.c, the
      header, both test files and both crypto_ref backends
      (evidence.tests 4); rerun after the review fix with the same result
      (review-fix entry; the crypto_ref files were not touched by it).
- [x] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_cipher_live` green including the byte-exact HKDF-SHA512 legs and
      the ChaCha legs (a backend's `CRYPTO_REF_UNSUPPORTED` skip printed and
      recorded); no integration test green before this step fails after it.
      — both full runs 13 pass / 8 fail, test_cipher_live green, the
      failing eight at the STEP-M14-040 run's lines; alone on each backend
      13 HKDF-SHA512 matches and the ChaCha legs green; neither backend
      printed a skip (recorded; MSYS2's wolfSSL unverified)
      (evidence.tests 5-6); after the review fix test_cipher_live alone
      3/3 on both backends again (review-fix entry; it is the only
      integration binary that calls ehem_decrypt).
- [x] crypto.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written.
      — crypto.h: the shared derive block, the selectors with the CBC /
      GCM / ChaCha mechanics, the sizes, `ehem_ciphertext`, `ehem_encrypt`
      / `ehem_decrypt` (key flows, HKDF-SHA512 label / salt / L, the reply
      and input rules, CBC's missing integrity, the 1.3.1 statuses), the
      wrap cross-reference to `encedo-aes` dropped, `ehem_random`'s AES128
      requirement; API-GUIDE: five module rows (encrypt, decrypt,
      `ehem_derive_args` + the HKDF limits, the selectors, the IV / tag
      sizes; the limits row and the `ehem_random` row updated) and six
      "Migrating from 1.x" rows; tests/README.md lists the new crypto_ref
      primitives. Review fix: the decrypt doc and both API-GUIDE decrypt
      rows state the CBC tag rule as the code applies it (tag_len 0, the
      pointer ignored), matching the migration row's "pass ct->iv,
      ct->iv_len, ct->tag, ct->tag_len".
- [x] REQ-OPS-006 criteria this step meets ticked with evidence;
      difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done — REQ-OPS-006
      12 of 13 criteria ticked (open: the physical validation,
      STEP-M14-310); five difference-log rows and a run section. TRACE
      regeneration (and the status change) is the lead's — this run was
      told not to regenerate it.
