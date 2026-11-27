---
id: REQ-OPS-006
title: Bindings for /api/crypto/cipher/encrypt and /api/crypto/cipher/decrypt — AES by KID
status: needs-reverify
priority: must
revision: 3   # 2026-11-26 (M14): MEANING CHANGE (decision D13) — the derived-mode inputs move into `const ehem_derive_args *derive` (NULL = stored key) and go out as `hkdf_ctx` + `hkdf_salt` (1..128 B each; the 1.x `ctx` field is silently ignored by 1.3.1); the derived key is HKDF-SHA512 with info "encedo-encrypt:v1:<alg lowercase>:" ‖ ctx; a 7-literal alg allowlist adds CHACHA20-POLY1305 and drops ECB (compiled out on 1.3.1); IV 16 B for CBC, 12 B for GCM / ChaCha20-Poly1305 (decrypt also accepts a 16-byte GCM IV), `ehem_ciphertext` gets iv_len / tag_len instead of has_iv / has_tag; aad ≤ 256 and AEAD-only; a stored key must match the alg size exactly; device statuses per REQ-API-013; the 1.2.2 live records and the "encedo-aes" probe move to History; verified → needs-reverify until STEP-M14-060 is done
source: ARCHITECTURE.md §6, §11 (M6: GCM IV/tag handling); encedo-hem-api-doc crypto/cipher-encrypt.md, crypto/cipher-decrypt.md, FIRMWARE_NOTES.md:49; encedo_firmware api_crypto.c api_post_crypto_cipher_encrypt/_decrypt + crypto.c CRYPTO_Encrypt/CRYPTO_Decrypt (fw v1.2.2); HEM-SDK-7 (AES), HEM-OP-1; approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D13 (`ehem_derive_args`, `hkdf_ctx` + `hkdf_salt` 1..128 B, the 7-literal allowlist with EHEM_CIPHER_ALG_CHACHA20_POLY1305, ECB constants removed, `ehem_ciphertext` iv[EHEM_CIPHER_IV_MAX] + iv_len / tag[16] + tag_len, EHEM_CIPHER_IV_LEN → EHEM_CIPHER_IV_MAX 16 / _GCM_IV_LEN 12 / _CBC_IV_LEN 16 / _CHACHA_NONCE_LEN 12, decrypt iv required, aad ≤ 256 AEAD-only, exact mode-0 key size, the label "encedo-encrypt:v1:<alg>:", crypto_ref HKDF-SHA512), D8 (client-side pre-validation: reserved prefix "encedo-", inputs the device validates then ignores) and D2 (device status mapping) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2-4; OAS 1.3.1 385-387 (reserved HKDF prefix), 440 (ChaCha20-Poly1305, GCM aad 256 among the 1.3.x changes), 452-463 (1.2.x key storage unreadable), 497-499 (mode-0 alg size must equal the key size, DEV-519), 5988-6143 (`POST /api/crypto/cipher/encrypt`: device-generated IV 5995-5999, key modes and HKDF-SHA512 label 6001-6012, field check order and status by a second kid lookup 6043-6047, statuses 6088-6138), 6144-6292 (`POST /api/crypto/cipher/decrypt`: CBC padding / no integrity / AEAD 6151-6156, key modes 6158-6169, field check order 6200-6204, statuses 6236-6287), 11650-11679 (`pubkey`, `hkdf_ctx`, `hkdf_salt`), 11694-11709 (`CryptoCipherAlg`: 7 literals, exact key size, ECB → 400), 12023-12149 (`CryptoCipherEncryptRequest` / `Reply`, `CryptoCipherDecryptRequest` / `Reply`: aad 12045-12052, reply iv / tag 12062-12082, decrypt msg / iv / tag 12098-12123) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:1686 (`api_post_crypto_cipher_encrypt`; ChaCha / 10-char AES parsing and ECB gate :1803-1836; `hkdf_ctx` "C13: was ctx" :1885; status :2083-2085), :2108 (`api_post_crypto_cipher_decrypt`; `hkdf_ctx` :2310; IV length per alg :2340-2372), :129-142 (`crypto_kid_status`), Firmware/src/crypto.c:93-118 (`CRYPTO_HKDF_CONTEXT_AES`, `crypto_cipher_label`), :2526 (`CRYPTO_Encrypt`; exact key size :2580-2608; HKDF-SHA512 :2645-2686), :2805 (`CRYPTO_Decrypt`), Firmware/src/crypto.h:26-27 (`CRYPTO_AES_GCM_AAD_MAX_LENGTH` 256, `CRYPTO_AES_ECB` 0), :33-34 (HKDF salt / ctx 128) and Firmware/src/misc.c:2026-2041 (`hkdf_ctx_reserved`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items cipher-hkdf-fields, cipher-gcm-iv-12, cipher-ecb-removed, cipher-chacha20-poly1305, cipher-aad-limit, cipher-mode0-key-size, decrypt-cbc-and-required-fields, hkdf-reserved-and-silent-ignores, crypto-status-reform, crypto-ref-gains; design questions 5-10, 21; SDK include/ehem/crypto.h:254-360, src/proto_crypto.c:689-733, :780-787, :807-825, :894-899); baseline run 2026-11-26 on the virtual HEM (test_cipher_live: every AES-GCM encrypt → EHEM_ERR_PROTOCOL on the 12-byte IV; AES256-ECB → 400; AES128-GCM on an AES256 key and AES256-GCM on an AES128 key → 400 — finding N3)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-004", "REQ-API-013", "REQ-API-014"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/cipher/encrypt and /api/crypto/cipher/decrypt — AES by KID

The SDK SHALL provide `ehem_encrypt(ctx, kid, alg, msg, msg_len, aad,
aad_len, derive, &out)` over `POST /api/crypto/cipher/encrypt` — returning
a caller-owned `ehem_ciphertext` with the ciphertext, the device-generated
IV (16 bytes for CBC, 12 for GCM and ChaCha20-Poly1305) and, for the AEAD
algorithms, the 16-byte tag — and its mirror `ehem_decrypt(ctx, kid, alg,
msg, msg_len, iv, iv_len, tag, tag_len, aad, aad_len, derive, &out)` over
`POST /api/crypto/cipher/decrypt` returning `{plaintext}` (zeroized on
free), where `derive` NULL selects the stored key `kid` and a non-NULL
`ehem_derive_args` the key derived by ECDH and HKDF-SHA512.

- **Public surface (2.0)** in include/ehem/crypto.h, each new symbol with
  a docs/API-GUIDE.md entry and every removal listed in "Migrating from
  1.x" (REQ-API-012):
  ```c
  typedef struct ehem_derive_args {
      const char    *ext_kid;                         /* peer key on the device, or NULL   */
      const uint8_t *pubkey;    size_t pubkey_len;    /* raw peer public key, or NULL / 0  */
      const uint8_t *hkdf_ctx;  size_t hkdf_ctx_len;  /* 1..EHEM_HKDF_CTX_MAX; NULL / 0 omits      */
      const uint8_t *hkdf_salt; size_t hkdf_salt_len; /* 1..EHEM_HKDF_SALT_MAX; NULL / 0 = no salt */
  } ehem_derive_args;
  #define EHEM_CIPHER_ALG_AES128_CBC        "AES128-CBC"   /* also _AES192_CBC, _AES256_CBC */
  #define EHEM_CIPHER_ALG_AES128_GCM        "AES128-GCM"   /* also _AES192_GCM, _AES256_GCM */
  #define EHEM_CIPHER_ALG_CHACHA20_POLY1305 "CHACHA20-POLY1305"
  #define EHEM_CIPHER_IV_MAX           16
  #define EHEM_CIPHER_CBC_IV_LEN       16
  #define EHEM_CIPHER_GCM_IV_LEN       12
  #define EHEM_CIPHER_CHACHA_NONCE_LEN 12
  #define EHEM_CIPHER_TAG_LEN          16
  #define EHEM_CIPHER_AAD_MAX          256
  #define EHEM_HKDF_CTX_MAX            128   /* shared by cipher, wrap (REQ-OPS-009) and ecdh_hkdf (REQ-OPS-013) */
  #define EHEM_HKDF_SALT_MAX           128
  typedef struct ehem_ciphertext {
      uint8_t *ciphertext; size_t ciphertext_len;
      uint8_t  iv[EHEM_CIPHER_IV_MAX];   size_t iv_len;   /* 16 CBC, 12 GCM / ChaCha20-Poly1305 */
      uint8_t  tag[EHEM_CIPHER_TAG_LEN]; size_t tag_len;  /* 16 AEAD, 0 CBC */
  } ehem_ciphertext;
  EHEM_API ehem_rc ehem_encrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *aad, size_t aad_len,
                                const ehem_derive_args *derive /* NULL = stored key */,
                                ehem_ciphertext **out);
  EHEM_API ehem_rc ehem_decrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *tag, size_t tag_len,
                                const uint8_t *aad, size_t aad_len,
                                const ehem_derive_args *derive, ehem_plaintext **out);
  ```
  Removed: `EHEM_CIPHER_ALG_AES128_ECB` / `_AES192_ECB` / `_AES256_ECB`,
  `EHEM_CIPHER_IV_LEN`, `EHEM_CIPHER_HKDF_CTX_MAX` (64), the
  `has_iv` / `has_tag` members and the positional `ext_kid` / `pubkey` /
  `hkdf_ctx` parameters. `EHEM_CIPHER_MSG_MAX` (2048), `EHEM_CIPHER_CT_MAX`
  (2064), `ehem_plaintext` and the `_free` functions stay.
  `ehem_derive_args` is caller-allocated without `abi_size`, so its layout
  is fixed for the 2.x line; `ehem_wrap` / `ehem_unwrap` take the same
  struct (REQ-OPS-009).
- **`alg` allowlist** (decision D13): exactly one of `AES128-CBC`,
  `AES192-CBC`, `AES256-CBC`, `AES128-GCM`, `AES192-GCM`, `AES256-GCM`,
  `CHACHA20-POLY1305` (case-sensitive); anything else, `AES*-ECB` included,
  is `EHEM_ERR_ARG`. The SDK needs the mode to know the IV length, whether
  a tag belongs to the request and whether `aad` applies. CBC adds and
  strips PKCS#7 padding on the device and is unauthenticated (a modified
  block that keeps a valid padding decrypts with 200, OAS 6153-6155); GCM
  and ChaCha20-Poly1305 (RFC 8439, 256-bit key) authenticate `msg` and
  `aad`. ECB is compiled out of 1.3.1 (`CRYPTO_AES_ECB 0`, OAS
  11708-11709).
- **IV and tag:** the device always generates the IV / nonce, so encrypt
  sends none (OAS 5995-5999). The encrypt reply's `iv` decodes to exactly
  16 bytes for CBC and 12 for GCM / ChaCha20-Poly1305, and an AEAD reply
  carries a 16-byte `tag` — otherwise `EHEM_ERR_PROTOCOL`; `tag_len` is 0
  for CBC. Decrypt always sends `iv`: CBC exactly 16, GCM 12 or 16 (the
  16-byte form decrypts ciphertexts made before firmware 1.3.x or by other
  implementations, study design question 21), ChaCha20-Poly1305 exactly
  12 (OAS 12108-12115); an AEAD decrypt sends the 16-byte `tag`, a CBC
  decrypt sends none.
- **Key flows** (OAS 6001-6012, 6158-6169):
  - `derive` NULL — **stored key** (mode 0): `kid` names an AES key whose
    size equals the key size of `alg`; ChaCha20-Poly1305 needs an `AES256`
    key. A mismatch is the device's 400 after the lookup — the 1.x rule
    that a larger stored key served a smaller `alg` by truncation is gone
    (OAS 497-499, 11704-11709; crypto.c:2580-2608). The SDK cannot see the
    stored size and leaves this to the device.
  - `derive` non-NULL — **ECDH-derived** (modes 1 / 2): exactly one of
    `derive->ext_kid` / `derive->pubkey`, with the peer rules and formats
    of REQ-OPS-004 (`kid` an ECDH private key; the device would let
    `ext_kid` win, the SDK refuses both). Key = HKDF-SHA512 with IKM = the
    full-length shared secret, salt = `hkdf_salt` (absent = no salt),
    info = `"encedo-encrypt:v1:<alg>:"` ‖ `hkdf_ctx` with `<alg>` the
    lowercase literal (`aes128-cbc` … `aes256-gcm`, `chacha20-poly1305`),
    L = 16 / 24 / 32 bytes (32 for ChaCha20-Poly1305) (OAS 6008-6009;
    crypto.c:93-118, :2645-2686). The fields go out as `hkdf_ctx` and
    `hkdf_salt` — never `ctx`, which 1.3.1 drops as an unknown field (OAS
    6040-6041, api_crypto.c:1885). Encrypt and decrypt derive the same key
    from the same `alg`, peer, `hkdf_ctx` and `hkdf_salt`.
- **Scope:** exact `keymgmt:use:<kid>`, role `M` refused (OAS 6014-6021) —
  the shared per-KID cached token.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; decisions D8, D13):
  - NULL `ctx` / `kid` / `alg` / `msg` / `out`; `kid` not 32 hex; `alg`
    outside the allowlist;
  - encrypt `msg_len` outside 1..2048; decrypt `msg_len` outside 1..2064,
    or not a multiple of 16 with a CBC `alg`;
  - `aad_len` above 256, a NULL `aad` with a nonzero length, or any `aad`
    with a CBC `alg` (the device validates and then ignores it, OAS
    12050-12051);
  - decrypt: a NULL `iv` or an `iv_len` the `alg` does not take (above); an
    AEAD `alg` without a 16-byte `tag`; a `tag` with a CBC `alg` (validated
    and then ignored by the device, OAS 12121-12123);
  - `derive` with both or neither peer (neither would be mode 0 carrying
    HKDF inputs the device validates and ignores, OAS 6004); `ext_kid` not
    32 hex; `pubkey_len` 0 or above 67; `hkdf_ctx_len` / `hkdf_salt_len`
    above 128; a NULL pointer with a nonzero length; an `hkdf_ctx` whose
    first 7 bytes are `encedo-` (the reserved prefix, OAS 385-387,
    11667-11670);
  - an `http://` context (REQ-NET-007).
- **Device statuses** (REQ-API-013; the operation's status comes from a
  second lookup of `kid`, `crypto_kid_status` api_crypto.c:129-142, OAS
  6043-6047, 6200-6204): 400 — field errors, a mode-0 key that is not AES
  or not of the `alg` size, a modes-1/2 `kid` that is not an ECDH private
  key (on decrypt also a failed load of the own key in modes 1/2) →
  `EHEM_ERR_ARG` with http_status 400; 403 → `EHEM_ERR_SCOPE_DENIED`; 404
  (kid not found) → `EHEM_ERR_NOT_FOUND`; 406 — GCM / ChaCha20-Poly1305
  authentication failure, CBC padding failure, a library, HKDF or ECDH
  failure, and in modes 1/2 an `ext_kid` that is missing, without `ECDH`
  or on another curve, or a bad peer point (note: an unknown `ext_kid` is
  406 here, 404 on `crypto/ecdh`) → `EHEM_ERR_DEVICE`; 409 (self-test
  failure, not initialised, busy, repository not ready, record CRC
  failure) → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.
- **Secret hygiene:** the encrypt request (plaintext) and the decrypt
  response (plaintext) with their encode / decode buffers and JSON trees
  are wiped before release (REQ-API-014); `ehem_plaintext_free` zeroizes.

**Rationale:** M6 milestone core — "AES encrypt/decrypt (GCM IV/tag
handling)" (ARCHITECTURE §11). AES keys became creatable at M5. Also the
substrate for REQ-OPS-002 (`ehem_random` harvests encrypt's IV), which is
why encrypt must expose the returned IV verbatim. *(fw 1.2.2, history:
REQ-OPS-002 is superseded by REQ-OPS-010 on 1.3.x, which reads
`crypto/random` and needs no cipher request.)*

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** seven device changes
meet this binding, and the user settled the SDK side in D13. (1) The HKDF
context field is `hkdf_ctx` (firmware comment "C13: was ctx",
api_crypto.c:1885, :2310) and unknown fields are ignored (OAS 6040-6041),
so the 1.x binding's `ctx` is dropped silently: a decrypt with the wrong
context succeeds and the derived key is not the one a peer computes. (2)
The derived key is HKDF-SHA512 with a per-algorithm label and an optional
salt (OAS 6008-6009), not HKDF-SHA256 with `"encedo-aes"`; ciphertexts
derived by 1.2.2 do not decrypt, and 1.2.2 stored keys are unreadable
after the upgrade anyway (OAS 452-463). (3) GCM uses a 12-byte IV (OAS
5996-5997, 12076-12078) — the 1.x fixed 16-byte decode made every GCM
encrypt return `EHEM_ERR_PROTOCOL` in the baseline run. (4) ECB is
compiled out (OAS 11708-11709; baseline: `AES256-ECB` → 400). (5)
ChaCha20-Poly1305 is new (OAS 440, 11703-11705) and the 1.x "exactly 10
characters" rule blocked it. (6) GCM / ChaCha20-Poly1305 `aad` grows to
256 bytes (OAS 440, 12045-12052). (7) A stored key has to match the `alg`
size exactly (OAS 497-499; baseline N3: AES128-GCM on an AES256 key and
AES256-GCM on an AES128 key both 400). The status clean-up (OAS 434-435,
6043-6047) replaces the 1.x catch-all 406 with 400 / 404 / 406 / 409. The
user chose one `ehem_derive_args` struct for the four cipher / wrap calls
over two more positional parameters (study design question 5; decrypt
would have grown to 19 parameters), the 7-literal allowlist (question 6),
removed ECB constants (question 7, a compile error being the honest
signal), the `iv_len` / `tag_len` layout (question 8), and client-side
refusal of the reserved prefix and of inputs the device validates and
then ignores (questions 9-10; D8) — the class of failure that hid the
`ctx` rename. A CBC `msg` that is not whole blocks and an AEAD decrypt
without its tag are deterministic device 400s (OAS 6239-6242), and a tag
sent with CBC is validated and then ignored (OAS 12121-12123); all three
are checked locally under the same rule.
The 1.2.2 records stay below (fw 1.2.2, history).

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-060): the encrypt body carries
      exactly `{kid, msg(b64), alg}` + `aad` only when given; with
      `derive` exactly one of `ext_kid` / `pubkey(b64)` and `hkdf_ctx(b64)`
      / `hkdf_salt(b64)` only when given; never a field named `ctx` or
      `iv`; the decrypt body adds `iv` always and `tag` for AEAD only —
      body bytes asserted for CBC, GCM and ChaCha20-Poly1305, mode 0 and
      mode 2 with `hkdf_ctx` and `hkdf_salt`.
- [ ] Unit: encrypt replies decode into `ehem_ciphertext` — CBC 16-byte
      `iv`, `tag_len` 0; GCM and ChaCha20-Poly1305 12-byte `iv`, 16-byte
      `tag`; a GCM `iv` of 16 or 13 bytes, a CBC `iv` of 12, a missing
      `iv`, or an AEAD reply without a 16-byte `tag` → `EHEM_ERR_PROTOCOL`;
      decrypt yields `{plaintext}`, zeroized on free, and a zero-length
      plaintext is legal.
- [ ] Unit: pre-validation → `EHEM_ERR_ARG` with zero transport calls for
      `AES256-ECB`, `aes256-gcm`, `AES-GCM` and NULL `alg`; encrypt `msg`
      0 / 2049 and decrypt `msg` 2065 bytes; a 17-byte CBC decrypt `msg`;
      `aad` of 257 bytes and any `aad` with `AES256-CBC` (256 bytes with
      GCM passes); decrypt with a NULL `iv`, a 12-byte CBC `iv`, a 15-byte
      GCM `iv`, a 16-byte ChaCha20-Poly1305 nonce, an AEAD `tag` missing or
      of 15 bytes, a `tag` with CBC; `derive` with both and with neither
      peer, `pubkey_len` 68, `hkdf_ctx` / `hkdf_salt` of 129 bytes,
      `hkdf_ctx` "encedo-x" (while "encedo" passes), a NULL pointer with a
      nonzero length.
- [ ] Unit: device 400 → `EHEM_ERR_ARG` (http_status 400), 403 →
      `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, 406 →
      `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE`; after `ehem_encrypt` with
      a kid, `ehem_decrypt` with the same kid performs no second token
      acquisition (request count asserted).
- [ ] Rev 3: include/ehem/crypto.h and docs/API-GUIDE.md describe the
      allowlist, the IV / tag rules, the HKDF-SHA512 label, `hkdf_salt`,
      the exact mode-0 key size, CBC's missing integrity and the 1.3.1
      statuses — no "ECB", "16 bytes even for GCM", "encedo-aes",
      "HKDF-SHA256" or "≤ the stored key width" text is left; "Migrating
      from 1.x" lists every removal above; the docs_coverage gate lists the
      new symbols.
- [ ] Live on the virtual HEM: an `EHEMTEST` AES256 key — `AES256-GCM`
      encrypt without and with `aad` (incl. a 256-byte `aad`) gives a
      12-byte `iv`, a 16-byte `tag` and a `msg`-length ciphertext; decrypt
      returns the original; a flipped tag bit and a wrong `aad` →
      `EHEM_ERR_DEVICE`, http_status 406; two encrypts of one message give
      different IVs; cleanup per REQ-TEST-003.
- [ ] Live: on the same key `AES256-CBC` round-trips a 40-byte `msg`
      (48-byte ciphertext, 16-byte `iv`, no tag) and `CHACHA20-POLY1305`
      round-trips with a 12-byte nonce and a 16-byte tag, a flipped tag bit
      → 406. The CBC ciphertext with bit 0 of its 32nd byte (the last byte
      of the second block) flipped → `EHEM_ERR_DEVICE`, http_status 406
      (PKCS#7 padding); decrypted under another 16-byte `iv` it gives
      `EHEM_OK` with only the first block changed (CBC has no integrity,
      OAS 6152-6155).
- [ ] Live exact key size: `AES128-GCM` on the AES256 key and `AES256-GCM`
      on an `EHEMTEST` AES128 key → `EHEM_ERR_ARG`, http_status 400;
      `CHACHA20-POLY1305` on the AES128 key → `EHEM_ERR_ARG`, 400;
      `AES128-GCM` on the AES128 key round-trips.
- [ ] Live derived-key cross-check (mode 2): an `EHEMTEST` CURVE25519 key
      and a local X25519 peer; the device's `AES256-GCM` ciphertext and tag
      equal a local AES-256-GCM under HKDF-SHA512(Z, `hkdf_salt`,
      `"encedo-encrypt:v1:aes256-gcm:"` ‖ `hkdf_ctx`, 32) with the
      returned IV — with both inputs, with neither, and with only
      `hkdf_ctx`; likewise `AES128-CBC` (label `aes128-cbc`, 16-byte key)
      and `CHACHA20-POLY1305` (label `chacha20-poly1305`), each skipped
      with a message where the tests/support crypto_ref backend answers
      `CRYPTO_REF_UNSUPPORTED`.
- [ ] Live (regression for the silent drop): a mode-2 ciphertext decrypts
      with its own `hkdf_ctx` and fails with another one →
      `EHEM_ERR_DEVICE`, http_status 406.
- [ ] Live (legacy IV): an `AES256-GCM` ciphertext made locally under the
      mode-2 derived key with a 16-byte IV decrypts on the device.
- [ ] Live: an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404.
- [ ] Physical validation (STEP-M14-310): the GCM and ChaCha20-Poly1305
      round trips and the mode-2 `AES256-GCM` cross-check repeat on the
      physical 1.3.1 device.

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(the unit criterion is ticked when
moved here: the rev-2 `verified` status rests on STEP-M6-040 —
tests/unit/test_cipher.c, 5 cases; tests/integration/test_cipher_live.c,
3 cases live green 2026-07-17)*
- [x] Against the fake transport: encrypt body carries exactly
      `{kid, msg(b64), alg}` + `aad`/`ext_kid`/`pubkey`/`ctx` only when
      given (no `iv` field ever); decrypt body adds `iv`/`tag` when given;
      response `ciphertext`/`iv`/`tag`/`plaintext` decoded into
      caller-owned buffers (iv/tag absent → zeroed/flagged, ECB shape);
      plaintext zeroized on free; error mapping and `EHEM_ERR_ARG`
      pre-validation with zero transport calls (unit tests asserting body
      bytes).
- [x] Live GCM round-trip (test_cipher_live, my.ence.do fw v1.2.2-DIAG,
      2026-07-17) on an `EHEMTEST` AES-256 key: encrypt ±aad → 16-byte iv +
      16-byte tag + msg-length ciphertext → decrypt returned the original;
      flipped tag bit → 406; wrong aad → 406.
- [x] Live CBC/ECB (same run): CBC round-tripped a 40-byte msg (device
      padded to 48/stripped); ECB round-tripped 32 bytes with NO iv in the
      response; two encrypts → different iv (REQ-OPS-002's source
      confirmed); AES128-GCM on the AES-256 key succeeded (width
      truncation) while AES256-GCM on an AES-128 key → 406; cleanup clean.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-17, test_cipher_live):** the
      derived-mode AES key is **HKDF-SHA256(raw ECDH secret, salt=none,
      info = `"encedo-aes"` ‖ ctx-bytes)** — reproduced locally
      byte-for-byte (ciphertext AND tag, with and without a ctx suffix);
      the doc's `"encedo"` default does NOT match (device > doc; the
      prefix is fixed, ctx only appends). Interop rule recorded in the
      ehem_encrypt() header doc; the probe asserts both candidates so a
      firmware change surfaces as a failure.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      the signature `ehem_encrypt(ctx, kid, alg, msg, msg_len, aad,
      aad_len, ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len, &out)`
      returning `{ciphertext; iv (CBC/GCM, 16 bytes); tag (GCM, 16
      bytes)}`; "`alg` is required (device 400 unless exactly 10 chars)"
      with the nine literals `AES128-ECB` … `AES256-GCM`; "IV … echoed back
      for CBC/GCM; absent for ECB"; "Direct: the requested width must be ≤
      the stored key width (an AES-256 key serves AES128-* by truncation,
      crypto.c:1304-1321)"; "ECDH-derived (optional `hkdf_ctx` ≤ 64 bytes):
      AES key = HKDF-SHA256(ECDH secret, info = `"encedo-aes"` + ctx
      bytes)"; GCM `aad` ≤ 16 bytes; decrypt iv / tag optional; "Errors:
      403 → `EHEM_ERR_SCOPE_DENIED`; 400 → `EHEM_ERR_DEVICE`; 406
      (key/width mismatch, tag mismatch, ECDH failure) → `EHEM_ERR_DEVICE`"
      (fw v1.2.2).
