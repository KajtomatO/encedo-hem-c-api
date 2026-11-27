---
id: REQ-OPS-011
title: Binding for /api/crypto/kdf (HKDF / SP 800-108 from a stored HMAC key)
status: approved
priority: must
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D25 — `ehem_kdf(ctx, kid, alg, salt, salt_len, info, info_len, okm, okm_len)` writes into a caller buffer; decision D8 — client-side pre-validation where the device rejects deterministically, incl. the reserved HKDF prefix `encedo-` of a decoded kdf `info`; decision D2 — device-request status mapping); ARCHITECTURE.md §11 M14 phase 4 (`crypto/kdf`); OAS 1.3.1 385-387 (reserved prefix `encedo-`), 394 (new route), 6739-6870 (`POST /api/crypto/kdf`: access, check order, field check order 6783-6784, statuses 6822-6850), 12364-12417 (`CryptoKdfRequest` / `CryptoKdfReply`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:3079-3281 (`api_post_crypto_kdf`; the `info` prefix check at :3211), Firmware/src/crypto.c:1667-1742 (`CRYPTO_KDF`: HMAC SHA2 key only, the PRF hash of the key type), Firmware/src/crypto.h:28-31 (`CRYPTO_KDF_HKDF`, `CRYPTO_KDF_SP800_108`, `CRYPTO_KDF_OUT_MIN` 16, `CRYPTO_KDF_OUT_MAX` 128) and Firmware/src/misc.c:2026-2041 (`hkdf_ctx_reserved`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items crypto-kdf, hkdf-reserved-and-silent-ignores, crypto-ref-gains; design question 18)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013", "REQ-API-014", "REQ-KEY-009", "REQ-OPS-006"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/kdf (HKDF / SP 800-108 from a stored HMAC key)

The SDK SHALL provide `ehem_kdf(ctx, kid, alg, salt, salt_len, info,
info_len, okm, okm_len)` over `POST /api/crypto/kdf`, sending `{kid, alg,
len[, salt(base64)][, info(base64)]}` with `len` = `okm_len` and writing
exactly `okm_len` decoded `okm` bytes into the caller's buffer.

- **Public surface:**
  `EHEM_API ehem_rc ehem_kdf(ehem_ctx *ctx, const char *kid, const char *alg, const uint8_t *salt, size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len);`
  with `#define EHEM_KDF_ALG_HKDF "HKDF"`, `#define EHEM_KDF_ALG_SP800_108
  "SP800-108"`, `#define EHEM_KDF_LEN_MIN 16` and `#define EHEM_KDF_LEN_MAX
  128` in include/ehem/crypto.h, each with a docs/API-GUIDE.md entry; the
  salt and info caps are the shared `EHEM_HKDF_SALT_MAX` /
  `EHEM_HKDF_CTX_MAX` (128 each) of REQ-OPS-006 — the device checks
  `salt` and `info` here against the same limits as every other HKDF input
  (firmware Firmware/src/api_crypto.c:3194, :3211 at tag 1.3.1).
- **`alg`:** exactly `HKDF` (RFC 5869, IKM = the stored key) or
  `SP800-108` (NIST SP 800-108r1 counter mode with an HMAC PRF:
  K(i) = HMAC(key, [i]₃₂ ‖ info ‖ [L]₃₂), i = 1.., L = len × 8 bits, both
  32-bit big-endian — OAS 12378-12385). The SDK checks the two literals
  client-side, because the salt rule below depends on them.
- **`len` / `okm_len`:** 16..128 bytes, sent as the JSON integer `len`.
- **`salt`:** optional HKDF salt, 1..128 bytes (NULL / 0 omits the field
  = no salt); with `SP800-108` a salt is refused (the device answers 400,
  OAS 12392-12398).
- **`info`:** optional, 1..128 bytes (NULL / 0 omits it = empty info). For
  HKDF it is the info; for SP 800-108 the fixed input data between the
  counter and L, which the caller builds (normally Label ‖ 0x00 ‖
  Context). A decoded value starting with the reserved prefix `encedo-`
  is refused (OAS 385-387, 12399-12407).
- **Key:** `kid` names a stored HMAC `SHA2-256` / `SHA2-384` /
  `SHA2-512` key; the PRF hash is the hash of the key type. A `SHA3-*`,
  `SHA1` or any other key is the device's 400 after the lookup (OAS
  12371-12377), which the SDK cannot pre-check. To keep derived material
  inside the device, `ehem_key_derive` is the binding (REQ-KEY-009, OAS
  6748-6749).
- **Reply:** `{"okm": <base64>}`; the decoded length equals `okm_len`, or
  the call is `EHEM_ERR_PROTOCOL`. On every failure `okm[0 .. okm_len)` is
  overwritten with zeros (when `okm` is non-NULL); the response body and
  its decode buffers are scrubbed (REQ-API-014).
- **Scope:** exact `keymgmt:use:<kid>` (case-sensitive, as `kid` is sent),
  role `M` refused (OAS 6752-6759); the per-KID cached token is shared with
  get / sign / hmac on the same key (REQ-AUTH-002).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`, `kid`,
  `alg` or `okm`; `kid` not 32 hex characters; `alg` not one of the two
  literals; `okm_len` outside 16..128; `salt_len` or `info_len` above 128;
  a NULL `salt` / `info` with a nonzero length; a salt with `SP800-108`;
  an `info` whose first 7 bytes are `encedo-`.
- **Device statuses** (REQ-API-013): 400 (field validation, or a key that
  is not an HMAC SHA2 key) → `EHEM_ERR_ARG` with http_status 400; 403 →
  `EHEM_ERR_SCOPE_DENIED`; 404 (kid not found) → `EHEM_ERR_NOT_FOUND`;
  406 (KDF library failure, key material not loadable) → `EHEM_ERR_DEVICE`;
  409 (self-test failure, not initialised, busy, repository not ready,
  record CRC failure) → `EHEM_ERR_STATE` (OAS 6822-6850).

**Rationale:** 1.3.1 adds `crypto/kdf` (OAS 394, 6739-6870): derived
keying material from a stored HMAC key returned to the host, the
counterpart of PKCS#11 `CKM_SP800_108_COUNTER_KDF` and HKDF derive (OAS
6745-6748). The output length is a request parameter, so the user chose a
caller buffer over an allocated struct (D25, study design question 18).
The pre-validation follows D8: every check listed is a deterministic 400
on the device (OAS 6783-6784, 6822-6829), and the reserved-prefix rule
protects the device's own HKDF labels (`encedo-derive:v1:`,
`encedo-encrypt:v1:`, `encedo-wrap:v1:`; OAS 385-387). The derived bytes
are secret material, hence the zeroized buffer on failure and the wire
hygiene of REQ-API-014. The live proofs need a key whose secret is known
locally: `ehem_key_derive` from an ECDH with a local peer gives exactly
that (REQ-KEY-009: HKDF-SHA512 with info `encedo-derive:v1:<type>`, OAS
5155-5160).

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-210): an HKDF call with salt and info
      sends exactly `{kid, alg:"HKDF", len, salt, info}`; an SP 800-108
      call without salt sends `{kid, alg:"SP800-108", len, info}`; omitted
      fields are absent (body bytes asserted); the decoded `okm` fills the
      caller's buffer.
- [ ] Unit: `alg` "hkdf" / "SP800-56C" / "", `okm_len` 15 and 129,
      `salt_len` 129, `info_len` 129, a salt with `SP800-108`, an info
      "encedo-x" (while the 6-byte "encedo" passes), a NULL pointer with a
      nonzero length and a malformed `kid` → `EHEM_ERR_ARG` with zero
      transport calls.
- [ ] Unit: an `okm` of `okm_len` − 1 or + 1 bytes, or a missing `okm` →
      `EHEM_ERR_PROTOCOL`; device 400 / 403 / 404 / 406 / 409 →
      `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` with http_status; in every
      failure case the `okm` buffer is all zero.
- [ ] Unit: after `ehem_key_get` on the same kid, `ehem_kdf` performs no
      second token acquisition (request count asserted).
- [ ] Live on the virtual HEM (device-internal cross-check, no key
      knowledge needed): on an `EHEMTEST` HMAC SHA2-256 key, `SP800-108`
      with `len` 32 equals `ehem_hmac` on the same key over
      [1]₃₂ ‖ info ‖ [256]₃₂.
- [ ] Live: an `EHEMTEST` HMAC SHA2-256 key and one SHA2-512 key, each
      derived through `ehem_key_derive` from an ECDH with a local X25519
      peer (REQ-KEY-009), give HKDF outputs (with and without salt) and
      SP 800-108 outputs (`len` 32 and the multi-block `len` 128) equal to
      local computations from the locally known key (tests/support
      crypto_ref HKDF and HMAC).
- [ ] Live: an `EHEMTEST` SHA3-256 key → `EHEM_ERR_ARG`, http_status 400;
      an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404; cleanup per
      REQ-TEST-003.
- [ ] Physical validation (STEP-M14-310): the SP 800-108 / HMAC
      cross-check and one HKDF cross-check repeat on the physical 1.3.1
      device.
