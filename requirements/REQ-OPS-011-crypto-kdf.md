---
id: REQ-OPS-011
title: Binding for /api/crypto/kdf (HKDF / SP 800-108 from a stored HMAC key)
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-210 done): approved → implemented — 7 of 8 criteria ticked (da026d8: ehem_kdf HKDF and SP 800-108 byte-exact against local references on the virtual HEM, the buffer zeroized on failure, the secret path); the physical criterion is carried by STEP-M14-310. Rev 1: 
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
- [x] Unit (fake transport, STEP-M14-210): an HKDF call with salt and info
      sends exactly `{kid, alg:"HKDF", len, salt, info}`; an SP 800-108
      call without salt sends `{kid, alg:"SP800-108", len, info}`; omitted
      fields are absent (body bytes asserted); the decoded `okm` fills the
      caller's buffer.
      — 2026-11-27 (STEP-M14-210): tests/unit/test_kdf.c 7/7 —
      `test_kdf_hkdf_salt_info_body` (`{"kid":…,"alg":"HKDF","len":32,
      "salt":"AQID","info":"CgsM"}` byte-exact on `/api/crypto/kdf`, the
      32 decoded bytes in the 0xA5-prefilled buffer, an Authorization
      header), `test_kdf_sp800_and_omitted_fields` (`{"kid":…,"alg":
      "SP800-108","len":16,"info":"CgsM"}` — a non-NULL salt of length 0
      is no member —; HKDF with neither → `{"kid":…,"alg":"HKDF",
      "len":128}`; the 6-byte info `encedo` sent as `ZW5jZWRv` beside a
      128-byte salt; one acquisition for the three),
      `test_kdf_okm_shares_salt_info` (an `okm` buffer that holds the info
      or the salt — derive in place — sends them intact, e.g. `"info":
      "QUJDREVGR0hJSktMTU5PUA=="`, and receives the derived bytes; on a
      device 409 the shared info was sent intact and the buffer is zero:
      okm is written only after the request, wiped once on the way out of
      every failure).
- [x] Unit: `alg` "hkdf" / "SP800-56C" / "", `okm_len` 15 and 129,
      `salt_len` 129, `info_len` 129, a salt with `SP800-108`, an info
      "encedo-x" (while the 6-byte "encedo" passes), a NULL pointer with a
      nonzero length and a malformed `kid` → `EHEM_ERR_ARG` with zero
      transport calls.
      — 2026-11-27 (STEP-M14-210): test_kdf `test_kdf_arg_guards` — all of
      these plus "HKDF " / "sp800-108", `okm_len` 0, NULL ctx / kid / alg /
      okm, a 31- / 33-char kid, the info "encedo-" itself (both algs) and
      an http:// context (REQ-NET-007) → `EHEM_ERR_ARG`, http_status 0,
      zero requests, the details asserted ("crypto/kdf: alg must be
      \"HKDF\" or \"SP800-108\"", "… okm_len must be 16..128 bytes",
      "… SP800-108 takes no salt", "… must not start with the reserved
      prefix \"encedo-\""); the 0xA5-filled buffer all zero after every
      refusal — all okm_len bytes, the refused 15 / 129 included (the
      header: `okm` must hold okm_len bytes whatever the length) —, a NULL
      ctx included; "encedo" (6 B) reaches the device
      (`test_kdf_sp800_and_omitted_fields`). tests/unit/test_arg_refusal.c
      gains the kdf cases (a stale 500 replaced).
- [x] Unit: an `okm` of `okm_len` − 1 or + 1 bytes, or a missing `okm` →
      `EHEM_ERR_PROTOCOL`; device 400 / 403 / 404 / 406 / 409 →
      `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` with http_status; in every
      failure case the `okm` buffer is all zero.
      — 2026-11-27 (STEP-M14-210): test_kdf `test_kdf_okm_length_protocol`
      (31 / 33 bytes for 32, 16 for 128, 33 for 16, a missing, empty,
      non-base64 or numeric `okm` → PROTOCOL / 200 "crypto/kdf: response
      'okm' is not base64 of exactly 32 bytes" / "… missing 'okm'"; a
      malformed or non-object body → PROTOCOL / 0 naming the path only;
      device_payload NULL, the buffer all zero, three requests each),
      `test_kdf_device_statuses` (400 / 403 / 404 / 406 / 409 / 500 → ARG /
      SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE with http_status,
      an error body holding an okm not copied into device_payload, the
      buffer all zero). tests/unit/test_secret_wire.c `test_wire_kdf`
      (REQ-API-014).
- [x] Unit: after `ehem_key_get` on the same kid, `ehem_kdf` performs no
      second token acquisition (request count asserted).
      — 2026-11-27 (STEP-M14-210): test_kdf
      `test_kdf_after_get_no_second_token` (challenge + token + get + kdf =
      4 requests, the same Authorization value on both).
- [x] Live on the virtual HEM (device-internal cross-check, no key
      knowledge needed): on an `EHEMTEST` HMAC SHA2-256 key, `SP800-108`
      with `len` 32 equals `ehem_hmac` on the same key over
      [1]₃₂ ‖ info ‖ [256]₃₂.
      — 2026-11-27 (STEP-M14-210), `v1.3.1-sim`, alone under the hem.lock on the gcc / wolfSSL 5.6.6 build (14:54-14:56Z) and the OpenSSL 3.0.13 build (15:25-15:27Z), and green in both full `EHEM_TEST_REPEAT=1 ./dev test it --virtual` legs (15:03-15:14Z, 15:14-15:24Z):
      tests/integration/test_kdf_live.c `test_sp800_108_equals_device_hmac`
      — a created SHA2-256 key, info Label ‖ 0x00 ‖ Context (12 B): len 32
      EQUALS `ehem_hmac`([1]₃₂ ‖ info ‖ [256]₃₂); a len-64 output is
      K(1) ‖ K(2), each equal to `ehem_hmac`([i]₃₂ ‖ info ‖ [512]₃₂), and
      its first block differs from the len-32 output (L is in every
      block).
- [x] Live: an `EHEMTEST` HMAC SHA2-256 key and one SHA2-512 key, each
      derived through `ehem_key_derive` from an ECDH with a local X25519
      peer (REQ-KEY-009), give HKDF outputs (with and without salt) and
      SP 800-108 outputs (`len` 32 and the multi-block `len` 128) equal to
      local computations from the locally known key (tests/support
      crypto_ref HKDF and HMAC).
      — 2026-11-27 (STEP-M14-210), the same runs: test_kdf_live
      `test_derived_sha2_256_byteexact` / `_512_byteexact` — each key
      derived with a fresh random 16-byte `hkdf_salt` from a fresh device
      CURVE25519 key and a fresh local X25519 key (secret =
      HKDF-SHA512(Z, salt, "encedo-derive:v1:sha2-256", 32) / "…:sha2-512",
      64; KID = SHA-1 of it, asserted): HKDF with a 20-byte salt + info
      (len 42), without a salt (len 128), with neither (len 32), SP800-108
      at len 16, 32, 128 and without info (len 48) — every output EQUALS
      the local `ref_hkdf` over the key's hash / kdf_ref.c
      `ref_sp800_108_counter` on `ref_hmac` (15 EQUALS lines, no DIFFERS,
      on both reference backends; again after the review fixes, alone,
      wolfSSL 16:04-16:05Z and OpenSSL 16:06-16:07Z, and in a full wolfSSL
      leg 16:07-16:18Z). The helpers were proven first:
      tests/unit/test_otp_ref.c (fixed SP 800-108 vectors from Python's
      hashlib / hmac; OpenSSL's own KBKDF equal at 16..128 B for
      SHA-256 / 384 / 512).
- [x] Live: an `EHEMTEST` SHA3-256 key → `EHEM_ERR_ARG`, http_status 400;
      an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404; cleanup per
      REQ-TEST-003.
      — 2026-11-27 (STEP-M14-210), the same runs: test_kdf_live
      `test_kdf_refusals` — SHA3-256 → ARG / 400, a `SHA1` key → ARG / 400,
      a just-deleted kid → NOT_FOUND / 404, device_payload NULL and the
      okm all zero after each; every key `EHEMTEST`-labelled, tracked and
      deleted in the teardown (setup sweeps); a read-only list after both
      full legs (15:27Z) held the module's two system records, no
      `EHEMTEST` key.
- [x] Physical validation (STEP-M14-310): the SP 800-108 / HMAC
      cross-check and one HKDF cross-check repeat on the physical 1.3.1
      device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the physical 1.3.1-release PPA: test_kdf_live 4/4 green
      on all three builds. -V log: 'SP800-108 len 32 on a created SHA2-256
      key: EQUALS ehem_hmac([1]32 || info || [256]32)' and 'SP800-108 len 64:
      K(1) || K(2) with L = 512 equal ehem_hmac' (asserted). The SHA2-256 and
      SHA2-512 HKDF (salt+info len 42, no salt len 128, neither len 32) and
      SP800-108 (16/32/128, no info 48) outputs each 'EQUALS the local
      computation' (asserted). No SKIP line.
