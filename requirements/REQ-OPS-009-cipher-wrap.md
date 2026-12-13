---
id: REQ-OPS-009
title: Bindings for /api/crypto/cipher/wrap and /api/crypto/cipher/unwrap — AES key wrap by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-070 done): needs-reverify → implemented — 10 of 11 rev-3 criteria ticked (1c09593: ehem_wrap / ehem_unwrap over ehem_derive_args with hkdf_ctx + hkdf_salt, the KEK HKDF-SHA512 'encedo-wrap:v1:aes<bits>:' || hkdf_ctx reproduced byte for byte 5 of 5 on both backends, the exact KEK size in mode 0, EHEM_UNWRAP_MSG_MAX 2064; the full virtual suite 26/26 on both backends); the physical criterion is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE (decision D13, wrap part) — the derived-KEK inputs move into `const ehem_derive_args *derive` (NULL = stored KEK, shared with REQ-OPS-006) and go out as `hkdf_ctx` + `hkdf_salt` (1..128 B each; 1.3.1 ignores the 1.x `ctx` field); the derived KEK is HKDF-SHA512 with info "encedo-wrap:v1:aes<bits>:" ‖ ctx; a stored KEK must match the alg size exactly (alg NULL = AES256); unwrap takes up to 2064 B (EHEM_UNWRAP_MSG_MAX); alignment stays device-side but its 400 / 406 split changed; device statuses per REQ-API-013; the 1.2.2 records ("encedo-kek", HKDF-SHA256, width truncation, 406 alignment) move to History; verified → needs-reverify until STEP-M14-070 is done
source: user decision 2026-07-17 (pulled into M7 from the M6 "(M7/M9 sweep)" note); encedo-hem-api-doc crypto/cipher-wrap.md, crypto/cipher-unwrap.md; encedo_firmware api_crypto.c:721 api_post_crypto_cipher_wrap / :947 api_post_crypto_cipher_unwrap + crypto.c CRYPTO_Wrap/CRYPTO_Unwrap (fw v1.2.2); approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D13 (`ehem_derive_args` passed by pointer to wrap / unwrap, `hkdf_ctx` + `hkdf_salt` 1..128 B, exact mode-0 KEK size, unwrap cap 2064 = EHEM_UNWRAP_MSG_MAX, the label "encedo-wrap:v1:aes<bits>:" with HKDF-SHA512), D8 (reserved prefix "encedo-" checked client-side) and D2 (device status mapping) of the M14 decomposition, and the study recommendation accepted with them to keep RFC 3394 alignment device-side (classic-crypto design question 19, the rev-1 decision); ARCHITECTURE.md §11 M14 phases 2-3; OAS 1.3.1 385-387 (reserved HKDF prefix), 497-501 (mode-0 alg size must equal the key size; the KEK label carries the size — 1.3.0 modes-1/2 wraps do not unwrap; DEV-519), 6293-6434 (`POST /api/crypto/cipher/wrap`: key modes and HKDF-SHA512 label 6305-6317, field check order and status by a second kid lookup 6348-6352, statuses 6381-6427), 6435-6574 (`POST /api/crypto/cipher/unwrap`: integrity check and output wipe 6442-6446, key modes 6448-6460, field check order 6491-6493, statuses 6521-6567), 11662-11679 (`hkdf_ctx`, `hkdf_salt`), 11711-11722 (`CryptoWrapAlg`: default AES256, exact mode-0 size, the label), 12151-12248 (`CryptoCipherWrapRequest` — `msg` 1..2048, a multiple of 8, ≥ 16 12163-12170, `iv` 12173-12180 — `CryptoCipherWrapReply`, `CryptoCipherUnwrapRequest` — `msg` 1..2064, a multiple of 8, ≥ 24 12212-12219 — and `CryptoCipherUnwrapReply`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:1073 (`api_post_crypto_cipher_wrap`; `hkdf_ctx` "C13: was ctx" :1237, reserved prefix :1245), :1379 (`api_post_crypto_cipher_unwrap`; the 2064-byte cap :1479-1480, `hkdf_ctx` :1541) and :129-142 (`crypto_kid_status`), Firmware/src/crypto.c:93 (`CRYPTO_HKDF_CONTEXT_KEK` "encedo-wrap:v1:"), :2143 (`CRYPTO_Wrap`; exact KEK size :2185-2210; label "aes<bits>:" and HKDF-SHA512 :2250-2289), :2333 (`CRYPTO_Unwrap`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items wrap-hkdf-fields, wrap-limits-statuses, cipher-mode0-key-size, hkdf-reserved-and-silent-ignores, crypto-status-reform, crypto-ref-gains; design questions 5, 9, 19; SDK include/ehem/crypto.h:362-440, src/proto_crypto.c:1042-1064, :1094-1101); baseline run 2026-11-26 on the virtual HEM (test_wrap_live: `alg` AES128 on an AES256 key → 400 — finding N3; the HKDF-SHA256 "encedo-kek" cross-check MISMATCH because 1.3.1 ignores `ctx` and uses HKDF-SHA512 "encedo-wrap:v1:aes128:"; a 20-byte wrap → 400, an 8-byte wrap → 406)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-004", "REQ-OPS-006", "REQ-API-013", "REQ-API-014"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/cipher/wrap and /api/crypto/cipher/unwrap — AES key wrap by KID

The SDK SHALL provide `ehem_wrap(ctx, kid, alg, msg, msg_len, derive, iv,
iv_len, &out)` over `POST /api/crypto/cipher/wrap` — returning caller-owned
`{wrapped}` — and its mirror `ehem_unwrap(ctx, kid, alg, msg, msg_len,
derive, iv, iv_len, &out)` over `POST /api/crypto/cipher/unwrap` returning
the unwrapped secret (zeroized on free), where `derive` NULL selects the
stored AES key `kid` as the KEK and a non-NULL `ehem_derive_args` a KEK
derived by ECDH and HKDF-SHA512.

- **Public surface (2.0)** in include/ehem/crypto.h, the changes listed in
  docs/API-GUIDE.md "Migrating from 1.x" (REQ-API-012):
  ```c
  #define EHEM_WRAP_IV_LEN     8      /* RFC 3394 initial value */
  #define EHEM_WRAP_MSG_MAX    2048   /* wrap input, decoded */
  #define EHEM_UNWRAP_MSG_MAX  2064   /* unwrap input: the 2056-byte wrap of 2048 bytes fits */
  EHEM_API ehem_rc ehem_wrap(ehem_ctx *ctx, const char *kid, const char *alg,
                             const uint8_t *msg, size_t msg_len,
                             const ehem_derive_args *derive /* NULL = stored KEK */,
                             const uint8_t *iv, size_t iv_len, ehem_wrapped **out);
  EHEM_API ehem_rc ehem_unwrap(ehem_ctx *ctx, const char *kid, const char *alg,
                               const uint8_t *msg, size_t msg_len,
                               const ehem_derive_args *derive,
                               const uint8_t *iv, size_t iv_len, ehem_unwrapped **out);
  ```
  `ehem_derive_args` and the shared limits `EHEM_HKDF_CTX_MAX` /
  `EHEM_HKDF_SALT_MAX` (128 each) are those of REQ-OPS-006; the positional
  `ext_kid` / `pubkey` / `hkdf_ctx` parameters are gone. `ehem_wrapped`,
  `ehem_unwrapped` and the `_free` functions stay; `EHEM_UNWRAP_MSG_MAX`
  gets a docs/API-GUIDE.md entry.
- **AES Key Wrap** (RFC 3394, wolfCrypt `wc_AesKeyWrap`): the wrapped
  blob is `msg_len` + 8 bytes. Wrap input 1..2048 bytes; unwrap input
  1..2064 bytes, so the blob of a maximal wrap unwraps (OAS 12217;
  api_crypto.c:1479-1480 — the 1.x SDK capped both at 2048 and refused
  that blob locally).
- **RFC 3394 alignment stays device-side** (the rev-1 decision, kept by
  study design question 19): wrap `msg` not a multiple of 8 → 400 after
  the key lookup, 8 bytes → 406 (one semiblock); unwrap `msg` not a
  multiple of 8 → 400 before the lookup, under 24 bytes → 406 (OAS
  12163-12170, 12212-12219). With REQ-API-013 a 400 surfaces as
  `EHEM_ERR_ARG` with http_status 400 — the same rc a local check would
  give.
- **`alg`** (optional, allowlist unchanged): `AES128`, `AES192`, `AES256`;
  NULL omits the field and the device uses `AES256` (OAS 11711-11722).
  It selects the KEK size.
- **KEK flows** (OAS 6305-6317, 6448-6460):
  - `derive` NULL — **stored KEK** (mode 0): `kid` names an AES key whose
    size equals the KEK size of `alg`, so an AES128 or AES192 key needs
    `alg` sent; a mismatch, `alg` NULL with a smaller key included, is the
    device's 400 after the lookup — the 1.x truncation rule is gone (OAS
    497-499, 11718-11720; crypto.c:2185-2210).
  - `derive` non-NULL — **ECDH-derived KEK** (modes 1 / 2): exactly one of
    `derive->ext_kid` / `derive->pubkey` with the peer rules of
    REQ-OPS-004. KEK = HKDF-SHA512 with IKM = the full-length shared
    secret, salt = `hkdf_salt` (absent = no salt), info =
    `"encedo-wrap:v1:aes<bits>:"` ‖ `hkdf_ctx` with `<bits>` = 128 / 192 /
    256 from `alg` (default 256), L = 16 / 24 / 32 bytes (OAS 6313-6314,
    6456-6457; crypto.c:2250-2289). The fields go out as `hkdf_ctx` and
    `hkdf_salt`, never `ctx` (api_crypto.c:1237, :1541). The size in the
    label is new in 1.3.1: material wrapped by 1.3.0 in modes 1/2 does not
    unwrap (OAS 497-501), and 1.2.2's HKDF-SHA256 `"encedo-kek"` KEKs are
    history.
- **`iv`** (optional, wrap and unwrap): exactly 8 bytes when given, the
  RFC 3394 default `A6A6A6A6A6A6A6A6` otherwise (OAS 12173-12180,
  12223-12230); unwrap needs the IV of the wrap.
- **Scope:** exact `keymgmt:use:<kid>`, role `M` refused — the shared
  per-KID cached token.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx` / `kid`
  / `msg` / `out`; `kid` not 32 hex; wrap `msg_len` outside 1..2048, unwrap
  `msg_len` outside 1..2064; `alg` given but not one of the three literals;
  `iv` given with `iv_len` ≠ 8, or a NULL `iv` with a nonzero length;
  `derive` with both or neither peer, `ext_kid` not 32 hex, `pubkey_len` 0
  or above 67, `hkdf_ctx_len` / `hkdf_salt_len` above 128, a NULL pointer
  with a nonzero length, an `hkdf_ctx` whose first 7 bytes are `encedo-`
  (OAS 385-387, 11667-11670); an `http://` context (REQ-NET-007).
- **Device statuses** (REQ-API-013; the operation's status comes from a
  second lookup of `kid`, `crypto_kid_status` api_crypto.c:129-142, OAS
  6348-6352): 400 — field errors, a mode-0 key that is not AES or not of
  the KEK size, a modes-1/2 `kid` that is not an ECDH private key, a `msg`
  that is not whole 8-byte blocks → `EHEM_ERR_ARG` with http_status 400;
  403 → `EHEM_ERR_SCOPE_DENIED`; 404 (kid not found) →
  `EHEM_ERR_NOT_FOUND`; 406 — a wrap of 8 bytes, an unwrap under 24 bytes,
  the RFC 3394 integrity check (wrong KEK, `alg`, `iv` or HKDF inputs, or
  tampered data), an HKDF or ECDH failure, and in modes 1/2 an `ext_kid`
  that is missing, without `ECDH` or on another curve, or a bad peer point
  → `EHEM_ERR_DEVICE`; 409 (self-test failure, not initialised, busy,
  repository not ready, record CRC failure) → `EHEM_ERR_STATE`; 500 →
  `EHEM_ERR_DEVICE`. A failed unwrap wipes its output on the device (OAS
  6444-6445).
- **Secret hygiene:** the wrap request (key material) and the unwrap
  response with their encode / decode buffers and JSON trees are wiped
  before release (REQ-API-014); `ehem_unwrapped_free` zeroizes.

**Rationale:** completes the cipher group (REQ-OPS-006 covered
encrypt/decrypt); wrap is the doc-blessed way to protect key material
under a device-held KEK, and the import.md flow names wrap's recipient
use ("as the recipient in cipher-wrap"). Pulled into M7 while the M6
cipher/peer-arg helpers are fresh (user decision 2026-07-17).

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** the derived-KEK inputs
follow the cipher change of REQ-OPS-006: 1.3.1 reads `hkdf_ctx` (and a new
`hkdf_salt`) and drops the 1.x `ctx` silently, and derives the KEK with
HKDF-SHA512 under `"encedo-wrap:v1:aes<bits>:"` (OAS 6313-6314,
11720-11722) — the baseline run's local cross-check (HKDF-SHA256,
`"encedo-kek"`) no longer matches. The user put the peer and HKDF inputs of
all four cipher calls into one `ehem_derive_args` (D13, study design
question 5). A stored KEK now has to equal the `alg` size (OAS 497-499,
DEV-519): the 1.x record that an AES-256 key served an AES128 wrap fails
with 400 on the virtual HEM (baseline N3), and because `alg` defaults to
`AES256` an AES128 / AES192 KEK has to name its size. The device's unwrap
limit is 2064 bytes (OAS 12217) so that a maximal wrap can come back,
hence `EHEM_UNWRAP_MSG_MAX`. The status clean-up changes the alignment
answers (a 20-byte wrap is 400, was 406; an 8-byte wrap stays 406 —
baseline) without changing the decision to leave alignment to the device
(design question 19). The reserved-prefix check is D8. The 1.2.2 records
stay below (fw 1.2.2, history).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-070): the wrap body carries exactly
      `{kid, msg(b64)}` + `alg` / `iv(b64)` only when given; with `derive`
      exactly one of `ext_kid` / `pubkey(b64)` and `hkdf_ctx(b64)` /
      `hkdf_salt(b64)` only when given; never a field named `ctx`; unwrap
      mirrors it — body bytes asserted for mode 0 and mode 2 with
      `hkdf_ctx` and `hkdf_salt`; `{"wrapped"}` and `{"unwrapped"}` decode
      into caller-owned buffers, the unwrapped one zeroized on free.
      — 2026-11-27 (STEP-M14-070): tests/unit/test_cipher.c
      `test_wrap_direct_body` (mode 0 `{kid, msg, alg}` byte-exact — the
      1.x body unchanged —, `alg` NULL → no member with an 8-byte `iv`
      sent, mode 1 `ext_kid` + `hkdf_ctx` with a non-NULL salt of length 0
      omitted; the 24-byte `wrapped` decoded and compared),
      `test_unwrap_derived_body` (unwrap mode 0 with `AES192`, mode 2
      `pubkey` + `hkdf_ctx` + `hkdf_salt` + `iv` with `alg` omitted; the
      mode-2 wrap with both inputs and with the salt alone — byte-exact;
      `unwrapped` decoded), every body searched for `"ctx"` (absent);
      tests/unit/test_secret_wire.c `test_wire_unwrap` and
      `test_wire_unwrap_derived` (a 2064-byte mode-2 unwrap whose
      2056-byte reply is the secret): `ehem_unwrapped_free` leaves no
      released block holding it. Mutations of the binding (scratch copy)
      caught: the derive's `hkdf_ctx` / `hkdf_salt` not sent, `hkdf_ctx`
      sent as `ctx`.
- [x] Unit: unwrap accepts a 2064-byte `msg` and refuses 2065; wrap
      accepts 2048 and refuses 2049; `alg` "AES512", `iv_len` 7, `derive`
      with both and with neither peer, `pubkey_len` 68, `hkdf_ctx` /
      `hkdf_salt` of 129 bytes, `hkdf_ctx` "encedo-x" (while "encedo"
      passes) → `EHEM_ERR_ARG` with zero transport calls; a 20-byte wrap
      `msg` is sent (alignment stays device-side).
      — 2026-11-27 (STEP-M14-070): `test_wrap_guards_and_406` — on both
      calls, each `EHEM_ERR_ARG` with http_status 0 and zero requests: NULL
      ctx / kid / msg / out, a bad kid, `msg_len` 0, wrap 2049 and unwrap
      2065, seven `alg` strings (`AES512`, `AES-256`, `aes256`,
      `AES256-GCM`, `""`, `AES256 `, `AES`), `iv` 7 / 9 / a pointer with
      length 0 / NULL with 8, thirteen `derive` cases (both peers,
      neither, neither with HKDF inputs, `ext_kid` not hex, `pubkey` 68, a
      NULL pubkey with 32, pubkey length 0, `hkdf_ctx` / `hkdf_salt` 129,
      a NULL `hkdf_ctx` / `hkdf_salt` with 3, `encedo-x`, `encedo-`); then
      sent: wrap 2048 and unwrap 2064 (bodies byte-exact), `hkdf_ctx` +
      `hkdf_salt` of 128, `hkdf_ctx` `encedo` (body asserted), a 20-byte
      wrap, a 20-byte and a 16-byte unwrap. Mutations caught: the unwrap
      cap at 2048, the wrap cap at 2064, the derive checks, the alg
      allowlist and the iv length check removed; the unwrap NULL-kid guard
      removed (also by `test_arg_refusal`, which refuses an unwrap with a
      NULL kid).
- [x] Unit: device 400 → `EHEM_ERR_ARG` (http_status 400), 403 →
      `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, 406 →
      `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE`; a wrap and an unwrap of
      one kid use one token (request count asserted).
      — 2026-11-27 (STEP-M14-070): `test_wrap_guards_and_406` — wrap and
      unwrap each, every reply with a non-empty error body: 400 / 403 / 404
      / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE /
      DEVICE, http_status kept, no output; the body in device_payload for
      wrap and no device_payload for unwrap (the secret path, REQ-API-014;
      mutations caught: unwrap taken off the secret path, wrap put on it);
      a wrap and the unwrap of its blob of one kid = 4 requests (one token
      acquisition), the same `Authorization` on both.
- [x] Rev 3: include/ehem/crypto.h documents the derive struct, the
      HKDF-SHA512 `"encedo-wrap:v1:aes<bits>:"` label, `hkdf_salt`, the
      exact mode-0 KEK size with the `AES256` default, the 2064-byte unwrap
      cap and the 1.3.1 alignment statuses — no "encedo-kek",
      "HKDF-SHA256" or "≤ the stored key's width" text is left.
      — 2026-11-27 (STEP-M14-070): the wrap block of include/ehem/crypto.h
      rewritten (the two KEK flows over `derive`, HKDF-SHA512 with
      `"encedo-wrap:v1:aes<bits>:"` ‖ `hkdf_ctx` and `hkdf_salt`, L 16 / 24
      / 32, the exact stored-KEK size with alg NULL = AES256, the iv, the
      device-side alignment 400 / 406 split, `EHEM_UNWRAP_MSG_MAX` 2064,
      the statuses) and both function docs; the shared derive block names
      wrap / unwrap. `grep` of crypto.h: no "encedo-kek", "HKDF-SHA256" or
      "stored key's width" left (the one "truncation" is HOTP's).
- [x] Live on the virtual HEM: an `EHEMTEST` AES256 key with `alg` NULL —
      wrap 32 bytes → 40 → unwrap returns the original; one flipped byte →
      `EHEM_ERR_DEVICE`, http_status 406; a 2048-byte `msg` wraps to 2056
      bytes and unwraps to the original; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-070): `test_wrap_live`
      `test_direct_roundtrip_tamper_width` and `test_alignment_probes` on
      `v1.3.1-sim`, gcc / wolfSSL 5.6.6 and OpenSSL 3.0.13 builds: 32 → 40
      → the original, the flipped byte → DEVICE / 406, 2048 → 2056 → the
      original; the keys tracked and deleted in teardown, the EHEMTEST
      sweep in setup (REQ-TEST-003).
- [x] Live exact KEK size: `alg` `AES128` on the AES256 key and `alg` NULL
      on an `EHEMTEST` AES128 key → `EHEM_ERR_ARG`, http_status 400; the
      AES128 key with `alg` `AES128` round-trips.
      — 2026-11-27 (STEP-M14-070): `test_direct_roundtrip_tamper_width`,
      both builds: both → ARG / 400; the AES128 key with `AES128` 16 → 24
      → the original.
- [x] Live alignment (device-side): a 20-byte wrap → `EHEM_ERR_ARG`,
      http_status 400; an 8-byte wrap → `EHEM_ERR_DEVICE`, 406; a 16-byte
      unwrap → `EHEM_ERR_DEVICE`, 406.
      — 2026-11-27 (STEP-M14-070): `test_alignment_probes`, both builds:
      as stated, plus a 20-byte unwrap → ARG / 400 (before the lookup) and
      a 2064-byte unwrap that is no wrap under the key → DEVICE / 406 (the
      device takes the `EHEM_UNWRAP_MSG_MAX` length; the integrity check
      fails).
- [x] Live derived-KEK cross-check (mode 2): an `EHEMTEST` CURVE25519 key
      and a local X25519 peer; the device's wrap with `alg` `AES128` equals
      a local RFC 3394 wrap under HKDF-SHA512(Z, `hkdf_salt`,
      `"encedo-wrap:v1:aes128:"` ‖ `hkdf_ctx`, 16) — with `hkdf_ctx` only,
      with `hkdf_salt` only, and with both — and with `alg` NULL under the
      `aes256` label and a 32-byte KEK; skipped with a message where the
      tests/support crypto_ref backend answers `CRYPTO_REF_UNSUPPORTED` (no
      key wrap in the MSYS2 wolfSSL).
      — 2026-11-27 (STEP-M14-070): `test_ecdh_kek_local_crosscheck`, 5 of
      5 BYTE-EXACT on wolfSSL and on OpenSSL (AES128 × hkdf_ctx only /
      hkdf_salt only / both; AES192 under `aes192` with a 24-byte KEK and
      `alg` NULL under `aes256` with a 32-byte KEK, both inputs); the
      negative controls (HKDF-SHA256 `"encedo-kek"` ‖ ctx, the 1.3.0 label
      `"encedo-wrap:v1:"` without the size) differ; no
      `CRYPTO_REF_UNSUPPORTED` skip on either Linux backend (MSYS2
      unverified — the test prints `REQ-OPS-009 SKIP` there).
- [x] Live (regression for the silent drop): a mode-2 blob unwraps with
      its own `hkdf_ctx` and fails with another one → `EHEM_ERR_DEVICE`,
      http_status 406.
      — 2026-11-27 (STEP-M14-070): `test_ecdh_kek_local_crosscheck`, both
      builds: every mode-2 blob unwraps with its own inputs; another
      `hkdf_ctx` and a left-out `hkdf_salt` → DEVICE / 406.
- [x] Live: an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404.
      — 2026-11-27 (STEP-M14-070): `test_direct_roundtrip_tamper_width`,
      both builds: a just-deleted kid → NOT_FOUND / 404 for wrap and for
      unwrap.
- [x] Physical validation (STEP-M14-310): the direct round trip and the
      mode-2 `AES128` cross-check repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_wrap_live (#65, static OpenSSL
      3.5.9). AES256 key with alg NULL: 32 B wrap to 40 B, unwrap gives the
      original. AES128 key with alg AES128: 16 B wrap to 24 B, unwrap gives
      the original. Mode-2 AES128 (hkdf_ctx only, hkdf_salt only, ctx+salt)
      equals HKDF-SHA512 'encedo-wrap:v1:aes128:' + RFC 3394 BYTE-EXACT.
      Whether the cross-check ran on the wolfSSL and OpenSSL 3.0 runs is not
      shown.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): wrap body carries `{kid, msg(b64)}` +
      `alg`/`ext_kid`/`pubkey`/`ctx`/`iv` only when given; unwrap
      mirrors; `{"wrapped"}` and the unwrap response decoded into
      caller-owned buffers (unwrapped zeroized on free); error mapping
      and `EHEM_ERR_ARG` pre-validation with zero transport calls.
- [x] Live round-trip (EHEMTEST AES-256 key, 2026-07-18): wrap 32 bytes
      → 40 → unwrap returned the original; one flipped byte → 406.
- [x] Live local cross-check (2026-07-18): device ECDH-KEK wrap output
      is BYTE-IDENTICAL to local `wc_AesKeyWrap` under
      HKDF-SHA256(shim X25519 secret, salt=∅, info) — RFC 3394 + KEK
      derivation proven end-to-end and externally reproducible (unlike
      keymgmt derive, this HKDF uses the secret's real length).
- [x] ~~OPEN~~ **RESOLVED (source + live byte-exact, 2026-07-18):** the
      HKDF info prefix is **`"encedo-kek"` ‖ ctx-bytes** (firmware
      crypto.c:57 CRYPTO_HKDF_CONTEXT_KEK) — a THIRD literal: the
      doc/handler-comment's `"encedo"` is wrong, and it is distinct
      from encrypt's `"encedo-aes"`. Recorded in the header doc; the
      live cross-check pins it. Upstream doc filing candidate.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-18):** alignment is
      device-enforced — 20-byte msg (not %8) → 406 (fw −20); 8-byte msg
      (single semiblock) → 406 (wolfCrypt RFC 3394 two-semiblock
      minimum). SDK keeps alignment device-side, per the rev1 decision.
- [x] ~~OPEN~~ **RESOLVED (source + live, 2026-07-18):** unwrap response
      field is `"unwrapped"` (api_crypto.c); width follows encrypt's
      ≤-stored-key rule — the AES-256 key served an AES128 KEK wrap
      (24-byte blob) live.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      the signature `ehem_wrap(ctx, kid, alg, msg, msg_len, ext_kid,
      pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len, iv, iv_len, &out)`;
      "`msg` … ≤ 2048 bytes" for wrap and unwrap alike; "ECDH-derived
      (exactly one of `ext_kid`/`pubkey`, optional `ctx` ≤ 64 bytes for
      HKDF)"; "Errors: 403 → `EHEM_ERR_SCOPE_DENIED`; 400 →
      `EHEM_ERR_DEVICE`; 406 (wrap oper/width/ECDH failure, unwrap
      integrity failure) → `EHEM_ERR_DEVICE`"; scope firmware cite
      api_crypto.c:798-799 (fw v1.2.2).
