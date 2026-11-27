---
id: REQ-OPS-012
title: Binding for /api/crypto/hmac/otp (HOTP / TOTP)
status: approved
priority: must
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D24 — `ehem_otp_params` + `ehem_otp_generate` / `ehem_otp_verify`, the verify window explicit with 0 = the exact step, `digits` / `period` 0 = the device defaults, match → EHEM_OK, mismatch → EHEM_ERR_VERIFY_FAILED; decision D2 — EHEM_ERR_VERIFY_FAILED and the device-request status mapping; decision D8 — client-side pre-validation where the device rejects deterministically); ARCHITECTURE.md §11 M14 phase 4 (`hmac/otp`); OAS 1.3.1 394 (new route), 5572-5733 (`POST /api/crypto/hmac/otp`: RFC 4226 / RFC 6238 on a stored `SHA1` key, no replay state 5581-5583, field check order 5615-5617, statuses 5682-5713), 11808-11886 (`CryptoHmacOtpRequest` / `CryptoHmacOtpReply`), 5155-5160 (`keymgmt/derive` HKDF-SHA512 with info `encedo-derive:v1:<type>`, a `SHA1` seed of 20 B) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:3299-3580 (`api_post_crypto_hmac_otp`), Firmware/src/crypto.c:1747-1810 (`CRYPTO_OTP`: HMAC-SHA1 of the 8-byte big-endian counter, dynamic truncation, mod 10^digits) and Firmware/src/crypto.h:32 (`CRYPTO_OTP_WINDOW_MAX` 10) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items hmac-otp, crypto-ref-gains; design question 17; SDK src/json.h:93-104 — `ehem_json_add_int64`, exact below 2^53)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-003", "REQ-API-013", "REQ-API-014", "REQ-KEY-005", "REQ-KEY-009"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/hmac/otp (HOTP / TOTP)

The SDK SHALL provide `ehem_otp_generate(ctx, kid, params, code, step)`
and `ehem_otp_verify(ctx, kid, params, code, window, step_out)` over
`POST /api/crypto/hmac/otp`, the generate call returning the
device-computed code and its step, and the verify call returning `EHEM_OK`
only for a reply `"verified": true` and `EHEM_ERR_VERIFY_FAILED` for
`"verified": false`.

- **Public surface** (include/ehem/crypto.h, each symbol with a
  docs/API-GUIDE.md entry):
  ```c
  typedef enum ehem_otp_mode { EHEM_OTP_TOTP = 0, EHEM_OTP_HOTP = 1 } ehem_otp_mode;
  typedef struct ehem_otp_params {
      ehem_otp_mode mode;
      unsigned      digits;   /* 0 = device default (6); else 6 or 8 */
      unsigned      period;   /* TOTP: 0 = device default (30); else 15..300. HOTP: 0 */
      int           use_time; /* TOTP: nonzero = send `time`; 0 = the device clock */
      uint64_t      time;     /* TOTP with use_time: unix seconds, 0..2^53-1 */
      uint64_t      counter;  /* HOTP: the moving factor, 0..2^53-1. TOTP: 0 */
  } ehem_otp_params;
  #define EHEM_OTP_CODE_SIZE  9   /* up to 8 digits + NUL */
  #define EHEM_OTP_WINDOW_MAX 10
  EHEM_API ehem_rc ehem_otp_generate(ehem_ctx *ctx, const char *kid, const ehem_otp_params *p,
                                     char code[EHEM_OTP_CODE_SIZE], uint64_t *step /* may be NULL */);
  EHEM_API ehem_rc ehem_otp_verify(ehem_ctx *ctx, const char *kid, const ehem_otp_params *p,
                                   const char *code, unsigned window,
                                   uint64_t *step_out /* matched step, may be NULL */);
  ```
  `ehem_otp_params` is a caller-allocated struct without `abi_size`, so
  its layout is fixed for the 2.x line (REQ-API-012).
- **Request body:** `{kid, mode:"TOTP"|"HOTP"[, digits][, period][,
  time][, counter][, code][, window]}`:
  - `digits` 0 → omitted (device default 6); 6 or 8 → sent;
  - TOTP: `period` 0 → omitted (device default 30), 15..300 → sent;
    `use_time` nonzero → `time` sent, otherwise omitted and the device
    clock is used (a device whose clock is not set answers 409, OAS
    11841-11847);
  - HOTP: `counter` always sent;
  - verify adds `code` and always sends `window` (0..10) — 0 means the
    exact step; TOTP checks T − window .. T + window, HOTP counter ..
    counter + window (OAS 11859-11866); the device default of 1 is never
    relied on;
  - numbers go out as JSON integers, exact below 2^53.
- **Reply:** generate → `{code, step}`: `code` is exactly the effective
  number of decimal digits (leading zeros kept) and is copied into
  `code[]` NUL-terminated; `step` (the TOTP step T or the HOTP counter
  used) goes to `*step` when non-NULL. Verify → `{verified[, step]}`:
  `true` → `EHEM_OK` with the matching step in `*step_out` (a `true`
  reply without `step` is malformed); `false` → `EHEM_ERR_VERIFY_FAILED`
  with http_status 200 and the detail "OTP code does not match within the
  window". A missing or non-boolean `verified`, a wrong-length or
  non-digit `code`, or a missing `step` is `EHEM_ERR_PROTOCOL`; the
  verify path fails closed, never `EHEM_OK`.
- **Replay protection is the host's:** the device keeps no replay state
  (OAS 5581-5583, 11881-11886). The header documents that the host stores
  the returned step, refuses a step that is not larger than the last
  accepted one, and resynchronises its HOTP counter from `step_out`.
- **Key:** `kid` names a stored `SHA1` key (a 20-byte HOTP / TOTP seed made
  by `ehem_key_create` with type `SHA1`, REQ-KEY-005, or by
  `ehem_key_derive`, REQ-KEY-009); any other key is the device's 400 after
  the lookup (OAS 11814-11820).
- **Scope:** exact `keymgmt:use:<kid>`, role `M` refused (OAS 5586-5593); the
  per-KID cached token is shared with the other uses of the key.
- **Secret hygiene:** a computed code is secret material: on every failure
  `code[]` is overwritten with zeros (when non-NULL), and the response
  body and JSON tree are scrubbed (REQ-API-014).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`, `kid`,
  `p`, `code`; `kid` not 32 hex characters; `mode` neither enum value;
  `digits` other than 0, 6, 8; TOTP `period` other than 0 or 15..300;
  TOTP with a nonzero `counter`; HOTP with a nonzero `period` or with
  `use_time`; `time` or `counter` above 2^53 − 1; `window` above 10;
  a verify `code` that is not exactly the effective number of decimal
  digits.
- **Device statuses** (REQ-API-013): 400 (field validation, a key that is
  not `SHA1`) → `EHEM_ERR_ARG`; 403 → `EHEM_ERR_SCOPE_DENIED`; 404 (kid not
  found) → `EHEM_ERR_NOT_FOUND`; 406 (HMAC-SHA1 failure, key material not
  loadable) → `EHEM_ERR_DEVICE`; 409 (self-test failure, not initialised,
  busy, repository not ready, record CRC failure, or TOTP on an unset
  device clock) → `EHEM_ERR_STATE`, with the detail naming the clock
  ("… or the device clock is not set: run ehem_system_checkin or pass a
  time") when the request used the device clock (OAS 5682-5713).

**Rationale:** 1.3.1 adds HOTP (RFC 4226) and TOTP (RFC 6238) on a
stored `SHA1` seed that never leaves the device (OAS 394, 5572-5733). A
mismatch is not an error but a completed check whose answer is "no", so
it surfaces as the appended `EHEM_ERR_VERIFY_FAILED` (D2, REQ-API-003) —
the same contract as the signature and MAC verifiers (REQ-OPS-003,
REQ-OPS-005) — and the call fails closed on a malformed reply. The user
chose a parameter struct and an explicit verify window (D24, study design
question 17): a window the caller did not choose would silently widen
acceptance, so 0 means the exact step and the device default of 1 is not
used. The ranges are deterministic 400s on the device (OAS 5615-5617,
5682-5690), checked locally per D8. The live proofs need a seed known
locally, which `ehem_key_derive` from an ECDH with a local peer provides
(seed = HKDF-SHA512(Z, salt, `encedo-derive:v1:sha1`, 20), OAS 5155-5160).

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-210): a TOTP generate with all
      defaults sends exactly `{kid, mode:"TOTP"}`; with `use_time`,
      `time`, `digits` 8 and `period` 60 those three fields appear; a HOTP
      generate sends `{kid, mode:"HOTP", counter}`; verify bodies add
      `code` and `window` (`window` 0 sent as 0) — body bytes asserted.
- [ ] Unit: a reply `{code:"04193056", step:42}` yields code "04193056"
      (leading zero kept) and step 42; a code of the wrong length or with a
      non-digit, or a missing `step`, → `EHEM_ERR_PROTOCOL` with `code[]`
      all zero.
- [ ] Unit: verify `{verified:true, step:N}` → `EHEM_OK` and `*step_out`
      N; `{verified:false}` → `EHEM_ERR_VERIFY_FAILED`, http_status 200;
      `{}`, `{verified:"true"}`, `{verified:1}` and `{verified:true}`
      without `step` → `EHEM_ERR_PROTOCOL`.
- [ ] Unit: `digits` 7, `period` 14 and 301, a period with HOTP,
      `use_time` with HOTP, a counter with TOTP, `time` / `counter` of
      2^53, `window` 11, a 5-digit code, "12345a", a 6-digit code with
      `digits` 8, an invalid `mode` value and NULL arguments →
      `EHEM_ERR_ARG` with zero transport calls.
- [ ] Unit: 409 on a device-clock TOTP → `EHEM_ERR_STATE` with the clock
      detail; 400 / 403 / 404 / 406 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_DEVICE`.
- [ ] Live on the virtual HEM: an `EHEMTEST` `SHA1` key derived through
      `ehem_key_derive` from an ECDH with a local X25519 peer: HOTP at
      counters 0, 1 and 2 and TOTP at a fixed `time` (6 and 8 digits,
      period 30 and 60) equal a local RFC 4226 / RFC 6238 computation over
      the locally derived seed (tests/support crypto_ref HMAC-SHA1).
- [ ] Live (same key): verify of a generated code → `EHEM_OK` with the
      same step; a TOTP code one step off with `window` 0 →
      `EHEM_ERR_VERIFY_FAILED`, with `window` 1 → `EHEM_OK`; a HOTP code
      for counter + 1 with `window` 1 → `EHEM_OK` and step counter + 1; a
      wrong code → `EHEM_ERR_VERIFY_FAILED`.
- [ ] Live: an `EHEMTEST` HMAC SHA2-256 key → `EHEM_ERR_ARG`, http_status
      400; cleanup per REQ-TEST-003. TOTP on the device clock stays out of
      the virtual-HEM suite (its clock depends on a check-in).
- [ ] Physical validation (STEP-M14-310): the HOTP / TOTP cross-checks
      repeat on the physical 1.3.1 device, and after `ehem_system_checkin`
      a device-clock TOTP generate returns a step within ±1 of
      floor(now / period).
