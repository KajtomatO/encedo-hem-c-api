---
id: REQ-OPS-012
title: Binding for /api/crypto/hmac/otp (HOTP / TOTP)
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-12 (record only, STEP-M14-310): the physical criterion ticked — the cross-checks of the final runs and a device-clock TOTP after a check-in. Rev 2: 2026-11-27 (STEP-M14-210 done): approved → implemented — 8 of 9 criteria ticked (da026d8: ehem_otp_generate / ehem_otp_verify against RFC 4226 / 6238 references on the virtual HEM, match → OK, mismatch → EHEM_ERR_VERIFY_FAILED, the reply step checked against the request); the physical criterion is carried by STEP-M14-310. Rev 1: 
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
- [x] Unit (fake transport, STEP-M14-210): a TOTP generate with all
      defaults sends exactly `{kid, mode:"TOTP"}`; with `use_time`,
      `time`, `digits` 8 and `period` 60 those three fields appear; a HOTP
      generate sends `{kid, mode:"HOTP", counter}`; verify bodies add
      `code` and `window` (`window` 0 sent as 0) — body bytes asserted.
      — 2026-11-27 (STEP-M14-210): tests/unit/test_otp.c 9/9 —
      `test_otp_generate_bodies` (`{"kid":…,"mode":"TOTP"}`;
      `{…,"mode":"TOTP","digits":8,"period":60,"time":1111111109}`; time 0
      with use_time → `"time":0`; time 2^53 − 1 with period 300 / digits 6
      → `"time":9007199254740991` — exact digits through the new
      `ehem_json_add_uint53`, since cJSON prints the double of 2^53 − 1 as
      `9.00719925474099e+15` (found by this test; `ehem_json_add_int64` is
      exact only below about 4.5 × 10^15, json.h now says so);
      `{…,"mode":"HOTP","counter":0}`; `{…,"mode":"HOTP","digits":8,
      "counter":42}`; a `time` without `use_time` is not sent — a TOTP
      stays exactly `{kid, mode:"TOTP"}` (the device clock), a HOTP
      `{kid, mode:"HOTP", counter}`, neither refused; one acquisition for
      eight calls),
      `test_otp_verify_bodies_and_token_share` (`{…,"mode":"TOTP",
      "digits":8,"time":59,"code":"94287082","window":0}`, `{…,"mode":
      "HOTP","counter":5,"code":"123456","window":1}`, `{…,"period":15,
      "code":"000000","window":10}`; generate + three verifies on one
      token). tests/unit/test_json.c `test_add_uint53_exact` (0 … 2^53 − 1
      exact through both prints, read back equal; 2^53, UINT64_MAX and
      NULL refused).
- [x] Unit: a reply `{code:"04193056", step:42}` yields code "04193056"
      (leading zero kept) and step 42; a code of the wrong length or with a
      non-digit, or a missing `step`, → `EHEM_ERR_PROTOCOL` with `code[]`
      all zero.
      — 2026-11-27 (STEP-M14-210): test_otp `test_otp_generate_bodies`
      (HOTP 8 digits → "04193056" / 42) and `test_otp_generate_bad_replies`
      (codes "12345", "1234567", an 8-digit code for 6, a 6-digit code for
      8, "12345a", " 23456", a number, none; steps none, −1, 1.5, "5",
      null, 1e17; a step other than the one the request names — HOTP 5 →
      4 / 6, counter 2^31 → 2147483647 / −2147483648 (the C-int print of
      the 1.3.1 firmware source), TOTP time 59 → 0 / 2, with period 60 → 1
      —; a malformed / non-object body → PROTOCOL — 200 with
      "crypto/hmac/otp: response 'code' missing or not 6 decimal digits" /
      "… has no integer 'step' >= 0" / "… response 'step' is not the step
      the request names …", 0 naming the path — `code[]` all zero, `*step`
      0, device_payload NULL). test_secret_wire `test_wire_otp_generate`
      (REQ-API-014).
- [x] Unit: verify `{verified:true, step:N}` → `EHEM_OK` and `*step_out`
      N; `{verified:false}` → `EHEM_ERR_VERIFY_FAILED`, http_status 200;
      `{}`, `{verified:"true"}`, `{verified:1}` and `{verified:true}`
      without `step` → `EHEM_ERR_PROTOCOL`.
      — 2026-11-27 (STEP-M14-210): test_otp `test_otp_verify_results` —
      true + step 8 → OK / 8 (trailing whitespace tolerated); false (with
      or without a step) → VERIFY_FAILED / 200 "/api/crypto/hmac/otp: OTP
      code does not match within the window"; `{}`, "true", 1, null and a
      compute-shaped reply → PROTOCOL "… has no boolean 'verified'"; true
      without a step, with −1, 8.5, "8", null or two steps → PROTOCOL "… a
      match without exactly one integer 'step' >= 0"; a duplicated
      `verified`, trailing data, a non-object and an empty 200 → PROTOCOL;
      `*step_out` 0 on every failure; `test_otp_verify_step_window` — a
      `true` whose step lies outside the requested window → PROTOCOL / 200
      "… a match at a 'step' outside the requested window", the reply kept
      as payload (HOTP 7 window 1: 6, 9; window 0: 8; counter 2^31 →
      2147483647; TOTP 1111111109 window 1: 37037034, 37037038; period 60:
      37037036; time 59 window 2: 4), inside it → OK with the step (7, 8,
      2^53 − 1 at counter 2^53 − 1, T ± 1, 0 and 3 — the lower edge clamped
      at 0), a device-clock TOTP unchecked (123 → OK). test_secret_wire
      `test_wire_otp_verify` (the code sent is wiped).
- [x] Unit: `digits` 7, `period` 14 and 301, a period with HOTP,
      `use_time` with HOTP, a counter with TOTP, `time` / `counter` of
      2^53, `window` 11, a 5-digit code, "12345a", a 6-digit code with
      `digits` 8, an invalid `mode` value and NULL arguments →
      `EHEM_ERR_ARG` with zero transport calls.
      — 2026-11-27 (STEP-M14-210): test_otp `test_otp_arg_guards` — each
      of these on both generate and verify (`window` and the code shape:
      verify only), also digits 1 / 9, counter UINT64_MAX and a `time` of
      2^53 without `use_time` on both calls, window 1000, "", "-12345",
      "1234567a" with digits 8, a malformed kid and an http:// context →
      `EHEM_ERR_ARG`, http_status 0, zero requests, the details asserted;
      generate's `code[]` zeroed (a NULL ctx included) and `*step` 0. A
      `time` without `use_time` is not refused (the statement: not sent —
      `test_otp_generate_bodies`). test_arg_refusal gains the otp cases.
- [x] Unit: 409 on a device-clock TOTP → `EHEM_ERR_STATE` with the clock
      detail; 400 / 403 / 404 / 406 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_DEVICE`.
      — 2026-11-27 (STEP-M14-210): test_otp `test_otp_device_clock_409`
      (generate and verify → STATE / 409 "/api/crypto/hmac/otp: HTTP 409
      (device state: self-test failure / not initialised / busy /
      repository not ready, or the device clock is not set: run
      ehem_system_checkin or pass a time)", the verify's body kept as its
      payload; a 409 of the LOGIN challenge on the same TOTP → STATE
      without the clock detail — keyed on the route's own reply status,
      the new internal `ehem_proto_request_json_status` / the existing
      `ehem_proto_request_any_2xx`), `test_otp_device_statuses` (400 / 403
      / 404 / 406 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE /
      DEVICE on both calls, `*step` reset from 9 before each call; a 409 on
      a HOTP and on a TOTP with `time` → STATE with the table's detail, no
      clock); `test_json_status_route_status` (the internal request path
      reports the route's own status — 200 for an empty and for a
      malformed 2xx, 409, 200 — and 0 when the login challenge answered
      409).
- [x] Live on the virtual HEM: an `EHEMTEST` `SHA1` key derived through
      `ehem_key_derive` from an ECDH with a local X25519 peer: HOTP at
      counters 0, 1 and 2 and TOTP at a fixed `time` (6 and 8 digits,
      period 30 and 60) equal a local RFC 4226 / RFC 6238 computation over
      the locally derived seed (tests/support crypto_ref HMAC-SHA1).
      — 2026-11-27 (STEP-M14-210), `v1.3.1-sim`, alone under the hem.lock on the gcc / wolfSSL 5.6.6 build (14:54-14:56Z) and the OpenSSL 3.0.13 build (15:25-15:27Z), and green in both full `EHEM_TEST_REPEAT=1 ./dev test it --virtual` legs (15:03-15:14Z, 15:14-15:24Z):
      tests/integration/test_otp_live.c `test_otp_generate_byteexact` — the
      seed = HKDF-SHA512(Z, a fresh random 16-byte salt,
      "encedo-derive:v1:sha1", 20), KID = SHA-1 of it (asserted); HOTP at
      counters 0..3 with 6 (default) and 8 digits and TOTP at times 59 and
      1111111109 × 6 / 8 digits × period 30 (default) / 60: all 16 codes
      and steps (0..3, 1, 0, 37037036, 18518518) equal kdf_ref.c
      `ref_hotp` / `ref_totp` on crypto_ref HMAC-SHA1 (16 `==` lines, no
      `!=`, on both reference backends); the helpers were proven first on
      the RFC 4226 Appendix D and RFC 6238 Appendix B vectors
      (tests/unit/test_otp_ref.c). Fixer re-runs after the reply-step
      check (alone, under the lock, wolfSSL 16:03-16:04Z, OpenSSL
      16:05-16:06Z): green with the new `test_otp_large_steps` — HOTP at
      counters 2^31 − 1, 2^31, 2^32 + 5 and 2^53 − 1 and TOTP at T =
      2^31 − 1 / 2^31: compute → OK with exactly the counter / T and the
      local code, verify of the local code (window 0) → OK (22 `==`
      lines, no `!=`, each backend); green again in a full wolfSSL leg
      (16:07-16:18Z).
- [x] Live (same key): verify of a generated code → `EHEM_OK` with the
      same step; a TOTP code one step off with `window` 0 →
      `EHEM_ERR_VERIFY_FAILED`, with `window` 1 → `EHEM_OK`; a HOTP code
      for counter + 1 with `window` 1 → `EHEM_OK` and step counter + 1; a
      wrong code → `EHEM_ERR_VERIFY_FAILED`.
      — 2026-11-27 (STEP-M14-210), the same runs: test_otp_live
      `test_otp_verify_windows` — a generated HOTP code (counter 5) → OK /
      5, and again OK / 5 (the device keeps no replay state — the host's
      duty, documented in crypto.h); the generated code + 1 (window 0) →
      VERIFY_FAILED / 200; TOTP at 1111111109: the generated code → OK /
      37037036, the code of T + 1 → VERIFY_FAILED with window 0 and OK /
      37037037 with window 1, the code of T − 1 with window 1 → OK /
      37037035; HOTP from counter 10: the code of 11 with window 1 → OK /
      11, the code of 12 with window 1 → VERIFY_FAILED; an 8-digit TOTP
      code (period 60, time 59) → OK / 0.
- [x] Live: an `EHEMTEST` HMAC SHA2-256 key → `EHEM_ERR_ARG`, http_status
      400; cleanup per REQ-TEST-003. TOTP on the device clock stays out of
      the virtual-HEM suite (its clock depends on a check-in).
      — 2026-11-27 (STEP-M14-210), the same runs: test_otp_live
      `test_otp_refusals` — generate and verify on an HMAC SHA2-256 key →
      ARG / 400; on a just-deleted kid → NOT_FOUND / 404; keys
      `EHEMTEST`-labelled, tracked and deleted in the teardown; no
      `EHEMTEST` key left after the runs (read-only list, 15:27Z). The
      suite pins every time and counter; one manual device-clock probe
      outside it (a scratch program, 14:57Z): the clock is set on this
      module — step = floor(local now / 30), verify on the clock OK
      (docs/FW-1.3.1-DIFFERENCES.md).
- [x] Physical validation (STEP-M14-310): the HOTP / TOTP cross-checks
      repeat on the physical 1.3.1 device, and after `ehem_system_checkin`
      a device-clock TOTP generate returns a step within ±1 of
      floor(now / period).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, v2.0.0-rc1; test_otp_live on
      wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9): HOTP at counters
      0..3 and TOTP at times 59 / 1111111109 (6 / 8 digits, periods 30 /
      60) byte-exact against the local RFC 4226 / 6238 values, steps
      included; the verify window legs as on the virtual HEM; the steps
      above 2^31 refused (`EHEM_ERR_PROTOCOL` — the difference-log row).
      — 2026-12-12 (STEP-M14-310, the same unit; a scratch program on the
      public API): `ehem_system_checkin` → `EHEM_OK`, then on a fresh
      `EHEMTEST` `SHA1` key three device-clock TOTP generates (no `time`)
      about 31 s apart, one per 30-s step → steps 59903765 / 59903766 / 59903767, each equal to
      floor(host now / 30) exactly, each code verified on the device clock
      (window 1) at that step; the key deleted
      (docs/FW-1.3.1-DIFFERENCES.md, row "TOTP on the device clock").
