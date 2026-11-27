---
id: REQ-SYS-020
title: Logger key challenge-response (GET /api/logger/key/{nonce})
status: approved
priority: should
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — new `ehem_logger_key_challenge` with a 32..64-byte challenge, base64url in the path, the echoed nonce checked; ehem_logger_key_info nonce becomes nonce[EHEM_LOGGER_NONCE_MAX=64] + nonce_len; decision D8 — challenge lengths pre-validated; decision D2 — device status mapping, REQ-API-013); ARCHITECTURE.md §11 M14 phase 4 ("`logger/key/<nonce>`"); OAS 1.3.1 401 (new route), 7994-7998 (the plain route's device nonce is replayable — use the challenge form for a proof of possession), 8047-8085 (`GET /api/logger/key/{nonce}`: the caller's 32..64-byte challenge signed instead of the device nonce, echoed as standard base64, both builds, check order 409 → 401 → 403 → 400, signature over "encedo-logger-key:v1:" ‖ challenge, 400 rules, 409), 9050-9062 (`LoggerKeyNonce`: unpadded canonical base64url, 43..86 chars, 32..64 bytes), 12779-12807 (`LoggerKeyReply`: `nonce` = the caller's challenge when given) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_logger.c:335-460 (`api_get_logger_key`: 409 not initialised → 409 busy → 401 → 403 exact `logger:get` at :352-381; the `/<nonce>` path decoded and bounded to 32..64 bytes at :392-401 — DEV-501 G7 D11; the nonce echoed with standard base64; label ‖ nonce signed at :441-443) at tag 1.3.1; the M14 system study 2026-11-26 (item logger-key-challenge: the 1.x struct holds only a 32-byte nonce, include/ehem/logger.h:43-47)
depends_on: ["REQ-SYS-009", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Logger key challenge-response (GET /api/logger/key/{nonce})

The SDK SHALL provide `ehem_logger_key_challenge(ctx, challenge, len,
&out)` over `GET /api/logger/key/{nonce}`, sending the caller's 32..64-byte
challenge as unpadded base64url and returning the device log key, the
echoed challenge and its signature only when the echoed `nonce` equals
the challenge sent.

- **Public surface:** `EHEM_API ehem_rc ehem_logger_key_challenge(ehem_ctx
  *ctx, const uint8_t *challenge, size_t len, ehem_logger_key_info
  **out);` — the result type (`key`, `nonce` with `nonce_len`,
  `nonce_signed`), `EHEM_LOGGER_NONCE_MAX` (64) and `ehem_logger_key_free`
  are REQ-SYS-009's; on success `nonce_len` equals `len`.
- **Path:** `/api/logger/key/` followed by the RFC 4648 §5 base64url
  encoding of the challenge without padding (43..86 characters, canonical
  — OAS 9050-9062).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; decision D8): NULL
  `ctx`, `challenge` or `out`; `len` outside 32..64.
- **Auth:** scope `logger:get` (matched exactly by the device; the token
  the other logger calls use), any role, TLS not required; both builds
  (PPA and EPA).
- **Reply:** `key` must decode to 32 bytes and `nonce_signed` to 64
  (`EHEM_ERR_PROTOCOL` otherwise, as REQ-SYS-009); `nonce` is the
  challenge echoed in **standard** base64 (OAS 8057) and must decode
  to exactly `len` bytes equal to the challenge — any other value is
  `EHEM_ERR_PROTOCOL` ("logger/key: echoed nonce differs from the
  challenge") and `*out` stays NULL.
- **The signature is not checked here:** the caller passes the result to
  `ehem_logger_key_verify` (REQ-SYS-021), which checks it over
  `encedo-logger-key:v1:` ‖ challenge; together they are a fresh proof
  that the device holds the log key (the header shows the two calls in
  sequence).
- **Statuses** (REQ-API-013; OAS 8060-8061, 8075-8082): 409 (not
  initialised, software install or disk format busy) → `EHEM_ERR_STATE`;
  401 → the auth path; 403 → `EHEM_ERR_SCOPE_DENIED`; 400 (a challenge
  segment the device rejects — the SDK's encoding cannot produce one) →
  `EHEM_ERR_ARG`; 500 → `EHEM_ERR_DEVICE`.

**Rationale:** the plain `GET /api/logger/key` signs a nonce the device
chooses, so its proof is replayable and shows only that the key is in use
(OAS 7994-7998). 1.3.1 lets the caller supply the challenge (DEV-501 G7
D11; OAS 401, 8047-8085; api_logger.c:392-401), the same convention as
the attestation nonce (REQ-SYS-018). The user bound it in 2.0.0 with the
echo check (D17): a reply that signs some other nonce would make the
proof meaningless without failing visibly. The 1.x struct held a fixed
32-byte nonce, which a 64-byte challenge does not fit; REQ-SYS-009 widens
it.

**Acceptance criteria:**
- [ ] Unit (fake transport, tests/unit/test_logger_storage.c,
      STEP-M14-260): a 32-byte and a 64-byte challenge produce
      `/api/logger/key/<43 chars>` and `…/<86 chars>` (unpadded
      base64url, byte-exact against a reference encoding) with scope
      `logger:get`; a reply echoing the challenge → `EHEM_OK`,
      `nonce_len` equal to `len`, `nonce` equal to the challenge.
- [ ] Unit: `len` 31 and 65, NULL `challenge`, NULL `out`, NULL `ctx` →
      `EHEM_ERR_ARG` with zero transport calls.
- [ ] Unit: an echoed `nonce` that differs in one byte, is shorter, is
      longer or is not base64 → `EHEM_ERR_PROTOCOL` and `*out` NULL; a
      `key` of 31 bytes or a `nonce_signed` of 63 → `EHEM_ERR_PROTOCOL`;
      409 → `EHEM_ERR_STATE`; 403 → `EHEM_ERR_SCOPE_DENIED`.
- [ ] include/ehem/logger.h and docs/API-GUIDE.md document the function
      and the challenge-then-verify sequence (docs_coverage gate).
- [ ] Live on the virtual HEM (`./dev test it --virtual`;
      tests/integration/test_logger_live.c): random 32- and 64-byte
      challenges → `EHEM_OK` with the challenge echoed, and
      `ehem_logger_key_verify` on each result → `EHEM_OK`; the `key`
      equals the one `ehem_logger_key` returns; differences are logged in
      docs/FW-1.3.1-DIFFERENCES.md.
- [ ] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade.
