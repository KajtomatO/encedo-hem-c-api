---
id: REQ-API-003
title: Single error enum distinguishing consumer-required conditions
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-030 done): needs-reverify → verified — all seven criteria ticked (04a84be; test_context pins the 17 numeric values, ehem_rc_str covers EHEM_ERR_STATE / EHEM_ERR_VERIFY_FAILED). Rev 3: 2026-11-26 (M14): EHEM_ERR_STATE and EHEM_ERR_VERIFY_FAILED appended after EHEM_ERR_BACKEND_MISMATCH (decision D2); the minimum list and the criteria name them, ehem_rc_str covers them; append-only carried into 2.x by REQ-API-012; needs-reverify until STEP-M14-030. Rev 2 = 2026-10-12 note (EHEM_ERR_BACKEND_MISMATCH appended in 1.2.0)
source: ARCHITECTURE.md §4; HEM-SDK-8 and HEM-ERR-1 (requirements/start_point/encedo-pkcs11/REQUIREMENTS-hem.md); rev 2 — note 2026-10-12 (M12 decomposition, §6.2 approved in chat; no status change): the list is a minimum and `ehem_rc` is append-only (REQ-API-008) — M12 appends `EHEM_ERR_BACKEND_MISMATCH` (REQ-API-010); rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D2 of the M14 decomposition — append `EHEM_ERR_STATE` (device state forbids the operation now: HTTP 409 and 503, OAS 1.3.1 349, 357) and then `EHEM_ERR_VERIFY_FAILED` (a verification ran and the result is "not valid": `verified:false`, OTP mismatch, logger proof mismatch; OAS 1.3.1 339), the enum stays append-only (REQ-API-012); ARCHITECTURE.md §11 M14 phase 2
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions"]
---

# Single error enum distinguishing consumer-required conditions

Every fallible public API function SHALL return a status from one error
enum, `ehem_rc`, whose values distinguish at minimum: `EHEM_OK`,
`EHEM_ERR_NETWORK`, `EHEM_ERR_UNREACHABLE`, `EHEM_ERR_AUTH_EXPIRED`,
`EHEM_ERR_AUTH_FAILED`, `EHEM_ERR_SCOPE_DENIED`, `EHEM_ERR_USER_REJECTED`,
`EHEM_ERR_CONFIRM_TIMEOUT`, `EHEM_ERR_NOT_FOUND`, `EHEM_ERR_DEVICE`,
`EHEM_ERR_PROTOCOL`, `EHEM_ERR_ARG`, `EHEM_ERR_NOMEM`,
`EHEM_ERR_UNSUPPORTED`, `EHEM_ERR_BACKEND_MISMATCH`, `EHEM_ERR_STATE` and
`EHEM_ERR_VERIFY_FAILED`.

*(Rev 2, 2026-10-12: "at minimum" — the enum grows append-only under the
1.0 ABI rules (REQ-API-008); 1.2.0 appends `EHEM_ERR_BACKEND_MISMATCH`
(REQ-API-010, "wrong crypto library installed" — a distinguishable
condition in the HEM-SDK-8 sense). The obligation is unchanged; the
enum-iterating `ehem_rc_str()` test covers every appended value.)*

*(Rev 3, 2026-11-26, M14: 2.0.0 appends, in this order after
`EHEM_ERR_BACKEND_MISMATCH`, `EHEM_ERR_STATE` — "device state forbids the
operation now": not initialised, already initialised, busy (software
install, disk format), self-test failure (FLS), already exists, read-only
record, repository not ready or full, ML-DSA lock, remote soft brick; the
device answers 409 or 503 (REQ-API-013) — and `EHEM_ERR_VERIFY_FAILED` —
a verification ran and its result is "not valid" (`verified:false`, an
OTP mismatch, a logger proof mismatch). No value is renumbered at 2.0:
the append-only rule carries into 2.x (REQ-API-012).)*

**Rationale:** The PKCS#11 backend must implement its HEM-ERR-1 mapping
table without guessing (HEM-SDK-8): user rejection vs. confirm timeout vs.
expired credential vs. scope denied vs. network failure vs. device
unreachable must be distinct values. The full enum ships in M1 even though
several values only become producible in later milestones — the ABI surface
is fixed early.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.1 gives two more
conditions a status of their own that a consumer has to tell apart. A 409
(OAS 349) or 503 (OAS 357) means the request was fine but the device
cannot serve it in its present state — retry later, initialise, wipe or
wait for a format — which is neither "the operation failed" (406,
`EHEM_ERR_DEVICE`) nor bad input. And every verify endpoint now answers
200 `{"verified": false}` for an invalid signature or MAC (OAS 339): "the
signature is not valid" is an expected, normal outcome a PKCS#11
`C_Verify` maps to `CKR_SIGNATURE_INVALID`, distinct from a device fault.
Appending keeps every 1.x value's number, so a consumer's table built
against 1.x stays right for the old values (user decision D2; the study's
recommendation Q1 against renumbering at a major version).

**Acceptance criteria:**
- [x] `ehem_rc` with at least the values above is declared in the public
      headers; `EHEM_OK == 0`. — 2026-11-27 (STEP-M14-030):
      include/ehem/ehem.h declares all 17 values; test_context
      `test_rc_numeric_values_pinned` asserts `EHEM_OK` 0.
- [x] Every public function returning a status uses `ehem_rc`. —
      2026-11-27 (STEP-M14-030): the `EHEM_API` declarations in
      include/ehem/*.h are 65 × `ehem_rc`, 40 × `void`, and the infallible
      accessors `ehem_version`, `ehem_rc_str`, `ehem_key_family_str`,
      `ehem_last_error` (pointers) and `ehem_cert_refreshed` (a flag) — no
      other status type.
- [x] `ehem_rc_str()` (or equivalent) maps every value to a stable string
      (unit test iterates the enum). — 2026-11-27 (STEP-M14-030):
      test_context `test_rc_str_covers_every_value` iterates `EHEM_OK` …
      `EHEM_ERR_VERIFY_FAILED`.
- [x] Transport-level failures are distinguished in M1: connection
      failure/refused → `EHEM_ERR_UNREACHABLE`; established-but-failed
      exchange → `EHEM_ERR_NETWORK`; malformed/unparseable response →
      `EHEM_ERR_PROTOCOL` (unit tests via fake transport). — 2026-11-27
      (STEP-M14-030, unchanged by it, re-run green): test_transport_curl
      `test_map_error_classes` (connect failure / connect timeout →
      UNREACHABLE, recv / send / total timeout after connect → NETWORK),
      test_transport / test_system (scripted UNREACHABLE through the fake
      transport), test_system `test_status_malformed_json` → PROTOCOL.
- [x] Rev 3 (STEP-M14-030): `EHEM_ERR_STATE` and `EHEM_ERR_VERIFY_FAILED`
      are appended after `EHEM_ERR_BACKEND_MISMATCH` in that order, each
      with its one-line meaning in `ehem.h`; a unit test pins the numeric
      value of every enumerator (`EHEM_OK` 0 … `EHEM_ERR_BACKEND_MISMATCH`
      14, `EHEM_ERR_STATE` 15, `EHEM_ERR_VERIFY_FAILED` 16). — 2026-11-27:
      include/ehem/ehem.h (the two values with their meaning);
      test_context `test_rc_numeric_values_pinned` (all 17 numbers).
- [x] Rev 3: `ehem_rc_str()` returns "EHEM_ERR_STATE" and
      "EHEM_ERR_VERIFY_FAILED"; the enum-iterating test in
      `tests/unit/test_context.c` runs to `EHEM_ERR_VERIFY_FAILED`; the value
      after it gets the out-of-range string. — 2026-11-27: src/context.c;
      test_context `test_rc_str_covers_every_value` (both names asserted,
      `EHEM_ERR_VERIFY_FAILED + 1` → "EHEM_ERR_UNKNOWN").
- [x] Rev 3: docs/API-GUIDE.md's error model names both values with their
      producers (`EHEM_ERR_STATE`: the device status table, REQ-API-013;
      `EHEM_ERR_VERIFY_FAILED`: the verify bindings — `ehem_verify`,
      `ehem_hmac_verify`, `ehem_mldsa_verify`, `ehem_otp_verify` and
      `ehem_logger_key_verify`). — 2026-11-27: API-GUIDE "Error model", the
      two-value table (the producers' code lands with STEP-M14-040 / -180 /
      -210; no binding returns `EHEM_ERR_VERIFY_FAILED` yet).
