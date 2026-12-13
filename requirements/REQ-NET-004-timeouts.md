---
id: REQ-NET-004
title: Separate connect and total-request timeouts
status: verified
priority: must
revision: 4   # 2026-12-03 (STEP-M14-300, record only): criterion 1's test_context.c citation moved to the lines the new tracked context tests shifted it to (:87-88 -> :193-194); no meaning change, status kept. Rev 3: 2026-12-02 (STEP-M14-300, record only): the records sweep — all three criteria ticked with evidence re-checked on the RC tree (unit tests; connect / total timeouts provoked against a non-routable address and loopback servers); no meaning change, status kept. Rev 2: 2026-11-26 (M14): record only — the 1.3.1 device deadlines (15 s) and the ML-DSA lock (30 s wait) next to the SDK's default total timeout (30 s); defaults unchanged; criteria and status unchanged
source: ARCHITECTURE.md §7 (Timeouts); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 48 (TLS handshake within 15 s), 52 (request line + headers within 15 s; 2 s idle), 53 (JSON body within 15 s of the first body read, 5 s without data), 7616-7620 (ML-DSA sign: device-wide lock, 30 s wait, a seed-format key load can wait another 30 s → 404), 7729-7730 (ML-DSA verify → 409 when the lock is not obtained in 30 s) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/httpsd.c:57-58 (HTTPS_HANDSHAKE_MAX_MS, HTTP_HEADERS_MAX_MS = 15000) at tag 1.3.1; the M14 cross-cutting study 2026-11-26 (item device-deadlines-timeouts, recommendation Q10: keep the defaults, document the lock)
depends_on: ["REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport"]
---

# Separate connect and total-request timeouts

Context options SHALL provide two separate timeouts — connection
establishment and total request duration — applied by the transport to
every request.

**Rationale:** "Device unreachable" (connect timeout) and "device slow /
network failure mid-operation" (total timeout) map to different consumer
error codes (HEM-ERR-1 upstream). The transport request struct carries
per-call timeouts (REQ-NET-001) so the mobile-confirm flow can later pass
its longer wait explicitly without redesign.

**Revision 2 (2026-11-26, M14 — record only):** 1.3.1 bounds its side of
every exchange: the TLS handshake, the request line + headers and a JSON
body each within 15 s (OAS 48, 52, 53; Firmware/src/httpsd.c:57-58). The
SDK sends each body in one write, so those deadlines never bind, and the
documented defaults (connect 10 s, total 30 s) stay. One case sits on the
edge: ML-DSA work is serialised by a device-wide lock with a 30 s wait —
`mldsa/sign` and `mldsa/verify` answer 409 when it is not obtained, and a
seed-format key load can wait another 30 s first (OAS 7616-7620,
7729-7730). Under ML-DSA contention the default total timeout expires
about when the device answers 409, so the caller sees
`EHEM_ERR_NETWORK` (timeout) or `EHEM_ERR_STATE` depending on the race.
The defaults are not changed for it; the ML-DSA header notes and the API
guide tell callers with concurrent ML-DSA sessions to raise
`total_timeout_ms` (to at least 65 s) — REQ-OPS-008's documentation.

**Acceptance criteria:**
- [x] Both timeouts are settable in context options with documented
      defaults. — 2026-12-02 (STEP-M14-300): `ehem_options.connect_timeout_ms`
      / `total_timeout_ms` (include/ehem/ehem.h:177-178, "<=0 → default")
      with the documented defaults `EHEM_DEFAULT_CONNECT_TIMEOUT_MS` 10000
      and `EHEM_DEFAULT_TOTAL_TIMEOUT_MS` 30000 (ehem.h:166-168;
      docs/API-GUIDE.md:795), set by `ehem_options_init` and a NULL options
      argument (src/context.c:97-98, :117-118) and replaced by a positive
      value (:138-143); test_context `test_options_init_and_apply`
      (test_context.c:193-194) green. A public-API probe with NULL options
      timed out after 10003 ms connecting to 192.0.2.1 and after 30002 ms
      against a loopback server that accepts and never answers; with
      1500 / 2500 ms set, after 1501 / 2501 ms (runs below).
- [x] Connect timeout expiry against a non-routable address yields
      `EHEM_ERR_UNREACHABLE` (integration or manual check; unit test via
      fake transport simulating the transport-level timeout code). —
      2026-12-02 (STEP-M14-300): manual check with the public-API probe,
      connect timeout 1500 ms: https://192.0.2.1 (RFC 5737 TEST-NET-1,
      non-routable) → `EHEM_ERR_UNREACHABLE` after 1501 ms,
      `ehem_last_error` "/api/system/status: Failed to connect to 192.0.2.1
      port 443 after 1500 ms: Timeout was reached"; the same against a
      loopback listener whose backlog is full (SYNs dropped) →
      `EHEM_ERR_UNREACHABLE` after 1501 ms. Unit: test_transport_curl
      `test_map_error_classes` (test_transport_curl.c:48-49:
      OPERATION_TIMEDOUT with no connect time → `EHEM_ERR_UNREACHABLE`);
      through the fake transport, test_system `test_status_transport_error`
      (test_system.c:385: a scripted `EHEM_ERR_UNREACHABLE` surfaces from
      `ehem_system_status` with the transport's detail in
      `ehem_last_error`) — green.
- [x] Total-request timeout expiry yields `EHEM_ERR_NETWORK` with timeout
      detail retrievable via `ehem_last_error`. — 2026-12-02
      (STEP-M14-300): the probe against a loopback http server that accepts
      and never answers: total 2500 ms → `EHEM_ERR_NETWORK` after 2501 ms,
      `ehem_last_error` "/api/system/status: Operation timed out after 2500
      milliseconds with 0 bytes received"; total 3000 ms → after 3003 ms;
      the default 30 s → after 30002 ms. The detail is libcurl's error
      buffer, kept per failed send (src/transport_curl.c:450-451) and put
      into the message by the binding (src/proto_common.c:496-497). Unit:
      test_transport_curl `test_map_error_classes`
      (test_transport_curl.c:50-51: OPERATION_TIMEDOUT after a connect →
      `EHEM_ERR_NETWORK`) green.
