---
id: REQ-NET-004
title: Separate connect and total-request timeouts
status: verified
priority: must
revision: 2   # 2026-11-26 (M14): record only — the 1.3.1 device deadlines (15 s) and the ML-DSA lock (30 s wait) next to the SDK's default total timeout (30 s); defaults unchanged; criteria and status unchanged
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
- [ ] Both timeouts are settable in context options with documented
      defaults.
- [ ] Connect timeout expiry against a non-routable address yields
      `EHEM_ERR_UNREACHABLE` (integration or manual check; unit test via
      fake transport simulating the transport-level timeout code).
- [ ] Total-request timeout expiry yields `EHEM_ERR_NETWORK` with timeout
      detail retrievable via `ehem_last_error`.
