---
id: REQ-NET-006
title: Optional client-side request pacing
status: verified
priority: should
revision: 3   # 2026-12-13 (record only, STEP-M14-311): `./dev test it` no longer defaults EHEM_TEST_PACE_MS to 150 ms — the physical 1.3.1 device ran the suite unpaced without a stall (STEP-M14-310); the user's decision of 2026-12-13; the option, criteria and status unchanged. Rev 2: 2026-11-26 (M14): record only — the stall rationale is fw 1.2.2 history; 1.3.1's DoS protection (on by factory default, 2 s) bounds header arrival, not the request rate, and pacing sleeps before the connection opens; criteria and status unchanged
source: user decision 2026-07-17 (mitigate dev-HEM stalls/hangs under back-to-back load — see KNOWN-ISSUES.md; approved 2026-07-17); ARCHITECTURE.md §7 (timeouts are options; retries are the caller's); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 424 (DoS protection on by factory default, 2 s), 52 and 10395-10399 (dosprot limits the whole header block, counted from the end of the TLS handshake or of the previous request; 2 s idle close between requests), 734-739 (auth/token pads every reply) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/main.c:331-338 (the RSWDT watchdog armed at 16 s) at tag 1.3.1; the M14 cross-cutting study 2026-11-26 (item dosprot-pacing)
depends_on: ["REQ-API-001", "REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport"]
---

# Optional client-side request pacing

The SDK SHALL honor an `ehem_options.request_pace_ms` (long, milliseconds)
that imposes a minimum delay before dispatching **each** HTTP request,
including retried dispatches. `0` (the default, per the `abi_size`
append-only discipline) disables pacing — the SDK never delays on its own.
The value is copied into the context at creation like the connect/total
timeouts, and applied at the single request chokepoint (`do_send`).

Pacing is a **throttle**, not a retry policy: it only inserts delay, never
changes status mapping, retry counts, or semantics. It exists because some
devices — notably the development HEM (firmware v1.2.2) — intermittently
stall or hang when API requests arrive back-to-back (KNOWN-ISSUES.md
"Device stalls/hangs under sustained load"); a small pace reduces that.

The SDK itself reads no environment or config (ARCHITECTURE §1): the value
arrives as an option parameter. The integration-test harness sets it from
`EHEM_TEST_PACE_MS` when it is set. (`./dev test it` defaulted it to 150 ms
from 2026-07-17 to 2026-12-13; rev 3.)

**Rationale:** user decision 2026-07-17, during the investigation of the
dev device hanging under the M5 integration suite. The controlled probes
that paced themselves survived hundreds of operations where the unpaced
back-to-back suite hung the device. Pacing is the client-side half of the
mitigation; the stall-retry half is `ctest --repeat until-pass` in `./dev`.
Framed as a general option (rate-sensitive devices), not test-only.

**Revision 2 (2026-11-26, M14 — record only):** the stall that motivated
pacing is a firmware 1.2.2 fact (fw 1.2.2, history); 1.3.1 arms a
watchdog (Firmware/src/main.c:331-338), and whether the suite still
needs the 150 ms test pace is re-checked on the physical 1.3.1 device
(STEP-M14-310, the KNOWN-ISSUES sweep). The option itself stays — it is a
general throttle.

**Revision 3 (2026-12-13 — record only):** the re-check found no stall:
the physical 1.3.1 device ran the integration suite unpaced (554 s, 574
s) and paced 150 ms (830 s) back to back, all green with one attempt per
test (STEP-M14-310; KNOWN-ISSUES). By the user's decision `./dev test it`
no longer sets a pace (STEP-M14-311); `EHEM_TEST_PACE_MS` still sets one. 1.3.1 turns on a DoS protection by factory default
(2 s, OAS 424): it limits how long the request line + headers may take,
counted from the end of the TLS handshake or of the previous request on
the same connection (OAS 52, 10395-10399) — it is not a request-rate
limit. Pacing sleeps in `do_send` before the transport dials (one
connection per request, REQ-NET-002), so the device's timer never runs
during a pace; a future keep-alive opt-in would change that, and a pace
of 2000 ms or more would then meet the device's 2 s idle close.

**Acceptance criteria:**
- [x] `ehem_options_init` defaults `request_pace_ms` to 0; a set value is
      copied into the context; an options block whose `abi_size` predates
      the field leaves the default (append-only ABI) — unit test.
      — test_context: test_options_request_pace (gcc+clang+asan green).
- [x] With a nonzero pace, each request is delayed by at least that long
      (the chokepoint sleeps before every dispatch, retries included);
      with pace 0 there is no added delay — verified functionally: the live
      integration suite ran with `EHEM_TEST_PACE_MS=150` (11/11 green, 167 s,
      device alive throughout — 2026-07-17); a timing assertion is avoided
      in unit tests for MinGW clock-resolution robustness.
- [x] Portable: the delay uses `nanosleep` on POSIX and `Sleep` on Windows
      (MinGW); `src/proto_common.c` cross-compiles clean for
      `x86_64-w64-mingw32` (verified 2026-07-17); Windows CI unit leg green
      on push.
