---
id: REQ-TEST-005
title: Opt-in device reboot before each integration test (stall mitigation)
status: verified
priority: should
revision: 3   # 2026-11-26 (M14): record only — kept as an opt-in diagnostic (user decision D20) although 1.3.1 arms a watchdog; the double reboot in three binaries (a defect against "once") and the wait-message text are fixed by STEP-M14-010; a reboot ends every token on a shared module; criteria and status unchanged
source: user decision 2026-07-18 ("the full sweep fails around test_pqc_live — as a temporary measure, add a reboot for every IT test, enabled by some flag"); KNOWN-ISSUES.md "Device stalls/hangs under sustained load" (watchdog firmware-disabled); rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — user decision D20 of the M14 decomposition (REQ-TEST-005 kept as a diagnostic; the double reboot of notify_session, ext_pair and ext_login fixed); firmware Firmware/src/main.c:331-338 (the RSWDT watchdog armed at 16 s) and :1820 (fed in the main loop) at tag 1.3.1; OAS 1.3.1 216-221 (every bearer token becomes invalid after a reboot), 544-547 (quick API reboots no longer leave the device in USB mode), 8527-8536 (DIAG /api/diag/hang expects a watchdog reset) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 docs / harness study 2026-11-26 (harness: tests/support/integration_env.h:116-199 — a 180 s deadline and 180 attempts, the message says "~90 s"; tests/integration/test_notify_session_live.c:68, test_ext_pair_live.c:259, test_ext_login_live.c:349 call ehem_test_reboot_if_requested() after ehem_require_test_url() already did)
depends_on: ["REQ-SYS-005", "REQ-TEST-002", "REQ-NET-006"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy"]
---

# Opt-in device reboot before each integration test (stall mitigation)

When the environment variable `EHEM_TEST_REBOOT_EACH` is `1`, every
integration-test executable SHALL reboot the device once at startup (via
`ehem_system_reboot`) and wait for it to serve requests again before its
cases run.

- **Temporary mitigation, off by default:** the dev HEM stalls under
  sustained load (KNOWN-ISSUES; the watchdog is firmware-disabled, so a
  stall needs a physical power-cycle). Rebooting between test binaries
  resets the firmware's resource state so the full suite can cross the
  stall threshold. Request pacing (REQ-NET-006) remains the first line;
  this flag is the heavier second line until the firmware is fixed.
  *(fw 1.2.2, history — on 1.3.x the flag is a diagnostic, revision 3
  below.)*
- Implemented in the shared test-support startup path
  (`ehem_require_test_url`), so every current and future integration test
  inherits it without per-test wiring; the disruptive suite shares the
  same startup and therefore the same behavior.
- The reboot leg needs `EHEM_TEST_PASSPHRASE`; with the flag set but no
  passphrase the test proceeds without rebooting (a stderr note says so).
  A failed reboot or a device that never comes back within the bounded
  wait (~90 s of status polling) fails fast with a clear message rather
  than letting the suite run against a wedged device.
- `./dev test it --reboot-each` (and `test all --reboot-each`) sets the
  variable for the run — the discoverable spelling of the flag.
- Rebooting is a disruptive-class side effect: the flag is an explicit
  opt-in exactly like `EHEM_ALLOW_DISRUPTIVE`, never set by default, and
  never set in CI.

**Rationale:** the 2026-07-18 full sweep (21 integration tests, ~450
requests after a day of probing) stalled the device around test_pqc_live
— every test had passed individually at step level. Per-binary reboots
trade wall-clock time (~30-60 s per test) for a bounded firmware state,
which is the right trade for an attended verification run.

**Revision 3 (2026-11-26, M14 — record only):**
- *Rationale on 1.3.1:* the stall this flag mitigated is a firmware 1.2.2
  fact (fw 1.2.2, history). 1.3.1 arms the RSWDT watchdog at 16 s and
  feeds it in the main loop (Firmware/src/main.c:331-338, :1820; the DIAG
  route `/api/diag/hang` exists to prove the reset, OAS 8527-8536), and
  quick API reboots no longer park the device in USB mode (OAS 544-547).
  The flag stays as an opt-in diagnostic — a clean device state per test
  binary when a run needs to rule out accumulated state (user decision
  D20) — not as a routine mitigation.
- *Shared modules:* a reboot invalidates every bearer token on the module
  (the per-boot session key, OAS 216-221), so the flag is for a module no
  other run or user shares; "never set in CI" covers that
  for CI.
- *Defect, fixed in STEP-M14-010:* `test_notify_session_live`,
  `test_ext_pair_live` and `test_ext_login_live` call
  `ehem_test_reboot_if_requested()` after `ehem_require_test_url()` has
  already run it, so with the flag those three binaries reboot twice —
  against the "once" above. The extra calls go; criterion 1 (no reboot
  with the flag unset) was never affected.
- *Wait bound:* the harness waits up to 180 s (deadline and 180 paced
  attempts, `integration_env.h`), as criterion 2 records; the "~90 s"
  above and in the harness's failure message describe the typical return,
  not the bound — STEP-M14-010 aligns the message with the 180 s bound.
- The firmware gate of REQ-TEST-008 runs before the reboot path, so a
  target that is not on 1.3.x is never logged into or rebooted.

**Acceptance criteria:**
- [x] With the flag unset, no integration test issues a reboot (default
      path unchanged — every pre-existing run demonstrates it).
- [x] Live (2026-07-18; fw 1.2.2, history): with the flag set, single tests visibly reboot
      + wait + pass (returns observed 12-87 s; the wait handles the
      firmware's ~2 s keep-serving window after accepting a reboot and
      is bounded at ~180 s, probes paced by the SDK's request_pace_ms).
- [x] **OUTCOME RECORDED (full sweep, 2026-07-18, rev2; fw 1.2.2, history):** the
      mechanism worked — 8 tests each rebooted, waited, and PASSED, and
      once the device died the fail-fast path failed the remaining
      tests in ~10 s each instead of grinding — but the sweep still
      broke: first REPO-level failures (fixed import constants 406ing
      via dedup-across-delete-after-reboot → REQ-KEY-008 rev3 open
      criterion; then `ehem_key_create` itself returning 406), then the
      device wedged unreachable (power-cycle required). Per-test
      reboots alone do NOT defeat the failure mode; the failure pattern
      newly implicates KEY-REPO DEBRIS (repo_stats showed 1554+
      logically-deleted slots, fragmented 99, from months of test
      churn) rather than pure request load. Follow-ups: the import
      tests now use per-run-unique material; the debris hypothesis and
      a possible repo compaction/wipe go to the M7 gate + upstream
      filing list.
- [x] Live (2026-07-18; fw 1.2.2, history): flag set but no passphrase → "[reboot-each]
      EHEM_TEST_PASSPHRASE not set — cannot reboot; proceeding without"
      and the test ran on.
