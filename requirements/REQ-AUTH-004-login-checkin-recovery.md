---
id: REQ-AUTH-004
title: Automatic check-in recovery on clock-drift login failure
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-130 done): needs-reverify → verified — the uptime-clock criterion and the busy-409 cross-reference criteria ticked (eb9e62b); test_auth green on every leg. Rev 3: 2026-11-27 (STEP-M14-030): record only — cross-reference to REQ-API-013's busy-409 exception for the drift / RTC recovery (status unchanged). Rev 2:2026-11-26 (M14): criteria revision — a challenge `exp` below 1631050000 (the device clock is still the uptime) is no drift evidence, so a 401 there never costs a check-in; the live criterion is re-proven on firmware 1.3.1; verified → needs-reverify until STEP-M14-130 is done
source: user decision 2026-07-17 (M7 decomposition; raised from the M6-010 finding — device RTC runs ~8% fast, logins 401 once drift exceeds the requested TTL, `hem-tool checkin` resyncs the clock; KNOWN-ISSUES.md "Device clock runs ~8% fast"); encedo_firmware api_auth.c api_post_auth_token (fw v1.2.2 — rejects an eJWT whose `exp` is already past device time with 401); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): the uptime-clock rule — ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 549-550, 723-732, 741-751, 9186-9187, 9389 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_auth.c:369-379 (exp checked against the device clock) and :478-487 (RTC set from `iat` above the epoch floor 1631050000) at tag 1.3.1; M14 study auth.json item auth-drift-evidence-uptime-clock (design question 12)
depends_on: ["REQ-AUTH-001", "REQ-SYS-003", "REQ-NET-005"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#11-milestones"]
---

# Automatic check-in recovery on clock-drift login failure

When the login token POST fails with HTTP 401 **and** the challenge
metadata indicates device-clock drift beyond the eJWT skew margin, the
session engine SHALL run a single check-in (`ehem_checkin_run`) and retry
the login exactly once, honoring the existing `no_auto_checkin` opt-out.

- **Drift detection:** the challenge GET returns the device-side submit
  deadline `exp` (device clock + 60 s, OAS 9389). If
  |`exp` − 60 − local_now| exceeds the 60 s skew margin, the device clock
  has drifted and a 401 on the subsequent POST is treated as
  drift-induced. Without drift evidence, a 401 stays
  `EHEM_ERR_AUTH_FAILED` immediately — a wrong passphrase never triggers a
  check-in round-trip.
- **Uptime clock (rev 2):** a challenge `exp` below 1631050000 — the
  firmware's own epoch floor (api_auth.c:480) — means the device clock is
  still the uptime (RTC not set, `trusted_ts` off; OAS 9389, 9186-9187).
  Such a device accepts every epoch `exp` by design (OAS 747-749), so a
  401 there is never drift: it counts as no drift evidence.
- **Single-shot, composed:** at most one check-in + one login retry per
  `ehem_auth_ensure_token` call (one acquisition, whether of one scope
  value or of a set, REQ-AUTH-014); guarded by the existing `in_checkin`
  recursion flag; composes with — never multiplies — the challenge-GET
  403 recovery (M2-030) and the expired-cert recovery (REQ-NET-005).
- Check-in resynchronizes the device RTC as a firmware side effect of the
  3-leg relay (observed live 2026-07-17, M6-010 evidence — fw 1.2.2,
  history; on 1.3.x the check-in sets the RTC from the cloud's `iat` when
  1631050000 < `iat` < 4102444800, OAS 549-550); the SDK relies on that
  side effect and does not set the clock itself.
- If the retry also fails, the second failure maps as usual
  (`EHEM_ERR_AUTH_FAILED`); the check-in failure itself is reported only
  via last-error detail, never as the primary rc.

**Rationale:** the dev device's RTC gains ~8% (fw 1.2.2, history — the
physical HEM is re-measured on 1.3.1 at STEP-M14-310); after ~12 h of
uptime the drift exceeds the requested token TTL (3600 s) and every login
401s because the requested `exp` is already past device-side. A single
unauthenticated check-in heals it at a predictable moment. This is the
recovery half of the session-start check-in idea; REQ-AUTH-005 is the
proactive half. Keying the trigger on measured drift (not on bare 401)
keeps wrong-passphrase latency unchanged and avoids hammering the cloud
relay on genuine auth failures.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** with the RTC set, 1.3.1
still checks the eJWT `exp` against the device clock before a login can
move that clock (api_auth.c:369-379), so a clock far ahead still yields
401 and this recovery still applies. But while the RTC is not set (only
possible with `trusted_ts` off) the clock is the uptime: the challenge
`exp` is uptime + 60 (e.g. 101), the 1.x drift test sees an enormous
"drift", and a wrong passphrase on such a device cost one check-in and a
second login — what this REQ forbids. The firmware's own floor for a real
epoch value (`iat` > 1631050000, api_auth.c:480; OAS 741-746) is reused as
the threshold. Each retry still fetches a fresh challenge, which 1.3.1's
single-use `jti` requires (OAS 723-732). A 403 or 409 met during the
recovery maps per REQ-AUTH-003.

**Exception (REQ-API-013; 2026-11-27, STEP-M14-030):** when the recovery's own check-in meets a device 409 (busy: software install or disk format; self-test failure state), the call returns `EHEM_ERR_STATE` with the check-in's `http_status` 409 and the original cause first in the detail — the device state is the actionable fact; every other check-in failure keeps the original rc as stated above. Record only: the exception is REQ-API-013's approved "a 409 during a recovery surfaces as EHEM_ERR_STATE" rule.

**Acceptance criteria:**
- [x] Unit (fake transport, pinned clock): drifted challenge `exp` +
      401 POST → exactly one check-in, one challenge re-GET, one POST
      retry, success; second 401 after recovery → `EHEM_ERR_AUTH_FAILED`
      with no further check-in.
- [x] Unit: 401 with un-drifted challenge `exp` (wrong passphrase
      scenario) → `EHEM_ERR_AUTH_FAILED` with zero check-in calls.
- [x] Unit: `no_auto_checkin` set → no check-in, plain failure; recovery
      composes with the 403-RTC-unset and expired-cert paths (≤ 1
      check-in total per ensure_token call, transport-call count
      asserted).
- [x] Unit (rev 2, tests/unit/test_auth.c): a challenge with `exp` 101
      (uptime clock) followed by a 401 POST → `EHEM_ERR_AUTH_FAILED` with
      zero check-in legs and one POST; a challenge `exp` of 1631050000
      exactly is still judged by the drift rule. — 2026-11-27
      (STEP-M14-130): test_auth `test_drift_uptime_clock_no_recovery` —
      `exp` 101 + 401 → AUTH_FAILED / 401, 2 requests (one challenge GET,
      one POST, no `/api/system/checkin`); `exp` 1631049999 + 401 → the
      same; `exp` 1631050000 + 401 → drift evidence → the 3 check-in legs,
      a fresh challenge and a POST → EHEM_OK (11 requests in all).
      `challenge_drift_evident` (src/proto_auth.c) returns "no evidence"
      below the firmware's epoch floor. Mutation check: without the floor
      the test fails.
- [x] Live: login green on the virtual HEM; if the device happens to be
      drifted at run time, the recovery path is exercised and logged
      (opportunistic — drift cannot be fabricated remotely; the unit
      seam carries the proof). (re-prove on fw 1.3.1, virtual HEM) —
      2026-11-27 (STEP-M14-130, `v1.3.1-sim`, under the hem.lock):
      test_auth_live green three times (alone twice, and in the full
      `./dev test it --virtual` run) — `checkin_on_login` login OK with no
      breadcrumb, the scope-claim login `TTL=3598s` / `3599s` of the
      requested 3600: the module was not drifted, so the recovery did not
      fire (the unit tests carry it, incl. the rev-2 uptime rule above).
      Every other passing live binary logs in on the same path.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Live: login green against my.ence.do; if the device happens to be
      drifted at run time, the recovery path is exercised and logged
      (opportunistic — drift cannot be fabricated remotely; the unit
      seam carries the proof).
