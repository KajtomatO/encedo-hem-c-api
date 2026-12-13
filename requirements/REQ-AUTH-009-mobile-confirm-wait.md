---
id: REQ-AUTH-009
title: Mobile confirmation wait — pollable state machine with blocking wrapper, distinct rejected/timeout results
status: implemented
priority: must
revision: 6   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 5: 2026-11-27 (STEP-M14-130 done): needs-reverify → implemented — the authreq iat peek for authreqs of any size (eb9e62b); the attended phone run is carried by STEP-M14-310. Rev 4: 2026-11-26 (M14): criteria revision — the drift evidence is read from an authreq of any size (the 1.x `iat` peek gave up on payload segments over 1024 characters, so the broker-401 recovery silently did not fire); `scope` is one value or a set (REQ-AUTH-013 / REQ-AUTH-014); the attended real-phone run is re-proven on firmware 1.3.1 (physical validation, STEP-M14-310); verified → needs-reverify until STEP-M14-130 is done and that attended run is recorded
source: user decision 2026-07-22 (M8 decomposition); ARCHITECTURE.md §5 mobile-app confirmation bullet; start_point HEM-SDK-8/HEM-AUTH-2 (distinct rejection vs timeout, blocking with confirm_timeout); rev bump 2026-08-06 = STEP-M9-055 asymmetric drift gate (user decision: threshold only); rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D4 (scope sets) and D10 (payload decode sized from the segment), ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 1305-1307, 1318-1344, 9892-9940 (an authreq carries one sealed entry per paired app — up to 8 — plus `ctx`, `note` and the scope; requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); M14 study auth.json items token-cache-payload-buffers and confirm-engine-broker
depends_on: ["REQ-AUTH-002", "REQ-AUTH-007", "REQ-AUTH-008", "REQ-AUTH-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Mobile confirmation wait — pollable state machine with blocking wrapper, distinct rejected/timeout results

The SDK SHALL provide a push-confirm acquisition engine: a non-blocking
pollable primitive (`begin` / `poll` / `cancel`) over the
request→push→check→token sequence, plus a blocking wrapper with a
caller-supplied timeout, yielding `EHEM_ERR_USER_REJECTED` when the user
denies on the phone and `EHEM_ERR_CONFIRM_TIMEOUT` when the deadline
passes unanswered.

- **begin(ctx, scope, ctx_str, note, &confirm):** `scope` is one value or
  a set of up to 8 space-separated values (REQ-AUTH-013; refused with
  `EHEM_ERR_ARG` before any leg); broker `session` (the
  credential-free GET form — mobile mode holds no passphrase and needs
  no eid; the device's identity arrives in the authreq it signs) →
  `ehem_ext_request` → broker `event/new`; returns an opaque in-progress
  handle owning the `eventid`. One device round-trip + two cloud legs;
  no waiting. Every leg is unauthenticated by construction.
  **Drift recovery (rev 2, found live at M8-080, 2026-08-05):** the broker rejects
  an authreq whose `iat` is in its future (REQ-AUTH-008 rev 3) and the
  device RTC runs ~8% fast (fw 1.2.2, history), so `begin`, on an
  `event/new` HTTP 401 WITH drift evidence (rev 3, STEP-M9-055: authreq
  `iat` AHEAD of local now by > 2 s — the broker has ~zero tolerance for a
  future iat, live-observed rejecting +14 s on 2026-08-06, so the rev-2
  15 s gate left a (0,15] s dead window re-entered ~3 min after every
  resync at the ~8%-fast RTC; or `iat` BEHIND by > 15 s, a
  wrong-local-clock reading), runs ONE
  check-in (the firmware resyncs its RTC) and re-fires all three legs
  once — a fresh authreq is mandatory, the old `iat` stays bad. Honors
  `no_auto_checkin` and the check-in recursion guard; without drift
  evidence a 401 is a real broker refusal and stands. The
  REQ-AUTH-004 pattern, keyed on the broker's clock check. The `iat` is
  read from the authreq's payload segment whatever its length (rev 4).
- **poll(ctx, confirm):** ONE broker `event/check`:
  - 202 → returns "still pending" (a non-error status out-param — poll
    itself never sleeps and applies no deadline; cadence and deadline
    belong to the caller or the blocking wrapper);
  - 200+`authreply` → `ehem_ext_token`, seed the REQ-AUTH-002 token
    cache under the REQUESTED scope or set (the pre-rewrite string the
    caller passed — that is what bindings look up, REQ-AUTH-014; entry
    expiry from the bearer's own `exp` claim as usual), return terminal
    success;
  - 200+`deny` → terminal `EHEM_ERR_USER_REJECTED`;
  - transport/broker/device errors → their normal mapping, terminal.
- **cancel(ctx, confirm):** frees the handle; no broker/device call (the
  event simply expires server-side with the authreq `exp`). Safe after
  terminal poll; `confirm` is single-use.
- **Blocking wrapper `wait(ctx, confirm, timeout_ms)`:** polls at a
  bounded default interval (5 s, the tester's cadence; interval capped
  so short timeouts still poll at least once) until terminal or
  `timeout_ms` elapses → `EHEM_ERR_CONFIRM_TIMEOUT`. Timeout does NOT
  invalidate the handle's memory (caller still frees via cancel), and a
  push answered on the phone after the SDK gave up has no effect — no
  `/ext/token` call ever happens.
- The two mobile-specific errors are already in the ABI enum
  (`ehem.h`, reserved since M1) — no enum change. HEM-SDK-8's
  distinguishable-conditions contract is the driver: PKCS#11 maps
  rejected AND timeout to `CKR_FUNCTION_CANCELED` but logs them apart;
  other consumers may branch.

**Rationale:** ARCHITECTURE §5 commits to "blocking wait with
caller-supplied timeout; the API reserves a pollable variant for
consumers that cannot block" — implementing blocking ON TOP of the
pollable machine gives both for one state machine and lets unit tests
drive every terminal through a scripted fake broker with zero sleeping
(pace/interval injectable via a hidden test seam, the
`ehem_auth_test_set_clock` precedent).

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** an authreq carries one
sealed entry per paired app (up to 8), plus `ctx` (≤ 64 B), `note`
(≤ 128 B) and a scope of up to 8 values with the `#` key info (OAS
1305-1307, 1318-1344, 9892-9940); with a few pairings its payload segment
passes the 1024-character buffer of the 1.x `iat` peek
(src/proto_ext.c peek_jwt_iat), which then returned "no evidence" and the
broker-401 recovery above silently did not fire — latent in 1.2.2, more
reachable on 1.3.1. The decode is sized from the segment (user decision
D10). `scope` may be a set because 1.3.1 accepts up to 8 values per token
(user decision D4; the grammar is REQ-AUTH-013, the cache and the one
confirmation per set REQ-AUTH-014). The broker legs themselves are
unchanged by the firmware (REQ-AUTH-008 rev 7).

**Acceptance criteria:**
- [x] Unit (tests/unit/test_confirm.c, 2026-07-23, STEP-M8-050 +
      the rev-2 drift-recovery case at M8-080): pending→approved seeds the
      cache under the requested scope and a subsequent binding call uses
      the bearer with NO new acquisition; pending→deny →
      `EHEM_ERR_USER_REJECTED` (terminal, no `/ext/token` call);
      perpetual-202 + wrapper deadline → `EHEM_ERR_CONFIRM_TIMEOUT`;
      cancel leaks nothing (ASan) in every state.
- [x] Unit: wrapper poll cadence honors the interval seam; a timeout
      shorter than one interval still performs ≥1 poll (2026-07-23).
- [x] Unit (rev 4, tests/unit/test_confirm.c): an authreq whose payload
      segment is longer than 1024 characters, with `iat` ahead of local
      now by more than 2 s, plus an `event/new` 401 → exactly one check-in
      and one re-fire of the three legs (the drift recovery fires). —
      2026-11-27 (STEP-M14-130): test_confirm
      `test_begin_drift_recovery_large_authreq` — a 1706-char payload
      segment (a 1200-byte sealed entry) with a far-future `iat`, event/new
      401 → 9 requests: the three legs, the three check-in legs, session /
      ext/request / event/new re-fired once; `peek_jwt_iat` reads the
      segment whatever its length (src/proto_ext.c). Mutation check: with
      the peek capped at 1024 again the test fails.
- [ ] Attended (real phone, fw 1.3.1 — physical validation STEP-M14-310):
      approved → `EHEM_OK` with a working bearer; rejected →
      `EHEM_ERR_USER_REJECTED`; unanswered → `EHEM_ERR_CONFIRM_TIMEOUT` —
      back to back, recording any broker 401 and whether the drift
      recovery ran.
      — 2026-12-13 (STEP-M14-310): not run (no phone session). The user
      skipped the remaining physical tests on 2026-12-13 ("Skip remaning
      tests"), and STEP-M14-310 closed without them. Open.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Live (attended, real phone, STEP-M8-080, 2026-08-05): approved →
      EHEM_OK with a working bearer (config data printed); rejected →
      `EHEM_ERR_USER_REJECTED`; unanswered → `EHEM_ERR_CONFIRM_TIMEOUT`
      — all three BACK-TO-BACK, which also exercises the rev-2 drift
      recovery live (the pre-fix run reproduced the broker 401 within
      minutes of a clock sync).
