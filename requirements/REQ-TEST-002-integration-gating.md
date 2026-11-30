---
id: REQ-TEST-002
title: Integration tests gated on EHEM_TEST_URL
status: verified
priority: must
revision: 3   # 2026-11-30 (STEP-M14-290 done): needs-reverify → verified — all four criteria ticked (the rev-2 CI criterion by the offline check ci_workflow, Passed on all ten unit legs of CI run 46328045560; EHEM_TEST_URL set only in the live job of dispatch 46328263578). Rev 2: 2026-11-29 (§6.2, the STEP-M14-290 decisions; impact report approved by the user, 'OK'): the statement is unchanged; the rationale and one criterion change — in CI only the live job (REQ-BUILD-012) sets EHEM_TEST_URL, to a module that job created (was: CI never sets it, CI has no device access); verified → needs-reverify until STEP-M14-290 is done. The three rev-1 criteria still hold and stay; they were never ticked (the STEP-M14-195 records sweep) and are re-proven by STEP-M14-290; one new criterion. The rev-1 rationale is summarised in the Revision 2 paragraph (full text in git history); no criterion was invalidated, so there is no History list.
source: ARCHITECTURE.md §9; user decision 2026-07-15 (disposable dev device; CI without device stays green); rev 2: user decisions 2026-11-29 (STEP-M14-290 questions: decision 1 — a self-hosted hem-playground module per CI job, Windows unit only; decision 4 — the live job on workflow_dispatch and v* tags, ordinary pushes unit only); §6.2 impact report approved by the user 2026-11-29 ('OK') — "REQ-TEST-002 rev 2 (verified -> needs-reverify): the statement (skip when EHEM_TEST_URL is unset) STAYS; the rationale and a criterion change: in CI only the live job (REQ-BUILD-012) sets EHEM_TEST_URL, to a module that job created"; ARCHITECTURE.md §9 and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy"]
---

# Integration tests gated on EHEM_TEST_URL

Integration tests (CTest label `integration`) SHALL be skipped — reported
as skipped, not failed — whenever the `EHEM_TEST_URL` environment variable
is not set.

**Rationale:** the default build must stay green wherever no module is
configured — every `unit` CI leg, the release workflow, a fresh clone —
while a run that has a module exports `EHEM_TEST_URL` (and
`EHEM_TEST_PASSPHRASE`) and gets the full suite. Since M14 there are two
such runs: the developers' runs against the virtual HEM (`./dev test it
--virtual`, ARCHITECTURE §9) and, in CI, the live job of REQ-BUILD-012,
which starts its own hem-playground module and points `EHEM_TEST_URL` at
it (user decisions 2026-11-29). No other CI job sets the variable, so the
gate is still what keeps those jobs green without a module. The
disposable-device policy and the `EHEMTEST` label prefix govern what
integration tests may touch (REQ-TEST-003).

**Revision 2 (2026-11-29):** until M14 CI had no device access (user
decision 2026-07-15), so the rationale said CI never sets `EHEM_TEST_URL`
and only the dev machine, where a HEM is available, runs the full suite;
it also dated the key rules ("bind from M3"). The user decided on
2026-11-29 that CI runs the live suite against a module the job itself
creates, on dispatch and `v*` tags only; the skip rule itself does not
change.

**Acceptance criteria:**
- [x] With `EHEM_TEST_URL` unset, `ctest` (all labels) exits green with the
      integration tests reported as skipped. *(Rev 1 criterion, still
      valid; never ticked — re-proven with the evidence by STEP-M14-290.)*
      — 2026-11-29 (STEP-M14-290): `ctest --test-dir build` (gcc / wolfSSL,
      no label filter) with EHEM_TEST_URL, EHEM_TEST_PASSPHRASE,
      EHEM_TEST_DISPOSABLE and EHEM_ALLOW_DISRUPTIVE unset → exit 0, "100%
      tests passed, 0 tests failed out of 88": the 53 unit tests passed, the
      35 live tests (integration 29, disruptive 4, disposable 2) reported
      "Skipped" (test_system_live among them), no request sent.
- [x] With `EHEM_TEST_URL` set, `ctest -L integration` runs the M1
      status/version round-trip against the real device. *(Rev 1 criterion,
      still valid — today `test_system_live` against the virtual HEM;
      never ticked — re-proven by STEP-M14-290.)* — 2026-11-29
      (STEP-M14-290): the local replay of the live job (10:06-10:33Z) set
      `EHEM_TEST_URL=https://test.localhost` (a fresh local hem-playground
      module, `v1.3.1-sim`) and ran `ctest --test-dir build -L integration`:
      `test_system_live` Passed (0.8 s) on both legs, 29 / 29 each (the
      uploaded `ctest-integration.log` of policy 0x0 and 0x7); the same in
      the re-run after the review fixes (11:05-11:32Z; 0.79 s / 0.78 s).
- [x] The gating mechanism is shared infrastructure (one helper), not
      copy-pasted per test. *(Rev 1 criterion, still valid —
      `ehem_require_test_url()` in `tests/support/integration_env.h`;
      never ticked — re-proven by STEP-M14-290.)* — 2026-11-29
      (STEP-M14-290): every `main()` under tests/integration calls
      `ehem_require_test_url()` (29 of 29), every one under tests/disruptive
      `ehem_require_disruptive()` (4 of 4, which calls
      `ehem_require_test_url()`), and the disposable tests
      `ehem_require_disposable()` (tests/support/disposable_env.h, which
      ends in `ehem_require_test_url()`). The URL-unset skip (message, exit
      77) lives in the shared test-support headers only, and no test copies
      it: integration_env.h's `ehem_require_test_url()` for the integration
      and disruptive tests; for the disposable ones the REQ-TEST-010 guard
      in disposable_env.h, which must run before any request and so checks
      the URL itself ("EHEM_TEST_URL is not set" → exit 77 before
      `ehem_require_test_url()` is reached).
- [x] Rev 2: in CI, `EHEM_TEST_URL` is set only in the live job of
      REQ-BUILD-012, to the loopback URL of the module that job started
      (`https://test.localhost`); no other job of ci.yml and nothing in
      release.yml sets it — asserted by the offline check of ci.yml
      (REQ-BUILD-002; STEP-M14-290), with release.yml searched by the same
      check. — 2026-11-29 (STEP-M14-290): tests/unit/check_ci_workflow.cmake
      (CTest `ci_workflow`, label `unit`; green on `./dev ci` gcc + clang,
      `--openssl` gcc + clang, ASan) fails on any EHEM_TEST_URL outside the
      live job or in release.yml, and on a live-job assignment other than
      `https://test.localhost`; ci.yml sets it once, in the live job's
      `env:`. Negative copies (step-m14-290/ci_check/negatives.py):
      EHEM_TEST_URL in a Windows step → "EHEM_TEST_URL outside the live job
      (job 'windows-mingw')" + "the Windows job 'windows-mingw' runs a live
      label or names EHEM_TEST_URL"; the live value changed to another host →
      "the live job sets EHEM_TEST_URL to '…' - only https://test.localhost".
