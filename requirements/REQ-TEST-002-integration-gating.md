---
id: REQ-TEST-002
title: Integration tests gated on EHEM_TEST_URL
status: needs-reverify
priority: must
revision: 2   # 2026-11-29 (§6.2, the STEP-M14-290 decisions; impact report approved by the user, 'OK'): the statement is unchanged; the rationale and one criterion change — in CI only the live job (REQ-BUILD-012) sets EHEM_TEST_URL, to a module that job created (was: CI never sets it, CI has no device access); verified → needs-reverify until STEP-M14-290 is done. The three rev-1 criteria still hold and stay; they were never ticked (the STEP-M14-195 records sweep) and are re-proven by STEP-M14-290; one new criterion. The rev-1 rationale is summarised in the Revision 2 paragraph (full text in git history); no criterion was invalidated, so there is no History list.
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
- [ ] With `EHEM_TEST_URL` unset, `ctest` (all labels) exits green with the
      integration tests reported as skipped. *(Rev 1 criterion, still
      valid; never ticked — re-proven with the evidence by STEP-M14-290.)*
- [ ] With `EHEM_TEST_URL` set, `ctest -L integration` runs the M1
      status/version round-trip against the real device. *(Rev 1 criterion,
      still valid — today `test_system_live` against the virtual HEM;
      never ticked — re-proven by STEP-M14-290.)*
- [ ] The gating mechanism is shared infrastructure (one helper), not
      copy-pasted per test. *(Rev 1 criterion, still valid —
      `ehem_require_test_url()` in `tests/support/integration_env.h`;
      never ticked — re-proven by STEP-M14-290.)*
- [ ] Rev 2: in CI, `EHEM_TEST_URL` is set only in the live job of
      REQ-BUILD-012, to the loopback URL of the module that job started
      (`https://test.localhost`); no other job of ci.yml and nothing in
      release.yml sets it — asserted by the offline check of ci.yml
      (REQ-BUILD-002; STEP-M14-290), with release.yml searched by the same
      check.
