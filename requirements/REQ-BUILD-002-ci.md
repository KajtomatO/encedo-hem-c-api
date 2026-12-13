---
id: REQ-BUILD-002
title: CI builds and runs unit tests on Linux and Windows
status: verified
priority: must
revision: 3   # 2026-11-30 (STEP-M14-290 done): needs-reverify → verified — every criterion ticked: the rev-2 one by CI run 46328045560 (ci_workflow Passed on all ten unit legs, the four Windows MSYS2 legs included; live skipped) and dispatch 46328263578 (the live labels only in the live job). Rev 2: 2026-11-29 (§6.2, the STEP-M14-290 decisions; impact report approved by the user, 'OK'): the statement is unchanged; the last criterion changes — integration and disruptive (and the new disposable label) run in CI only in the live job of REQ-BUILD-012, against the job's own module; every other job runs `-L unit` only (was: "never executed in CI"). Its "asserted by offline YAML check" claim was wrong — no such check exists (known since the M14 decomposition, the STEP-M14-290 placeholder, 63d6def of 2026-11-27; confirmed absent 2026-11-29); STEP-M14-290 adds it. The old criterion moves to History; implemented → needs-reverify until STEP-M14-290 is done.
source: ARCHITECTURE.md §1 (GitHub Actions; integration stays local, user decision 2026-07-15); rev 2: user decisions 2026-11-29 (STEP-M14-290 questions: decision 1 — a self-hosted hem-playground module per CI job on Linux, Windows stays unit only; decision 4 — the live job on workflow_dispatch and v* tags, ordinary pushes stay unit only); §6.2 impact report approved by the user 2026-11-29 ('OK') — "REQ-BUILD-002 rev 2 (implemented -> needs-reverify): the statement stays; its last criterion ('integration and disruptive never run in CI') becomes 'they run in CI only in the live job of REQ-BUILD-012, against the job's own module; every other job runs -L unit only'; the offline YAML check the criterion claims does NOT exist today — it is to be added (STEP-M14-290)"; ARCHITECTURE.md §9 and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment
depends_on: ["REQ-BUILD-001", "REQ-TEST-002"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#9-testing-policy"]
---

# CI builds and runs unit tests on Linux and Windows

Continuous integration SHALL build the library and run the unit-labeled
test suite on Linux and on Windows (MinGW) for every push and pull
request.

**Rationale:** Cross-platform breakage (MinGW especially — §12 risk 5) must
surface at the commit that causes it. The legs of this requirement run only
the `unit` label: they have no module, and REQ-TEST-002's gating is what
keeps them green without one. The live suite runs in CI only in the
separate live job of REQ-BUILD-012 — Linux, on dispatch and `v*` tags,
against a hem-playground module that job starts and discards (user
decisions 2026-11-29) — never against a hosted or physical module.

**Revision 2 (2026-11-29):** until M14 the live labels never ran in CI
(user decision 2026-07-15: integration stays local until CI gains device
access). The user decided on 2026-11-29 that CI gains it through a module
per job; this requirement keeps the unit legs and now bounds where the
live labels may run. The rev-1 criterion said "asserted by offline YAML
check", but no such check existed — known since the M14 decomposition (the
STEP-M14-290 placeholder, 63d6def of 2026-11-27) and confirmed absent on
2026-11-29; the check is added by STEP-M14-290.

**Acceptance criteria:**
- [x] `.github/workflows/ci.yml` triggers on push and pull_request.
- [x] Linux job: build (GCC) + `ctest -L unit`, failing the workflow on
      any test failure. *(matrix gcc+clang; green)*
- [x] Windows job: MSYS2/MinGW build + `ctest -L unit`. *(green)*
- [x] Rev 2: the `integration`, `disruptive` and `disposable` labels run in
      CI only in the live job of REQ-BUILD-012, against the module that job
      started; every other job of ci.yml runs `ctest -L unit` only, and no
      Windows job runs a live label — asserted by an offline check of
      ci.yml run as a `unit`-label CTest on every leg (STEP-M14-290), whose
      negative case (a scratch copy of ci.yml with `-L integration` in a
      `linux` step) fails the check. *(2026-11-29, STEP-M14-290 — local
      half: the check is tests/unit/check_ci_workflow.cmake, CTest
      `ci_workflow`, label `unit`; green under `./dev ci` gcc + clang,
      `./dev ci --openssl` gcc + clang and `./dev test asan`; the negative
      copy → "job 'linux' runs ctest with -L integration - every ctest call
      outside the live job runs -L unit and no other -L", a Windows step
      with `-L integration` → also "the Windows job 'windows-mingw' runs a
      live label …", `cmake --build build --target test` → "runs the CTest
      suite through the build tool"; ci.yml's two unit steps and the live
      job's three label steps are the only ctest calls. Open until the CI
      legs of the pushed branch — Windows MSYS2 CMake included — run it.)*
      — 2026-11-30 (STEP-M14-290): CI run 46328045560 (the user's push of
      7676cc6): `ci_workflow` Passed on all ten `unit` legs — the six Linux
      legs (ubuntu-latest, CMake 4.5.1) and the four Windows MSYS2 legs —
      and the `live` job skipped; the user's dispatch of the same commit,
      run 46328263578, the same on all ten legs, the live labels run only by
      its two `live` legs.

**History (rev 1):**
- [x] Integration and disruptive (né dangerous) labels are never executed in CI. *(only
      `-L unit` invoked; asserted by offline YAML check)* — replaced at rev 2
      (2026-11-29): the live job of REQ-BUILD-012 runs them against its own
      module. The "only `-L unit` invoked" part held for every ci.yml
      revision up to 2026-11-29 (`git grep -n ctest .github/workflows/ci.yml`:
      the two `Unit tests` steps); the "offline YAML check" never existed.
