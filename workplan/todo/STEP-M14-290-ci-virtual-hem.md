---
id: STEP-M14-290
title: "Virtual HEM in GitHub CI — PLACEHOLDER: detailed (with the REQ-TEST-002 / REQ-BUILD-002 revisions) after STEP-M14-280"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-280"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** defined after STEP-M14-280. The intent (ARCHITECTURE §11 M14
phase 6): the live suite runs in GitHub CI against a virtual HEM, so that the
release candidate (STEP-M14-300) is proven green there as well as locally;
simultaneous CI runs never share one module unprotected.

**Notes:** placeholder (`implements: []` until detailed — the user decided on
2026-11-26 that CI usage of a virtual HEM, and with it the REQ-TEST-002 /
REQ-BUILD-002 revisions, is planned after the hem-playground experiment).
What has to be decided, from STEP-M14-280's findings, before this step gets
its Goal, Notes, `implements` and Definition of done:
- **Shape** — a fresh self-hosted hem-playground module per job (no pool,
  no locking; build time per job, the `.env` it needs, the module's clock), a
  pool of hosted modules provided by the user (no wipe by API yet; run-
  namespaced `EHEMTEST` labels, an `exclusive` label for rebooting /
  capacity-heavy tests, a manifest of modules and their init profiles, a slot
  per run), or both.
- **Concurrency and locking** — CTest `RESOURCE_LOCK` / `RUN_SERIAL` on every
  live test, a cross-process lock for shared modules, a workflow
  `concurrency` group per module, per-test timeouts (CTest's default is 1500 s).
- **Secrets** — the passphrase (and any hem-playground `.env` values) as
  GitHub secrets; fork pull requests get none (the job skips, not fails);
  artifacts limited to ctest logs (no wire logs, no device config bodies).
- **Label set** — `integration` only, or `disruptive` too on a disposable
  module; whether init / wipe become CI-testable there (a REQ-TEST-007
  revision, user decision); `test_notify_session_live` and its api.encedo.com
  contact (REQ-TEST-006 allows that read-only broker probe under
  `integration`; whether a CI job may reach the cloud broker is open);
  `EHEM_TEST_REPEAT` for CI; the
  firmware gate (REQ-TEST-008) in CI.
- **REQ revisions** — REQ-TEST-002 (the "CI never sets EHEM_TEST_URL"
  rationale; a virtual-HEM target in CI) and REQ-BUILD-002 (the
  "integration never runs in CI" criterion; the missing YAML check), through
  §6.2; possibly REQ-BUILD-004 (`./dev playground up|down`) and REQ-TEST-003
  (run-namespaced labels, pool shape only).
- **Workflow** — a new job in `.github/workflows/ci.yml` (Linux only,
  expected) or its own workflow; the ci.yml header comment (:16-18) and
  tests/README.md updated; how the RC gate (STEP-M14-300) records its run id.

- **Input from STEP-M14-280** (moved here by the user, 2026-11-27): the
  lead's CI prototype in the scratch space — `playground-experiment.yml`
  (`workflow_dispatch`, a matrix over policy 0x0 / 0x7, a fresh playground
  per job, the in-job init, the integration and — the user's choice —
  disruptive labels, ctest logs only), `playground_init.c` and the local
  replay `replay.sh`. Open for the detailing: the trigger — GitHub documents
  `workflow_dispatch` as needing the workflow on the default branch (the
  web UI's Run button); `gh workflow run … --ref <branch>` reportedly works
  from another branch.

- **User decisions 2026-11-29** (the four STEP-M14-290 questions, asked after
  STEP-M14-270 closed, i.e. "just before RC1" as the user asked on
  2026-11-26):
  - *Shape:* a self-hosted hem-playground module per CI job (Linux; matrix
    policy 0x0 / 0x7; an in-job init with a loopback guard; Windows stays
    `unit` only). The hosted module stays the developers' target; no pool.
  - *api.encedo.com:* all of it — the init's check-in and every
    cloud-contacting test, the `disruptive` ones included.
  - *REQ-TEST-007:* option (b) — a new class: live init / wipe tests are
    allowed only against a disposable module the run itself created (a
    parsed loopback host plus an explicit opt-in variable); attended-only
    stays for hosted and physical modules.
  - *Trigger:* `workflow_dispatch` and release-candidate / release tags;
    ordinary pushes stay `unit` only.
  - Before the question, the local replay of the prototype job ran on
    development d40cb3d (2026-11-28/29, a fresh local module per policy):
    policy 0x0 integration 29 / 29 + disruptive 4 / 4, policy 0x7 29 / 29 +
    4 / 4, about 12.5 min per policy job, no passphrase in the ctest logs.
  - Next: the §6.2 impact analysis of the REQ / ARCHITECTURE changes these
    decisions need, the user's approval of it, then this step's detail.

*Size:* ? (decided with the detail).

**Definition of done**
- [ ] Detailed Definition of done written and approved by the user after
      STEP-M14-280 (this placeholder's Goal / Notes / `implements` replaced in
      `todo/` before the step starts).
