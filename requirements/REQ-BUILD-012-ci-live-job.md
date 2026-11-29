---
id: REQ-BUILD-012
title: The live CI job — a fresh hem-playground module per job, integration / disruptive / disposable labels, on dispatch and v* tags
status: approved
priority: must
revision: 1   # 2026-11-29: created and approved with the §6.2 impact report of the STEP-M14-290 decisions (user, 'OK').
source: user decisions 2026-11-29 (STEP-M14-290 questions: decision 1 — "a self-hosted hem-playground module per CI job (Linux, gcc/wolfSSL; matrix policy 0x0 / 0x7; an in-job init with a loopback guard; Windows stays unit only). The hosted module stays the developers' target; no pool"; decision 2 — api.encedo.com: "ALL of it — the init's check-in and every cloud-contacting test, the disruptive ones included"; decision 4 — trigger: workflow_dispatch and release-candidate / release tags (v*), ordinary pushes stay unit only); §6.2 impact report approved by the user 2026-11-29 ('OK') — "NEW REQ-BUILD-012 (approved)", its text as this statement; ARCHITECTURE.md §1, §9 and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment (2026-11-27: hem-playground f475f49 in Docker Compose, Caddy on 127.0.0.1:80/443, the module `test.localhost` unseeded with the RTC unset, Caddy's local CA, the self-signed attestation pair, the check-in before `auth/init`) and the lead's prototype `playground-experiment.yml` with its local replay (development d40cb3d, 2026-11-28/29: policy 0x0 integration 29 / 29 + disruptive 4 / 4, policy 0x7 29 / 29 + 4 / 4, about 12.5 min per policy job, no passphrase in the ctest logs; scratch, input to STEP-M14-290); .github/workflows/ci.yml (on: push without filters — tag pushes included —, pull_request, workflow_dispatch; workflow-level `concurrency` group `ci-${{ github.ref }}` with cancel-in-progress) and .github/workflows/release.yml (on: push to main and `v*` tags, workflow_dispatch) as of 2026-11-29
depends_on: ["REQ-BUILD-002", "REQ-TEST-002", "REQ-TEST-007", "REQ-TEST-008", "REQ-TEST-010"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# The live CI job — a fresh hem-playground module per job, integration / disruptive / disposable labels, on dispatch and v* tags

On `workflow_dispatch` and on pushes of `v*` tags only, CI SHALL run a
live job on Linux (gcc, wolfSSL) once per device policy 0x0 and 0x7, each
leg starting a fresh hem-playground module at a pinned commit,
initialising it in the job with a generated passphrase (no repository
secret), and running the `integration`, then the `disruptive`, then the
`disposable` labels against it, uploading only the ctest logs after
checking that they carry no passphrase.

- **Placement:** a job `live` in `.github/workflows/ci.yml`, with
  `if: github.event_name == 'workflow_dispatch' || startsWith(github.ref,
  'refs/tags/v')` — every other push and every pull request shows it as
  skipped. ci.yml is on the default branch with `workflow_dispatch`, so
  Actions offers "Run workflow" for any branch (the file of the chosen
  branch is used), and its unfiltered `push:` already fires on tag pushes;
  a workflow of its own would have to reach `main` before it could be
  dispatched at all.
- **Concurrency:** a later push or pull request does not cancel a
  dispatched run of the same ref, while pushes and pull requests keep
  superseding their own earlier runs. ci.yml's workflow-level group
  (`ci-${{ github.ref }}`, cancel-in-progress) cancels whole runs, so a
  job-level `concurrency` cannot shield the live job; the mechanism is the
  implementing step's choice (STEP-M14-290 Notes 5).
- **The leg:** a Linux GitHub-hosted runner (the image is the implementing
  step's choice, recorded there), `strategy.matrix.policy: ['0x0',
  '0x7']`, `fail-fast: false`, a job timeout, `permissions: contents:
  read`, no `secrets.` reference.
- **The module:** hem-playground checked out at a full 40-hex commit
  (f475f49f0d85c915977a7e0544720f994b75ea17, the hosted module's commit of
  2026-11-26, until a step changes it) without persisted credentials, its
  `manager` submodule over HTTPS; the job stops unless the resolved Compose
  model publishes ports on `127.0.0.1` only — Caddy's, no other service's,
  no host networking; `.env` generated in the job (random
  `SESSION_SECRET` and `PG_DATA_KEY`, a self-signed P-256 attestation pair
  as `PG_ATT_KEY` / `PG_ATT_CERT` — without it `test_config_live` fails);
  `EHEM_TEST_URL=https://test.localhost`, `EHEM_TEST_CACERT` = Caddy's
  local root taken from the container; torn down (`docker compose down -v`)
  and the generated files removed in an `always()` step. The commit pins
  the playground's code only: its base images (`node:24-alpine`,
  `redis:7.4-alpine`, `caddy:2.10-alpine` at f475f49) and the Alpine
  `openssl` package float, so the job writes the resolved image digests and
  the `openssl` package version to the job summary next to the commit.
  Before the final release the virtual HEM is tied to a specific
  hem-playground commit or tag (user note 2026-11-29): the release gate
  STEP-M14-320 fixes the pin and records it, with the digests, in the
  release records; a branch ref is never used.
- **The init:** the passphrase is generated in the job into a 0600 file
  under `$RUNNER_TEMP` and masked; the committed init helper (REQ-TEST-010
  guard, `EHEM_TEST_DISPOSABLE=1`) checks in (the fresh module has no RTC;
  `auth/init` answers 403 until a check-in, relayed by the SDK to
  `api.encedo.com`), initialises the module with the leg's policy and a
  master mnemonic it generates and discards, waits for the disk format and
  reads the policy back; it refuses a module that is already initialised.
- **The labels**, in this order, each a step that runs even when the one
  before failed (`if: ${{ !cancelled() }}`), one attempt per test: `ctest -L
  integration`; `ctest -L disruptive` with `EHEM_ALLOW_DISRUPTIVE=1`;
  `ctest -L disposable` with `EHEM_TEST_DISPOSABLE=1` — last, because those
  tests wipe the module (each re-initialises it with the leg's policy). The
  per-test limit is the CTest `TIMEOUT` property of the live tests (300 s).
- **`api.encedo.com`** (decision 2): the init's check-in,
  `test_checkin_live`, `test_notify_session_live`, the disruptive
  `test_notify_register_live` (a broker registration left dangling per
  leg), the recovery check-in after `test_defrag_start_live`'s restart, and
  the check-in after each disposable wipe. Other outbound hosts: github.com,
  Docker Hub, the Alpine mirror, the Ubuntu archive.
- **Artifacts:** per leg the ctest logs only (no wire log, no config body,
  no `.env`), short retention; before the upload a step searches the logs
  for the passphrase (fixed-string match) and fails the job without
  uploading on a hit.
- **Windows:** no live leg — the playground is Linux containers.

**Rationale:** the release candidate of 2.0.0 must be proven green in CI as
well as locally (ARCHITECTURE §11 M14 phase 7), and the STEP-M14-280
experiment showed that a job can start its own virtual HEM in about a
second, initialise it without a human step and run the whole live suite
against it: no pool, no lock, no secret, both policy branches, and a module
nobody else uses, so init and wipe become testable (REQ-TEST-007 rev 3,
REQ-TEST-010). The user chose that shape, all cloud traffic, and a trigger
that keeps ordinary pushes cheap (decisions 1, 2, 4). goal.txt's rule that
potentially dangerous tests (flashing, rebooting) are never run
automatically protects a real device: the `disruptive` and `disposable`
labels run here only against
the job's own module, which the job creates and discards, and the job
starts only on a dispatch or a `v*` tag push, both deliberate acts.

**Acceptance criteria:**
- [ ] The offline check of ci.yml (REQ-BUILD-002; STEP-M14-290) asserts the
      job's shape: the `if:` above; a Linux `runs-on` (the image the step
      chose); the policy
      matrix `0x0` / `0x7`; the hem-playground `ref` a 40-hex commit; the
      `ctest -L integration`, `-L disruptive`, `-L disposable` steps in that
      order; `EHEM_ALLOW_DISRUPTIVE` only on the disruptive step and
      `EHEM_TEST_DISPOSABLE` only on the init and disposable steps;
      `permissions: contents: read`; no `secrets.` in the job; the upload
      paths the ctest logs only; the concurrency setting the step chose,
      under which no push or pull request cancels a dispatched run.
- [ ] The init helper (STEP-M14-290) is built with the tests (not a
      CTest), is guarded as REQ-TEST-010 requires (verified there), and on
      a fresh local
      module checks in, initialises with the given policy, waits for the
      format and reads the policy back (exit 0); on an initialised module it
      exits non-zero without an init; no passphrase or mnemonic in its
      output; ASan / LSan clean on its success and refusal paths (scratch
      logs in the step evidence).
- [ ] Local replay of the committed job on the dev host (STEP-M14-290):
      a fresh module per policy, both legs — `integration`, `disruptive`
      and `disposable` all green, the leak check clean; per-label results
      and timings recorded.
- [ ] A push of the branch carrying the job (STEP-M14-290): the `live` job
      is shown skipped, every `unit` leg green (run id).
- [ ] The dispatched run (STEP-M14-290 — the lead commits on a branch, the
      user pushes it and dispatches ci.yml on it): both `live` legs green on
      all three labels; per leg the job time, the per-label results, the
      leak-check line, the playground commit with the resolved image
      digests and the `openssl` package version recorded; each artifact
      holds the ctest logs only (run id). This run is the CI evidence
      STEP-M14-300 cites.
- [ ] The `v2.0.0-rc1` tag push runs both `live` legs green next to the
      release run (STEP-M14-300; ci.yml and release.yml run ids).
- [ ] tests/README.md documents the job: triggers, how to dispatch (Actions
      → CI → Run workflow, or `gh workflow run ci.yml --ref <branch>`), what
      it contacts, what it uploads, how to replay it locally
      (STEP-M14-290).
