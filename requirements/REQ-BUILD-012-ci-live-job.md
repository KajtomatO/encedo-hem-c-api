---
id: REQ-BUILD-012
title: The live CI job — a fresh hem-playground module per job, integration / disruptive / disposable labels, on dispatch and v* tags
status: needs-reverify
priority: must
revision: 8   # 2026-12-13 (STEP-M14-320, record only): the §6.2 report of rev 7 approved by the user ('Approve'); the rev-7 dispatch criterion ticked — ci.yml dispatch 49101753917 on 28c5c1f, both live legs green at c740331 (30/30, 4/4, 2/2, none skipped, no passphrase in the logs); status kept (needs-reverify until STEP-M14-320 is done). Rev 7: 2026-12-13 (STEP-M14-320, §6.2 — the user's instruction of 2026-12-13 'hem-playground -> pin current origin/main commit'; the impact report in the step's notes, presented to the user in chat on 2026-12-13 for approval): the pin moves from f475f49 to c740331 (hem-playground's main and the hosted module's commit of 2026-12-13; server/ unchanged but pg.css, the Manager and its SDK moved) — 'The module' bullet, the base-image clause and the final-release sentence; the source line; three rev-7 criteria (the local replay at the pin — ticked; a pre-tag dispatch and the v2.0.0 tag push at the pin — open, STEP-M14-320); implemented → needs-reverify until STEP-M14-320 is done. Rev 6: 2026-12-05 (STEP-M14-300, record only): the v2.0.0-rc1 criterion ticked — ci.yml tag run 47450597333 on 3d4d281, both live legs green on all three labels beside release run 47450597009; the floating base images recorded (node:24-alpine digest and Alpine openssl changed since STEP-M14-290); every criterion ticked, status kept implemented: the statement's playground pin is fixed at STEP-M14-320. Rev 5: 2026-11-30 (STEP-M14-290 done): approved → implemented — every criterion but the v2.0.0-rc1 one ticked: push run 46328045560 (live skipped, every unit leg green) and dispatch 46328263578 (both live legs green on all three labels, 4 min 59 s / 4 min 54 s, the leak check clean, the artifacts the ctest logs only); the rc1 criterion is STEP-M14-300's (already in its implements and DoD). Rev 4: 2026-11-29 (the user's decision on the review of the rev-3 implementation, 'ANY_FIRMWARE wins'): EHEM_TEST_ANY_FIRMWARE=1 switches the whole firmware gate off, the -sim check of a set EHEM_TEST_KDF_ITERS included (REQ-TEST-008 unchanged) — the 'KDF count' bullet and the rev-3 criterion say so; status kept (approved). Rev 3: 2026-11-29 (§6.2, approved by the user 2026-11-29: "Approve as written"): the job runs at a reduced client-side PBKDF2 count — the statement, the new 'KDF count' bullet, criteria 1 and 2, a new criterion; meaning change; status kept (approved until STEP-M14-290 is done). Rev 2: 2026-11-29 (STEP-M14-290, record only): the locally provable criteria ticked with dated evidence (the offline ci.yml check, the init helper, the local replay of the committed job, tests/README) and the replay of record re-run after STEP-M14-288 / 289 / 287 changed code (last: tree identity c07c2def…a174f); the push / dispatch / rc1 criteria open; no meaning change, status kept (approved until STEP-M14-290 is done). Rev 1: 2026-11-29: created and approved with the §6.2 impact report of the STEP-M14-290 decisions (user, 'OK').
source: user decisions 2026-11-29 (STEP-M14-290 questions: decision 1 — "a self-hosted hem-playground module per CI job (Linux, gcc/wolfSSL; matrix policy 0x0 / 0x7; an in-job init with a loopback guard; Windows stays unit only). The hosted module stays the developers' target; no pool"; decision 2 — api.encedo.com: "ALL of it — the init's check-in and every cloud-contacting test, the disruptive ones included"; decision 4 — trigger: workflow_dispatch and release-candidate / release tags (v*), ordinary pushes stay unit only); §6.2 impact report approved by the user 2026-11-29 ('OK') — "NEW REQ-BUILD-012 (approved)", its text as this statement; ARCHITECTURE.md §1, §9 and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment (2026-11-27: hem-playground f475f49 in Docker Compose, Caddy on 127.0.0.1:80/443, the module `test.localhost` unseeded with the RTC unset, Caddy's local CA, the self-signed attestation pair, the check-in before `auth/init`) and the lead's prototype `playground-experiment.yml` with its local replay (development d40cb3d, 2026-11-28/29: policy 0x0 integration 29 / 29 + disruptive 4 / 4, policy 0x7 29 / 29 + 4 / 4, about 12.5 min per policy job, no passphrase in the ctest logs; scratch, input to STEP-M14-290); .github/workflows/ci.yml (on: push without filters — tag pushes included —, pull_request, workflow_dispatch; workflow-level `concurrency` group `ci-${{ github.ref }}` with cancel-in-progress) and .github/workflows/release.yml (on: push to main and `v*` tags, workflow_dispatch) as of 2026-11-29; the lead's measurement of the live suite's time on local modules (2026-11-29, scratchpad perf/: of a 667 s integration leg ~270 s request pacing, 196 s the client's PBKDF2 — 600 000 rounds, ~0.56 s × 348 sign-ins — and 184 s the module's 500 ms sign-in delay) and the user's decisions on it: 'Pace 0 before the dispatch (Recommended)' and, asked whether the job's own module may use a low client-side KDF count, 'Now, before the dispatch', then the §6.2 report 'Approve as written (Recommended)' (2026-11-29); src/proto_auth.c:86-97 (the hidden seam ehem_auth_test_set_kdf_iters; init :1767-1769 and login :778-780 derive with the same count); the user's answers 2026-11-29 on the review of the rev-3 implementation: REQ-TEST-008's override vs the -sim check — 'ANY_FIRMWARE wins'; ./dev passing EHEM_TEST_KDF_ITERS through — 'No need to add README warning' (no ./dev guard); the 13 live targets moved from the shared to the static SDK — 'Accept, all static (Recommended)'; the user's decision of 2026-12-13 on the 2.0.0 pin (STEP-M14-320): 'hem-playground -> pin current origin/main commit' — c740331faca2835cb5ce883f5ea39add7b1c1330 that day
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
secret) and a reduced client-side PBKDF2 count, and running the
`integration`, then the `disruptive`, then the `disposable` labels against
it, uploading only the ctest logs after checking that they carry no
passphrase.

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
  (c740331faca2835cb5ce883f5ea39add7b1c1330 since rev 7 — the 2.0.0 pin,
  hem-playground's `main` and the hosted module's commit of 2026-12-13;
  before it f475f49f0d85c915977a7e0544720f994b75ea17, the hosted module's
  commit of 2026-11-26) without persisted credentials, its
  `manager` submodule over HTTPS; the job stops unless the resolved Compose
  model publishes ports on `127.0.0.1` only — Caddy's, no other service's,
  no host networking; `.env` generated in the job (random
  `SESSION_SECRET` and `PG_DATA_KEY`, a self-signed P-256 attestation pair
  as `PG_ATT_KEY` / `PG_ATT_CERT` — without it `test_config_live` fails);
  `EHEM_TEST_URL=https://test.localhost`, `EHEM_TEST_CACERT` = Caddy's
  local root taken from the container; torn down (`docker compose down -v`)
  and the generated files removed in an `always()` step. The commit pins
  the playground's code only: its base images (`node:24-alpine`,
  `redis:7.4-alpine`, `caddy:2.10-alpine` at f475f49 and c740331) and the Alpine
  `openssl` package float, so the job writes the resolved image digests and
  the `openssl` package version to the job summary next to the commit.
  Before the final release the virtual HEM is tied to a specific
  hem-playground commit or tag (user note 2026-11-29): the release gate
  STEP-M14-320 fixes the pin — c740331, the user's decision of
  2026-12-13 — and records it, with the digests, in the release records
  (docs/RELEASING.md, "The virtual HEM pin"); a branch ref is never used.
- **The init:** the passphrase is generated in the job into a 0600 file
  under `$RUNNER_TEMP` and masked; the committed init helper (REQ-TEST-010
  guard, `EHEM_TEST_DISPOSABLE=1`) checks in (the fresh module has no RTC;
  `auth/init` answers 403 until a check-in, relayed by the SDK to
  `api.encedo.com`), initialises the module with the leg's policy and a
  master mnemonic it generates and discards, waits for the disk format and
  reads the policy back; it refuses a module that is already initialised.
- **The KDF count** (rev 3; user decision 2026-11-29): the job sets
  `EHEM_TEST_KDF_ITERS: '1000'` for every step (the job's `env`). The
  SDK's own live-test harness (`tests/support/integration_env.h`, its KDF
  hook compiled only where the SDK's test targets define the guard macro —
  encedo-hem-tool's suites, which include the header, are unchanged) and
  the init helper pass it to the hidden seam
  `ehem_auth_test_set_kdf_iters`, so the module is initialised, and every
  sign-in derives, with PBKDF2-HMAC-SHA256 at that count instead of
  REQ-AUTH-001's 600 000: the module stores only the derived X25519 public
  key, so init and sign-ins agree as long as they use the same count. A
  value that is not a positive decimal integer fails the test or the helper
  before any request (exit 1); when the variable is set, the firmware gate
  also requires a firmware ending in `-sim` and exits 1 before any sign-in
  otherwise, so a physical device does not receive a run of wrong-key
  sign-ins by accident — unless `EHEM_TEST_ANY_FIRMWARE=1` switches the
  whole gate off, this check included (rev 4: REQ-TEST-008 as it stands,
  the user's decision 2026-11-29). `./dev`, the unit legs and release.yml never set it. The
  600 000-round derivation stays proven by test_auth.c's fixture test
  (REQ-AUTH-001), by `./dev` runs on the hosted module and by the physical
  run (STEP-M14-310); test_auth_live's independent derivation uses the
  harness count. It removes the client's ~0.56 s per sign-in, about 350
  sign-ins per leg (measured 2026-11-29).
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
- [x] The offline check of ci.yml (REQ-BUILD-002; STEP-M14-290) asserts the
      job's shape: the `if:` above; a Linux `runs-on` (the image the step
      chose); the policy
      matrix `0x0` / `0x7`; the hem-playground `ref` a 40-hex commit; the
      `ctest -L integration`, `-L disruptive`, `-L disposable` steps in that
      order; `EHEM_ALLOW_DISRUPTIVE` only on the disruptive step and
      `EHEM_TEST_DISPOSABLE` only on the init and disposable steps;
      `EHEM_TEST_KDF_ITERS` (rev 3) in the live job's `env` only, a
      positive integer, in no other job of ci.yml and nowhere in
      release.yml;
      `permissions: contents: read`; no `secrets.` in the job; the upload
      paths the ctest logs only; the concurrency setting the step chose,
      under which no push or pull request cancels a dispatched run. —
      2026-11-29 (STEP-M14-290): tests/unit/check_ci_workflow.cmake (CTest
      `ci_workflow`, label `unit`, plain CMake text rules after comment
      removal) asserts each of these — the `if:` exactly as above,
      `runs-on: ubuntu-latest` (the user's choice 2026-11-29), `policy:
      ['0x0', '0x7']` as the only line of the one `strategy.matrix` block
      (no `include:`, `exclude:` or other key, no matrix expression), one
      hem-playground checkout with a 40-hex `ref` and
      `persist-credentials: false`, the init helper before the first ctest,
      the three calls in order with one label each, each of their steps
      failing when its ctest log shows a skipped test, the two variables
      only on their steps, `permissions` exactly `contents: read`, no
      `secrets` context (the word in any form or case: `secrets.X`,
      `secrets['X']`, `toJSON(secrets)`), every upload path exactly
      `${{ runner.temp }}/ctest-*.log` behind a leak-check step (`id:
      leak`), the workflow-level group containing `github.event_name`
      (`ci-${{ github.event_name }}-${{ github.ref }}`: a push or pull
      request supersedes only its own event's runs) — plus no `if:` starting
      with a bare `!` in ci.yml or release.yml. Green on every local leg;
      30 negative copies fail with their messages (the six of the step's
      Notes 6 among them; the review found that the first version let a
      matrix `include:` / `exclude:` and `secrets['X']` pass — fixed, with
      copies for them, `toJSON(secrets)`, `SECRETS.X`, a matrix expression
      and a ctest step without the skip check) and three copies pass (the
      `-L integration` commented out, full-line and trailing; the word in a
      comment; a `max-parallel` beside the matrix)
      (step-m14-290/ci_check/negatives.py, negatives2.log). Rev 3,
      2026-11-29: the check also asserts `EHEM_TEST_KDF_ITERS` as one entry
      of the live job's own `env:` block with a count of 1..4294967295
      (quoted or not; the final ci.yml: '1000'), and nowhere else — not in a
      step, another job, the workflow-level `env` or release.yml; the job
      must set it. 53 copies as meant (ci_check/negatives3.py, a copy of
      negatives.py with the current anchors; negatives3.log): the 33 above
      and 16 new failing ones — on a linux step, a Windows step, the
      workflow env, moved onto a live step, inside a live `run:` line, the
      values `0`, `x`, 4294967296, `-1`, `'10 '`, `${{ vars.KDF }}`, removed,
      twice, under another job-level key, in a release.yml copy — each with
      its message; 4 new passing ones (unquoted, double-quoted with a
      comment, 4294967295, the name in a comment). After the review of the
      rev-3 diff (2026-11-29): the check also reads the key orders YAML
      allows — it took a line's regex groups after the step flush had reset
      them, so the live job's `env:` after its `steps:` was refused and a
      job or top-level key after `live` was named '' (fixed); 60 copies as
      meant (ci_check/negatives4.py, a copy of negatives3.py; negatives4.log):
      the 53 above and 7 new — the live `env:` after its steps passes, with
      `'0'` or without the KDF entry fails with the KDF message, a job
      `extra` after `live` with the KDF env or a `-L integration` call fails
      naming job 'extra', a top-level `env:` after `jobs:` fails naming
      'env', a unit-only job after `live` passes (on the pre-fix rule 5 of
      the 7 misread).
- [x] The init helper (STEP-M14-290) is built with the tests (not a
      CTest), is guarded as REQ-TEST-010 requires (verified there), and on
      a fresh local
      module checks in, initialises with the given policy (and, rev 3, the
      `EHEM_TEST_KDF_ITERS` count), waits for the format and reads the
      policy back (exit 0); on an initialised module it
      exits non-zero without an init; no passphrase or mnemonic in its
      output; ASan / LSan clean on its success and refusal paths (scratch
      logs in the step evidence). — 2026-11-29 (STEP-M14-290):
      `playground_init` (tests/disposable/playground_init.c, target of
      tests/disposable/CMakeLists.txt, not in `ctest -N`). On fresh local
      hem-playground modules (f475f49, 127.0.0.1:443): the replays' init
      step for policy 0x0 and 0x7 (fwv `v1.3.1-sim` → "fresh module; RTC
      unset" → check-in OK ~1 s → `ehem_device_init` OK ~1 s → format done
      ~4 s → "policy=0x… read back - done", exit 0, ~7 s); the ASan build
      (10:04Z, policy 0x7): exit 0 with the same lines, then again on the
      now-initialised module → exit 1 "not a fresh module: it is already
      initialised - nothing done" (no init), and after the disposable label
      exit 1 again; usage (no argument, `--policy` alone, `0x8`, `-1`,
      `0x7x`, an extra argument) and every guard refusal → exit 2, a failed
      version read → exit 1; no sanitizer report on any path
      (step-m14-290/asan-live/, stub/asan_refusals.sh). Its output names the
      firmware, the steps and the policy only; the passphrase file's value
      is in none of the logs (fixed-string search). Rev 3, 2026-11-29: with
      the job's `EHEM_TEST_KDF_ITERS: '1000'` the helper applies the count
      after its guard ('[kdf-count] EHEM_TEST_KDF_ITERS=1000: init and
      sign-ins derive with 1000 PBKDF2 rounds …'), initialises and reads the
      policy back at it (exit 0, ~5 s, both legs of the rev-3 replay below);
      a malformed value → exit 1 with no request (stub runs, STEP-M14-290
      evidence).
- [x] Local replay of the committed job on the dev host (STEP-M14-290):
      a fresh module per policy, both legs — `integration`, `disruptive`
      and `disposable` all green, the leak check clean; per-label results
      and timings recorded. — 2026-11-29 (STEP-M14-290): the scratch replay
      step-m14-290/replay/replay290.py executes `jobs.live` of the tree's
      ci.yml step by step (local substitutions: the two checkouts, the
      upload as a copy, the dependency install skipped, docker through
      `sg docker`, COMPOSE_PROJECT_NAME pg-ci-290; every EHEM_* / VIRTUAL_*
      and proxy variable cleared first), under the pg-local lock,
      10:06:40-10:33:03Z: policy 0x0 green in 794 s — init 7 s,
      `integration` 29 / 29 (671 s), `disruptive` 4 / 4 (77 s),
      `disposable` 2 / 2 (25 s); policy 0x7 green in 789 s — 7 s, 29 / 29
      (667 s), 4 / 4 (75 s), 2 / 2 (25 s); the leak check "no passphrase in
      ctest-disposable.log / ctest-disruptive.log / ctest-integration.log"
      on both legs; the "artifact" the three ctest logs only; the summary
      the playground commit, the three image digests and `openssl-3.5.9-r1`;
      the module removed after each leg. (A first replay, 09:37-10:03Z,
      green too, 798 s / 790 s.) Re-run after the review fixes (the skip
      check in each label's step, the tightened check, the guard's no-proxy
      rule), the replay of record: 11:05:26-11:31:56Z, policy 0x0 green in
      798 s — init 8 s, 29 / 29 (670 s), 4 / 4 (75 s), 2 / 2 (25 s); policy
      0x7 green in 793 s — 7 s, 29 / 29 (670 s), 4 / 4 (76 s), 2 / 2
      (26 s); no skipped test, the same leak-check lines, artifact and
      summary. The replayed tree is identified by the sha256 of the sorted
      sha256sum lines of its 199 non-Markdown files, 0bb82db895aabd695a21b9185174ef9754f701bd9aa5472fce8dcb5e67572b3d
      (ci.yml sha256 69dbfaf6dce99e4ac261be61ad99cea809cd8d0cbb9b61755d755624baeb57aa);
      a commit with another digest needs the replay again
      (STEP-M14-290 evidence). Re-run 2026-11-29 13:00-13:27Z on the final
      tree after STEP-M14-288 / 289 changed code — identity
      94d2be737d5397f4e493c8ad99dbff6331d997733d99e92abad07e52797e2b15
      (ci.yml sha256
      aa01eb5d25dbaeaada816ac238d7f1e02afa74adf3210ce8671c97d365ce8a5e,
      the tree of the STEP-M14-289 fix commit; later commits change
      Markdown and scripts/trace/trace_cfg.py's prose only): policy 0x0
      green in 795 s — init 8 s, 29 / 29 (667 s), 4 / 4 (75 s), 2 / 2
      (25 s); 0x7 in 788 s — 7 s, 29 / 29 (666 s), 4 / 4 (75 s), 2 / 2
      (26 s); no skipped test, the leak check clean, the same digests.
      (At pace 0, the user's decision: 16:43Z, identity 4024030b…d1f6 —
      483 s / 473 s per leg; STEP-M14-290 evidence.) Re-run again 14:19-14:46Z after STEP-M14-287 (the wolfSSL shim's
      curve check, three unit tests) — the replay of record: identity
      c07c2defccca1121fc1f5e7c1f21f27c4c04414e58d86d571bda715d9efa174f
      (ci.yml unchanged), the tree of the STEP-M14-287 fix commit: 0x0 in
      791 s — 7 s, 29 / 29 (669 s), 4 / 4 (75 s), 2 / 2 (25 s); 0x7 in
      793 s — 7 s, 29 / 29 (671 s), 4 / 4 (76 s), 2 / 2 (25 s); no skipped
      test, the leak check clean. Rev 3, 2026-11-29 17:46:42-17:55:41Z,
      the replay of record at the KDF count: identity
      3db9ca124765f55f98917f5f8199980b19b979e7eab38a29e53f699774270e6d
      (200 non-Markdown files; ci.yml sha256
      92a9137073202be45479396e3eee20d767e289f1fc21892229b9462dfef8d8cc) —
      policy 0x0 green in 264 s (init 5 s, 29 / 29 208 s, 4 / 4 21 s,
      2 / 2 13 s), 0x7 in 275 s (5 s, 29 / 29 212 s, 4 / 4 21 s, 2 / 2
      13 s); no skipped test, the leak check clean (criterion below).
      Re-run 18:35:04-18:44:03Z after the review fixes of the rev-3 diff —
      the replay of record: identity
      05b7cb1009b9cf5ff7c1b9f4173745a2cad8541d976a9403f2e4627ac89a24a6
      (200 non-Markdown files; ci.yml sha256
      d9d7fcdbc983958479a55bbd46a7c53a6bdeca426cddab492a4b7de985369039) —
      policy 0x0 green in 274 s (init 5 s, 29 / 29 213 s, 4 / 4 21 s,
      2 / 2 13 s), 0x7 in 265 s (5 s, 29 / 29 209 s, 4 / 4 22 s, 2 / 2
      13 s); no skipped test, the leak check clean, the same digests.
- [x] Rev 3, the KDF count (STEP-M14-290): unit or stub tests show that a
      malformed `EHEM_TEST_KDF_ITERS` (empty, `0`, `-1`, `1e3`, `10x`, a
      value above 2^32 - 1) fails before any request, that with the
      variable set a firmware not ending in `-sim` exits 1 before any
      sign-in (a stub logs only the version read) — with
      `EHEM_TEST_ANY_FIRMWARE` unset; with it `=1` the gate sends nothing
      (rev 4, REQ-TEST-008) —, and that without the
      variable nothing changes (the 600 000 default); the local replay at
      `'1000'` green on both legs with the time per leg recorded; the
      SDK's test build of encedo-hem-tool's view of `integration_env.h`
      (the header without the guard macro) compiles unchanged. —
      2026-11-29 (STEP-M14-290): the unit test `test_kdf_env` (label
      `unit`, built with `EHEM_TEST_KDF_SEAM`; green on `./dev ci` gcc /
      clang, `--openssl`, ASan, linked on the four MinGW legs) — unset →
      600 000; `1000`, `1`, `600000`, `4294967295`, `0010` valid; `""`,
      `0`, `00`, `-1`, `+5`, `1e3`, `10x`, `' 10'`, `'10 '`, `1 0`, a tab,
      a newline, `0x10`, `1.5`, `1,000`, 4294967296, 4294967300, a 20-digit
      and 2^64 + 1 malformed. Logging stubs on 127.0.0.1
      (step-m14-290/rev3/stub/run_stubs3.sh, Release and ASan builds):
      `''`, `0`, `-1`, `1e3`, `10x`, `4294967296`, `' 10'`, `+5` →
      test_system_live, test_auth_live, test_storage_live, both disposable
      tests and playground_init exit 1 ('[kdf-count] … is not a count of
      1..4294967295 … - nothing sent'), 0 requests in all 48 runs; `1000`
      on a stub reporting 'Encedo nGINE FW v1.3.1' → the three live tests
      exit 1 ('[firmware-gate] EHEM_TEST_KDF_ITERS is set, but the target
      firmware … is not a -sim build …; nothing signed in') after exactly
      one `GET /api/system/version`, also with `EHEM_TEST_ANY_FIRMWARE=1`
      (the disposable tests skip 77 at their REQ-TEST-010 -sim read and
      playground_init exits 2 at its own, one version GET each — no
      sign-in either); unset → no '[kdf-count]' line, the seam never
      called, the gate passes a 1.3.1 target as before; `1000` on a -sim
      stub → the gate passes. The tool's view: a TU including only
      `integration_env.h`, compiled with `-Iinclude -Itests/support` and no
      `src/` (gcc, clang, MinGW; `-std=c99 -Wall -Wextra -Wpedantic
      -Werror`), clean; built against the shared SDK with HEAD's header and
      with the new one, the same exit, stderr and requests on the stubs
      for the variable `x` / `1000` / unset / with `EHEM_TEST_ANY_FIRMWARE=1`
      (it is ignored there). The local replay at `'1000'`
      (step-m14-290/rev3/replay, under the pg-local lock, identity
      3db9ca12…270e6d): policy 0x0 green in 264 s, 0x7 in 275 s (at pace
      0 and 600 000 rounds: 483 s / 473 s), every label green, no skip,
      the leak check clean (STEP-M14-290 evidence.tests). Re-proven
      2026-11-29 after the review fixes of the rev-3 diff (STEP-M14-290
      evidence, step-m14-290/rev3-fix/): the public-API live targets link
      the static SDK target itself (no `src/` on their include path) and
      the harness declares the seam itself, with test_kdf_env.c checking
      that its prototype is the SDK's; the same stub results (48 malformed
      runs exit 1 with 0 requests; `1000` + a non-`-sim` firmware exit 1
      after one version read, also with `EHEM_TEST_ANY_FIRMWARE=1`; unset
      unchanged); the tool's view compiles without `src/` (now with the
      macro as well) and behaves byte for byte as HEAD's header; the replay
      of record at `'1000'`, identity 05b7cb10…24a6: 0x0 green in 274 s,
      0x7 in 265 s.
      Rev 4 (2026-11-29, the user's decision 'ANY_FIRMWARE wins'; the
      ANY_FIRMWARE result above is superseded): re-proven on the tree
      d8ef25af59f7db189d3155844ec69eebf41ce66f94db2d8ef046e7d6c377f2fe
      (STEP-M14-290 evidence, scratchpad step-m14-290/rev4/) — the stubs:
      malformed values exit 1 with 0 requests; `1000` + a non-`-sim`
      firmware exit 1 after the version read only; `1000` +
      `EHEM_TEST_ANY_FIRMWARE=1`: the gate prints REQ-TEST-008's note and
      sends nothing; unset unchanged; the tool's view identical to HEAD in
      all six cases; the matrix, GCC 16, the release script, the MinGW
      builds green; the replay at `'1000'`: 262 s / 262 s per leg, every
      label green, no skip, the leak check clean.
- [x] A push of the branch carrying the job (STEP-M14-290): the `live` job
      is shown skipped, every `unit` leg green (run id). — 2026-11-30: CI
      run 46328045560, the user's push of `ci-live` at 7676cc6 (the rev-3 /
      rev-4 tree; its non-Markdown identity d8ef25af…f2fe is the replay of
      record's): `live` skipped; all ten `unit` legs green — six Linux
      (ubuntu-latest, gcc 15.2.0 / clang, 53-54 tests each) and four Windows
      MSYS2 (52-53 each), `test_kdf_env`, `test_disposable_guard` and
      `ci_workflow` Passed on every leg. (Earlier pushes 46268968538 and
      46277243834 predate rev 3: history.)
- [x] The dispatched run (STEP-M14-290 — the lead commits on a branch, the
      user pushes it and dispatches ci.yml on it): both `live` legs green on
      all three labels; per leg the job time, the per-label results, the
      leak-check line, the playground commit with the resolved image
      digests and the `openssl` package version recorded; each artifact
      holds the ctest logs only (run id). This run is the CI evidence
      STEP-M14-300 cites. — 2026-11-30: CI run 46328263578, the user's
      dispatch of `ci-live` at 7676cc6 (`EHEM_TEST_PACE_MS` '0',
      `EHEM_TEST_KDF_ITERS` '1000'), every job green: policy 0x0 (job
      141551949801) 4 min 59 s — integration 29/29 in 208.18 s, disruptive
      4/4 in 23.27 s, disposable 2/2 in 14.24 s; policy 0x7 (job
      141551950086) 4 min 54 s — 29/29 in 208.52 s, 4/4 in 23.75 s, 2/2 in
      14.48 s; none skipped. Leak check on both legs: "no passphrase in"
      ctest-integration.log (66 lines), ctest-disruptive.log (16) and
      ctest-disposable.log (92). hem-playground
      f475f49f0d85c915977a7e0544720f994b75ea17, redis@sha256:7f7d30b7…7fbe,
      caddy@sha256:4c6e91c6…530d, app base node:24-alpine@sha256:116b800c…85f5,
      openssl-3.5.9-r1; fwv `Encedo nGINE FW v1.3.1-sim`, the fresh module
      `inited: False rtc: unset`. Artifacts ctest-logs-policy-0x0 and -0x7
      (2977 / 2991 bytes, expire 2026-12-07), downloaded and listed: each
      exactly ctest-integration.log, ctest-disruptive.log and
      ctest-disposable.log. The first dispatch, 46277961234 (7a3cf34, pace
      150, 600 000 rounds: 13 min 07 s / 14 min 12 s), is history.
- [x] The `v2.0.0-rc1` tag push runs both `live` legs green next to the
      release run (STEP-M14-300; ci.yml and release.yml run ids).
      — 2026-12-05 (STEP-M14-300): the user's annotated `v2.0.0-rc1` on
      3d4d281 (development; its non-Markdown tree is dfb48a7's), pushed
      2026-12-04 23:56Z: ci.yml run 47450597333 — every unit leg green and
      both `live` legs green, policy 0x0 23:56:08-00:01:09Z and 0x7
      23:56:08-00:02:01Z: integration 29/29, disruptive 5/5 (test_reboot_live
      included, REQ-SYS-005), disposable 2/2, none skipped, 'no passphrase
      in' each of the three ctest logs; artifacts ctest-logs-policy-0x0
      (3016 B) and -0x7 (3021 B), expiring 2026-12-12 — beside release.yml
      run 47450597009 (both platforms and the publishing job green →
      pre-release 469867834, REQ-BUILD-010). The module: hem-playground
      f475f49 (the pin), fwv `Encedo nGINE FW v1.3.1-sim`, `inited: False
      rtc: unset` before the job's init; redis@sha256:7f7d30b7…7fbe and
      caddy@sha256:4c6e91c6…530d as at STEP-M14-290, but the app's base
      node:24-alpine@sha256:c20202e3…8a54 (was 116b800c…85f5) and Alpine's
      openssl-3.5.10-r0 (was 3.5.9-r1): the base images float, as this
      REQ's statement says — STEP-M14-320 fixes the pin. The user's
      dispatch 47449524044 on dfb48a7 just before (both live legs green,
      the same counts) was the pre-tag check.
- [x] tests/README.md documents the job: triggers, how to dispatch (Actions
      → CI → Run workflow, or `gh workflow run ci.yml --ref <branch>`), what
      it contacts, what it uploads, how to replay it locally
      (STEP-M14-290). — 2026-11-29: tests/README.md "Live tests in CI"
      (when, what, what it contacts — github.com, Docker Hub, the Alpine
      mirror, the Ubuntu archive, api.encedo.com —, what it records, what it
      uploads and the leak check, the timeouts, Windows, the `ci_workflow`
      check, "Replay it locally") and "Live-test timeouts".
- [x] Rev 7, the 2.0.0 pin (STEP-M14-320): ci.yml's hem-playground checkout
      names c740331faca2835cb5ce883f5ea39add7b1c1330, the `ci_workflow`
      check passes, and a local replay of the job at that commit is green
      on both policies and all three labels. — 2026-12-13: the commit is
      hem-playground's `main` (`git ls-remote`, `v1.0.1-22-gc740331`,
      2026-12-13); against f475f49 it changes the Manager submodule
      (171dde8 → 66ba2b7), the unused top-level `sdk` submodule, the
      Dockerfile and `deploy/deploy.sh` (an optional `MANAGER_COMMIT`
      build argument), `server/web/pg.css`, the README and the
      playground's own tests — `server/` (the simulator) unchanged but
      `pg.css`. The hosted module's pages show
      `v1.0.1 (c740331)` and its `fwv` `Encedo nGINE FW v1.3.1-sim` the
      same day. Replay 10:25:04-10:33:50Z on the dev host (a fresh clone,
      Compose project `ehem-replay`, `127.0.0.1:443`, the job's own steps
      — `.env`, the loopback check, build, `playground_init`, the three
      labels, the leak check, `down -v`; the SDK at 5c2a84d, gcc and
      wolfSSL, `EHEM_TEST_PACE_MS=0`, `EHEM_TEST_KDF_ITERS=1000`, one
      attempt per test; no container, volume or image of the project
      left afterwards): policy 0x0 — `integration` 30/30 (222 s),
      `disruptive` 4/4 (16 s), `disposable` 2/2 (13 s); policy 0x7 — the
      same counts and times; none skipped, no passphrase in any log; the
      fresh module `fwv` `Encedo nGINE FW v1.3.1-sim`, `inited: False
      rtc: unset`. Images: `node:24-alpine@sha256:0b019592…77c4`,
      `redis@sha256:7f7d30b7…7fbe`, `caddy@sha256:4c6e91c6…530d` (redis
      and caddy the local tags, not pulled), Alpine `openssl-3.5.10-r0`.
- [x] Rev 7: a dispatch of ci.yml at the pin on the commit to be released
      (after the user's push, before `v2.0.0` is tagged — docs/RELEASING.md
      "Final release") runs both `live` legs green, all three labels, none
      skipped; run id (STEP-M14-320). — 2026-12-13: the user's dispatch
      49101753917 on development at 28c5c1f (11:05:09-11:10:28Z; the
      `development` → `main` merge 36f5db9 carries the same tree): every
      unit leg green; `live` policy 0x0 (job 151041265976) and 0x7 (job
      151041265944) green — integration 30/30, disruptive 4/4, disposable
      2/2, none skipped; "no passphrase in" each ctest log (68 / 16 / 92
      lines). The job summary: hem-playground
      c740331faca2835cb5ce883f5ea39add7b1c1330, fwv `Encedo nGINE FW
      v1.3.1-sim`, `inited: False rtc: unset`;
      node:24-alpine@sha256:0b019592…77c4, redis@sha256:7f7d30b7…7fbe,
      caddy@sha256:4c6e91c6…530d, openssl-3.5.10-r0 — the local replay's
      images.
- [ ] Rev 7: the `v2.0.0` tag push runs both `live` legs green at the pin,
      all three labels, none skipped; the run id, and the image digests and
      `openssl` version from its job summary, recorded here and in
      docs/RELEASING.md (STEP-M14-320).
