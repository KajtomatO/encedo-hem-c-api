---
id: STEP-M14-280
title: "hem-playground self-hosted experiment — a fresh module per run on the dev host, then in one throwaway GitHub Actions job; findings (time, .env, seeding, clock, TLS, suite results) decide STEP-M14-290"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-010"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** it is known, from measurements, whether
[hem-playground](https://github.com/encedo/hem-playground) can run a fresh
virtual HEM inside one test job — first on the dev host, then in a single
experimental GitHub Actions job — and what that costs: build / start time,
the `.env` and secrets it needs, whether the module comes seeded
(initialised) or needs `ehem_device_init`, where its clock comes from, its
TLS certificate model, and how the SDK's live suite fares against it compared
with the hosted virtual HEM. The findings and a recommendation (self-hosted
module per job, a pool of hosted modules, or both) go to the user, and
STEP-M14-290 is then written from them (ARCHITECTURE §11 M14 phase 6, "an
experiment first, before the release candidate").

**Notes:** chore — `implements: []`: an experiment that produces findings,
no SDK behaviour; the CI-usage REQ revisions (REQ-TEST-002, REQ-BUILD-002,
possibly REQ-TEST-007) come with STEP-M14-290 after the user decides.

*Preconditions* — docker is installed on the dev host, but the account is
not in the `docker` group (`id -nG`: no docker): ask the user to add it (or
to run the compose commands with sudo) before anything else. hem-playground is
not cloned locally; clone it outside this repository into its own directory
(e.g. `~/repo/hem-playground`), record the commit (the hosted module ran
f475f49 on 2026-11-26, ARCHITECTURE §11 M14), and read its README, compose
file and `.env` template before running anything (a downloaded tree is
untrusted until read).

*On the dev host* —
1. Bring a module up; measure the cold build, a warm start and the image
   sizes.
2. `GET /api/system/version`: the `fwv` passes the live firmware gate
   (STEP-M14-010).
3. Record: the TLS certificate (self-signed → `EHEM_TEST_INSECURE=1` or
   `EHEM_TEST_CACERT`); seeded or not — if the module needs
   `ehem_device_init`, that is an init run, attended-only under REQ-TEST-007:
   do it only with the user's go-ahead and note what an automated init would
   need; the policy it carries (`ehem_system_config` `policy`) — a
   self-initialised module could carry `pubkey_in_list` / `pubkey_in_search`
   and test the policy-on branches STEP-M14-240 leaves open; the clock (does
   the module reach api.encedo.com for its check-in, or take its RTC from the
   first login `iat` with `trusted_ts` off, OAS 741-747; with `trusted_ts` on
   the challenge GET is 403 until the RTC is set, OAS 643-646).
4. `EHEM_TEST_REPEAT=1 ./dev test it` with `EHEM_TEST_URL` /
   `EHEM_TEST_PASSPHRASE` pointing at the local module (not `--virtual`, which
   maps the hosted one); compare every result with the hosted virtual HEM at
   the same commit; differences go into `docs/FW-1.3.1-DIFFERENCES.md` (a
   "local hem-playground" note per row).
5. If the user allows: a wipe and a re-init of the disposable module, to see
   whether init / wipe could become automatable there (the REQ-TEST-007
   question for STEP-M14-290).
A throwaway driver script lives in the scratchpad; a `./dev playground
up|down` command (REQ-BUILD-004) is STEP-M14-290's decision.

*In CI* — one `workflow_dispatch`-only workflow on a throwaway branch (e.g.
`playground-experiment`), never merged: build or pull hem-playground, start a
module, build the SDK, run the live suite against it, upload only the ctest
log (no wire logs, no config bodies, no passphrase). Claude commits it on that
branch; the user pushes and dispatches it (D27). Record the job time, the
cache behaviour, the secrets it needed, failure modes, and what a fork pull
request could not run (no secrets).

*What the findings answer* — the list STEP-M14-290 needs: pool versus
self-hosted per job; concurrency and locking (a fresh module per job needs
none; a shared module needs `RESOURCE_LOCK`, a cross-process lock,
run-namespaced labels); secrets; the label set CI may run (integration only,
or disruptive too on a disposable module); test_notify_session_live and its
api.encedo.com contact; the per-test timeouts; whether Windows legs run live
tests (expected: no).

*Size:* M.

**Definition of done**
- [ ] The user has made docker usable for the dev account (or runs the compose
      commands); hem-playground cloned outside this repository at a recorded
      commit, its compose / `.env` / seeding read and summarised.
- [ ] A local module up: cold build, warm start and image size measured; the
      firmware gate passes; TLS model, seeding, policy and clock source
      recorded.
- [ ] `EHEM_TEST_REPEAT=1` live suite run against the local module; the
      per-test comparison with the hosted virtual HEM recorded; differences in
      `docs/FW-1.3.1-DIFFERENCES.md`.
- [ ] The CI prototype dispatched once by the user on the throwaway branch;
      job time, caching, secrets and failure modes recorded; the branch not
      merged and `.github/workflows/ci.yml` on `development` unchanged.
- [ ] Findings and a recommendation written in this step's evidence and the
      ARCHITECTURE §11 M14 phase-6 record, with the proposed scope of
      STEP-M14-290 and the REQ-TEST-002 / REQ-BUILD-002 (and, if relevant,
      REQ-TEST-007) revision proposals — presented to the user; stop.
- [ ] No REQ edited by this step; TRACE regenerated (the step listed as done).
