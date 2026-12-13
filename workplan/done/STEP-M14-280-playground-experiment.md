---
id: STEP-M14-280
title: "hem-playground self-hosted experiment — a fresh module per run on the dev host, then in one throwaway GitHub Actions job; findings (time, .env, seeding, clock, TLS, suite results) decide STEP-M14-290"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-010"]
evidence:
  commits: ["8b576aa", "e102abd", "7056f70", "56f298e"]   # start; the experiment's findings, difference-log notes and the draft recommendation; the re-scope (the CI prototype moves to STEP-M14-290); the local replay's results; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, preconditions: docker usable through `sg docker -c \"docker ...\"` (user grant 2026-11-27; the account is in the docker group, compose v2.40.3). hem-playground cloned to ~/repo/hem-playground at f475f49f0d85c915977a7e0544720f994b75ea17 (= the hosted module's commit of 2026-11-26), submodules over HTTPS (the .gitmodules name SSH URLs; both repositories public): manager 171dde8 (2.0.4) with its nested sdk 612d14c, sdk 612d14c. Read before anything ran: README, compose.yaml, Dockerfile, .env.example, .gitmodules, .dockerignore, deploy/Caddyfile.local, docs/ARCHITECTURE.md, server/index.mjs, registry.mjs, lib/store.mjs, lib/mail.mjs, web/auth.mjs (OIDC), sim/index.mjs, http.mjs, device.mjs, system.mjs, auth.mjs, tls.mjs, attkey.mjs. Summary: one built image `hem-playground:latest` (node:24-alpine + `apk add openssl` 3.5 + server/ + the Manager's static files), redis:7.4-alpine (AOF on a volume; one hash per module), caddy:2.10-alpine (local CA, on-demand leaf per registered name, the module chosen by the TLS server name; ports 127.0.0.1:80/443 only in compose.yaml); downloads only from Docker Hub and the Alpine mirror; at run time the server contacts nothing (OIDC and SMTP only when configured - left unset, mail goes to the app log); the check-in and broker calls are made by the client (the SDK) to api.encedo.com; `SEED_HEM=test` seeds `test.localhost` approved and in its box. `.env`: required by compose; minimal = two random values (SESSION_SECRET, PG_DATA_KEY), no Encedo secret; PG_ATT_KEY / PG_ATT_CERT optional. Local untracked files only: .env (0600), .local/Caddyfile + compose.override.yaml (one extra loopback door https://localhost -> module test for the guarded attended driver; ports unchanged, 127.0.0.1 only). Nothing committed in the clone."
    - "2026-11-27, measurements on the dev host (step-m14-280/logs/cold.log, warm.log): cold (no image, no build cache) app build 5.8 s (node:24-alpine metadata 1.2 s, base 2.0 s, apk openssl 1.0 s, copies, ML-KEM self-check 0.3 s, export 0.7 s), pull of redis + caddy 2.6 s, `compose up -d` 0.9 s, the first 200 from GET /api/system/version 0.2 s later (19:06Z); warm start on fresh volumes (`down -v` + `up -d`) 1.0 / 1.1 / 1.1 s to the first answer; `compose restart` 10.4 s twice (the Node server, PID 1, ignores SIGTERM - Docker's 10 s stop timeout); app recreate with a changed .env 10.5 s. Images: hem-playground:latest 256 MB on disk / 66 MB content, redis:7.4-alpine 58.5 / 16.9 MB, caddy:2.10-alpine 83.2 / 22.9 MB (398 MB / 106 MB). Kept at the end; the module stopped (`compose down -t 1`, 20:13Z), its volumes kept; started once more for the review fix's helper re-run and stopped again (20:36:57-20:37:06Z, evidence.tests[6])."
    - "2026-11-27, module facts: `fwv` `Encedo nGINE FW v1.3.1-sim`, `hwv` `PPA rev 2.2` - the live firmware gate passed on every binary. TLS: Caddy local CA - root `Caddy Local Authority - 2026 ECC Root` (10 years), ECC intermediate, a leaf per name (empty subject, SAN only, 12 h); verified with the root as EHEM_TEST_CACERT (taken with `docker compose cp`; no EHEM_TEST_INSECURE); Caddy accepts h2 by ALPN (the SDK offers http/1.1 only). Seeding: arrived UNSEEDED (`inited` false, RTC unset; auth/init 403, auth/token 409, crypto/random without a token 200). Policy: none until our init (policy 0 -> `[]`). Clock: auth/init needs the RTC (OAS 903-905), only a check-in (relayed by the SDK to api.encedo.com) sets it on a fresh module; a container restart keeps the module's boot record (uptime runs on, RTC kept); after a reboot with trusted_ts on the challenge is 403 until a check-in (the SDK's automatic recovery does it; with recovery off EHEM_ERR_DEVICE `device RTC not set`), with trusted_ts off the first login's `iat` sets it (no check-in) - but the playground's challenge `exp` is its server clock + 60, not the OAS's uptime + 60 (a difference, logged). Check order (found from the sources while recording the 403 / 409 row): the playground answers the challenge 409 (not initialised / busy) before its trusted_ts 403 (server/sim/auth.mjs:51-52), the OAS (643-646) and the firmware (api_auth.c:150-166) the reverse, and the firmware's default configuration - a device with no valid stored configuration, fresh or wiped - has trusted_ts on (main.c:814-816, 843-845): by the source a wiped device with the RTC unset answers the challenge 403 where the playground answered 409 (logged; STEP-M14-310 observes it; no SDK change). Recorded in docs/FW-1.3.1-DIFFERENCES.md (`local hem-playground` notes on 12 existing rows - among them random access, the 403 / 409 of the auth endpoints and the ECDH HKDF row -, one new row (the `/pubkey` gate), the run section; the STEP-M14-170 section's policy-off deferral closed)."
    - "2026-11-27, init / wipe runs on the LOCAL module only, all through the vetted driver (step-m14-250/attended_wipe.sh, ATTENDED_LOCAL=1, ATTENDED_WIPE_GRANT=yes, ATTENDED_STATE_DIR=step-m14-280/attended-local (0700; the throwaway master mnemonic there, 0600), ATTENDED_HEM_ENV=step-m14-280/local.env (URL https://localhost), ATTENDED_POLICY=0, ATTENDED_CAFILE = the Caddy root, EHEM_SDK_DIR = this worktree; personalisation.env written by hand for the unseeded module - storage mode 81, disk0 8388608, trusted_ts / trusted_backend / allow_keysearch on, as the hosted module; identity values of our own): (1) 19:17:02-19:17:12Z checkin -> observe -> uninit-random -> init -> verify: check-in OK ~1 s, two never-logged-in 32-B draws differ, init EHEM_OK (reboot_required false, format done ~4 s), policy 0x0, second init 409 EHEM_ERR_STATE - 10 s; (2) 19:30:06-19:30:19Z `run` (preflight, classic wipe, observe, check-in, uninit-random, init, verify) - 13.7 s, no restart gap, RTC unset after the wipe; (3) 19:30:30-19:30:44Z `run --factory` - 14 s, `https: false` over http:// after the wipe until the re-init, HTTPS kept answering; (4) 19:55:34-20:11:08Z preflight, P_TRUSTED_TS set to 0, wipe, checkin, init, verify - all OK (13.1 + 2.3 min of it waiting for the shared hem.lock behind another step's hosted suite; the device work ~10 s). Every outcome EHEM_OK; no step needed a human beyond the grant. Logs: step-m14-280/attended-local/run-*.log, logs/init1.log, run_classic.log, run_factory.log, run_tts_off.log."
    - "2026-11-27, `EHEM_TEST_REPEAT=1 ./dev test it` against the local module (EHEM_TEST_URL https://test.localhost and EHEM_TEST_CACERT in this worktree's hem.env; gcc, wolfSSL 5.6.6, pace 150 ms): run 1 19:17-19:26Z, 508.9 s, 26 binaries 23 pass / 3 fail - test_config_live:173 (attestation: neither crt nor CSR, the playground's attestation pair unset), test_wrap_live:129/153/246, test_logger_live:52; with a locally generated P-256 attestation key + self-signed certificate in .env test_config_live alone 3 / 3 (19:29Z, provisioned shape). Run 2 19:44-19:53Z on the factory-wiped and re-initialised module, 503.2 s: 24 pass / 2 fail (test_wrap_live, test_logger_live at the same lines). Hosted virtual HEM, same commit, `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the hem.lock with the local EHEM_TEST_* (incl. EHEM_TEST_CACERT) unset, 19:31-19:43Z, 755.7 s: 24 pass / 2 fail at the same lines; per binary the local run took 0.43-0.79 of the hosted time (0.67 overall). Logs: logs/it_local1.log, it_local2.log, it_hosted.log."
    - "2026-11-27, policy-off branches on the local module (policy `[]`): test_ecdh_live alone 6 / 6 (19:26Z) with the 403-with-hint leg run (`policy 0x0 lacks raw_ecdh_enabled - raw on a plain ECDH key: rc EHEM_ERR_SCOPE_DENIED ... raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW`; the outcome STEP-M14-170 carried to here) and its HKDF legs on plain mode-ECDH keys without the policy (`HKDF-SHA2-256 x2 == local HKDF over Z`, `HKDF-SHA2-512 default 64 B == local HKDF over Z`, `P-256 HKDF-SHA2-384 x3 symmetric (48 / 16 / 128 B)` - HKDF not gated by the raw-secret policy; STEP-M14-170's HKDF path 'without the policy'; logs/ecdh_local_policy0.log); scratch probe probe_ecdh_order (19:32Z, statuses only): raw on a plain ECDH key - valid peer 403 +hint, all-zero peer 400, unknown ext_kid 404, unknown kid 404 (every 400 / 404 before the 403, OAS order); scratch probe probe_pubkey on both modules (one EHEMTEST ED25519 key, deleted): local policy 0 - `/pubkey` 200 without pubkey, `/PUBKEY` 400, `return_pubkey: true` 200 without pubkey; hosted policy 0x7 (19:44Z, under the lock) - `/pubkey` and `return_pubkey: true` carry pubkey, plain list / `false` do not, `/PUBKEY` 400 - as the OAS on both (STEP-M14-240's binding, REQ-KEY-010 / -012). Disruptive on the local module only: `./dev test it -d` stops after the failing integration label (set -e), so `EHEM_ALLOW_DISRUPTIVE=1 ctest -L disruptive` (19:53-19:54Z, 75 s): 4 / 4 - test_storage_live, test_notify_register_live (a dangling broker registration at api.encedo.com), test_defrag_start_live (202, back after ~1 s, deleted 147 -> 0, KID kept), test_keygen_matrix_live. Residue (read-only lists, 20:12Z): local 2 system records; hosted 2 system records, no EHEMTEST, deleted 1368."
    - "2026-11-27, CI prototype written to the scratchpad (NOT in this worktree; ci.yml unchanged): step-m14-280/ci/playground-experiment.yml (workflow_dispatch only; matrix policy 0x0 / 0x7 on ubuntu-24.04; checks out hem-playground at an input commit (default f475f49) + its manager submodule over HTTPS; .env generated in the job incl. a self-signed attestation pair; compose build / pull / up with the 127.0.0.1 binding asserted; /etc/hosts line for test.localhost; Caddy root as EHEM_TEST_CACERT; SDK gcc / wolfSSL; in-job init only if unseeded with an `openssl rand` passphrase (masked, 0600 file); `ctest -L integration --repeat until-pass:1 --timeout 900 --output-log`; optional disruptive leg; uploads ONLY the ctest logs (upload-artifact@v6, 7 days); timings to the job summary; `compose down -v -t 1`; permissions contents: read; no repository secret), step-m14-280/ci/playground_init.c (the in-job init helper: an exact URL allow-list - https://localhost, https://<labels>.localhost or https://127.0.0.1, an optional :<port> and '/', nothing else (no userinfo, path, query, fragment, IPv6 literal or escape); refuses a fwv without `-sim`, which excludes only a physical device - the hosted module also reports v1.3.1-sim, so the URL is the guard against it; leaves a seeded module alone (login + config read only); check-in only when the RTC is unset; mnemonic generated and scrubbed; the passphrase copy and the master secret scrubbed on every exit path (atexit)), step-m14-280/ci/README.md (placement on the throwaway branch, what it does / needs, what to check before dispatching, the dispatch-on-default-branch risk). Checks: the YAML parses (PyYAML: on = workflow_dispatch, 15 steps); playground_init.c builds with gcc and clang -std=c99 -Wall -Wextra -Wpedantic -Werror and with the workflow's cc line; its seeded path ran against the local module (19:29Z: `already initialised (seeded) - no init`, policy 0x0, rc 0). Review fix (20:30-20:37Z): the first guard (the host taken up to the first ':' or '/', a bare '[::1]' prefix) let userinfo / query / fragment URLs through - https://localhost:x@example.invalid, https://[::1]@example.invalid, https://127.0.0.1:1@example.invalid and https://hem.example.invalid?.localhost reached libcurl (reviewers' runs: `Could not resolve host`) - and gave the hostname '[' for the '[::1]' form; also the ehem_mnemonic_generate failure reported a fixed EHEM_ERR_ARG, the seeded path printed `login ... failed (EHEM_OK)` when the config read failed, and the passphrase copy / master secret were scrubbed on the success path only. Rewritten: the allow-list above ('[::1]' dropped), the hostname taken from the validated host, each failure with its own rc (ehem_login is lazy: a wrong passphrase surfaces at the first authenticated call, now reported as such), one atexit cleanup. Checks after the fix: a table test of the guard (step-m14-280/guardtest/guard_test.c, gcc with ASan / UBSan and clang: 45 URL cases + 3 length bounds, 0 failures - the reviewers' 7 bypasses, the 2 earlier cases, '[::1]', ports 0 / 65536, paths, '%', a backslash, empty or '-'-edged labels, numeric hosts); the real binary (logs/pg_init_fix_runs.log, ASan build): the 8 bypass / non-loopback URLs refused before any I/O (`REFUSED`, rc 2), https://localhost:1 passes the guard and fails to connect (EHEM_ERR_UNREACHABLE, nothing listening, rc 1), a short passphrase file and an unset variable rc 2, ASan / LSan quiet on every exit path; the seeded path re-run on the local module (20:36:57-20:37:06Z, the module started for it and stopped again): the module's passphrase - `seeded module policy=0x0`, rc 0 (ASan build and the workflow's cc build); a wrong passphrase - `seeded module: ehem_system_config (the first authenticated call - the login exchange with the job passphrase): EHEM_ERR_AUTH_FAILED (HTTP 401)`, rc 0 (the old code would have printed `failed (EHEM_OK)` here: ehem_login returned EHEM_OK). The workflow's attestation-pair commands produced the pair the playground accepted (test_config_live 3 / 3); the workflow's ctest flags accepted by ctest 3.28 on the unit label (48 / 48). Its init path is unrun (init only through the vetted driver here) and the workflow itself is NOT dispatched (DoD box 4)."
    - "2026-11-27, verification matrix (docs and scratch-only change; no src/, include/ or tests/ edit): `./dev ci` - gcc 48/48, clang 48/48; `./dev ci --openssl` - gcc 48/48, clang 48/48; `./dev test asan` 48/48 (ASan / LSan clean); on every leg export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; no compiler warning. MinGW cross check not applicable (no changed source or header). Logs: step-m14-280/logs/ci_gcc_clang.log, ci_openssl.log, asan.log. The review fix changed only Markdown in this worktree (ARCHITECTURE.md, docs/FW-1.3.1-DIFFERENCES.md, this file) and the scratch CI files - nothing a CTest gate reads (docs_coverage reads docs/API-GUIDE.md only), so the matrix above still holds; the fixed helper's own builds and tests are in evidence.tests[6] (logs/pg_init_build_guard.log, pg_init_fix_runs.log)."
  notes: "Experiment step (chore, implements: []): no SDK behaviour change, no REQ edited, no test added. FINDINGS + RECOMMENDATION (DRAFT, awaiting the user's decision) are in ARCHITECTURE.md §11 M14 phase 6, 'Experiment record (STEP-M14-280, 2026-11-27)': self-hosted hem-playground module per CI job (Linux only; both policy legs; no pool, no lock, no secret; init / wipe automatable on the disposable module), the hosted module kept as the developers' target and the difference-log reference, a hosted pool deferred; the proposed STEP-M14-290 scope and the REQ-TEST-002 / REQ-BUILD-002 / REQ-TEST-007 (two options) / REQ-BUILD-004 revision proposals are there. Open: DoD box 4 - the CI prototype (step-m14-280/ci/) must be committed by the lead on the throwaway branch `playground-experiment` and dispatched once by the user; job time, caching and failure modes on a GitHub runner are unknown until then. DoD box 5 - written as a draft; presenting it to the user is the lead's hand-off. DoD box 6 - no REQ edited (true); the TRACE regeneration is the lead's. Driver limits met (step-m14-250/attended_wipe.sh, not changed): its `auth-init` curl ignores ATTENDED_CAFILE, so on the Caddy-signed module it reports `HTTP 000000` (the 403 was read with curl --cacert instead); it takes the shared hem.lock for every phase even in ATTENDED_LOCAL mode (waits of 7.2, 2.3 and 13.1 min); its loopback guard does not accept `test.localhost`, hence the extra `https://localhost` door in the local Caddyfile (through it `status` carries `hostname`, by the OAS rule); the same guard (attended_wipe.sh:157, a `case` on the text up to the first '/': `localhost:*`, `127.0.0.1:*`, `\"[::1]:\"*`) also accepts a userinfo URL such as https://localhost:x@another.host (found by the review of the CI helper, which had the same flaw - fixed there) - harmless in this run (the URL came from this step's own local.env, https://localhost), to be fixed before the driver is reused (another step's file, not changed here). Target safety: this worktree's hem.env carries the local module (EHEM_TEST_URL https://test.localhost, EHEM_TEST_CACERT = the Caddy root, the local passphrase) and the hosted VIRTUAL_* only; hosted runs pre-exported VIRTUAL_* with every EHEM_TEST_* unset; the physical device was not contacted. State left: the local module stopped (volumes kept: initialised, policy 0, trusted_ts off; `docker compose up -d` in ~/repo/hem-playground brings it back with the same passphrase and the same Caddy root), images kept; the hosted module unchanged (policy 0x7) apart from the suite's and the probe's self-cleaned EHEMTEST keys. Scratch: step-m14-280/ (bin/ drivers, logs/, probe_*.c, ci/, guardtest/ - the helper's guard table test)."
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

*In CI* — **moved to STEP-M14-290 (the user, 2026-11-27).** The user's
instruction for phase 6 was the experiment first (can a temporary virtual HEM
be created?) and the CI usage planned after it; a CI prototype in this step
was the lead's addition, so it is not part of this step. What the lead had
already prepared stays in the scratch space as input for STEP-M14-290 —
nothing was pushed: a `workflow_dispatch` workflow
(`playground-experiment.yml`), its in-job init helper (`playground_init.c`,
an exact loopback-URL allow-list) and a local replay of its job steps
(`replay.sh`: a fresh playground clone and module per matrix policy, the
in-job init, the integration and disruptive labels, a passphrase-leak check
of the logs).

*What the findings answer* — the list STEP-M14-290 needs: pool versus
self-hosted per job; concurrency and locking (a fresh module per job needs
none; a shared module needs `RESOURCE_LOCK`, a cross-process lock,
run-namespaced labels); secrets; the label set CI may run (integration only,
or disruptive too on a disposable module); test_notify_session_live and its
api.encedo.com contact; the per-test timeouts; whether Windows legs run live
tests (expected: no).

*Size:* M.

**Definition of done**
- [x] The user has made docker usable for the dev account (or runs the compose
      commands); hem-playground cloned outside this repository at a recorded
      commit, its compose / `.env` / seeding read and summarised.
      *(2026-11-27: `sg docker` (user grant); ~/repo/hem-playground at f475f49,
      submodules over HTTPS; the files read and summarised in evidence.tests[0].)*
- [x] A local module up: cold build, warm start and image size measured; the
      firmware gate passes; TLS model, seeding, policy and clock source
      recorded.
      *(2026-11-27: cold 5.8 + 2.6 + 0.9 s, warm 1.0-1.1 s, images 398 MB;
      `v1.3.1-sim` passes the gate; Caddy local CA, unseeded, policy `[]` after
      our init, clock by check-in / login `iat` - evidence.tests[1-3].)*
- [x] `EHEM_TEST_REPEAT=1` live suite run against the local module; the
      per-test comparison with the hosted virtual HEM recorded; differences in
      `docs/FW-1.3.1-DIFFERENCES.md`.
      *(2026-11-27: local 23 / 3 then 24 / 2, hosted 24 / 2 at the same commit;
      per-binary in the difference log's STEP-M14-280 run section and its
      `local hem-playground` notes - evidence.tests[4-5].)*
- [x] Findings and a recommendation written in this step's evidence and the
      ARCHITECTURE §11 M14 phase-6 record, with the proposed scope of
      STEP-M14-290 and the REQ-TEST-002 / REQ-BUILD-002 (and, if relevant,
      REQ-TEST-007) revision proposals — presented to the user; stop.
      *(Written as a DRAFT on 2026-11-27 - ARCHITECTURE §11 M14 phase 6
      'Experiment record' and evidence.notes; to be presented by the lead. The
      CI-prototype box was removed on 2026-11-27 — the CI work moves to
      STEP-M14-290, see the Notes.)* *(Presented to the user by the lead on 2026-11-27,
      with the local replay's results (a fresh module per run, both
      policies — ARCHITECTURE §11 M14 phase 6); the decisions for
      STEP-M14-290 are the user's; stop.)*
- [x] No REQ edited by this step; TRACE regenerated (the step listed as done).
