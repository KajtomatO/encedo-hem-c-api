---
id: REQ-SYS-007
title: Binding for /api/system/selftest — run the self-test battery and read repo stats
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-090 done): needs-reverify → implemented — 4 of 5 criteria ticked (1b5d24d: cc_mode, fls_raw and the four self-test booleans parsed, 409 → STATE, test_config_live on the virtual HEM incl. the one-at-a-time 409 retry); the physical criterion (se_state and latency on the device) is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): criteria change — ehem_selftest_info gains `cc_mode` and `fls_raw` (-1 when absent) and the four `selftests` booleans with `has_selftests` (decision D17); a 409 (busy before the token, or another on-demand run in progress after the scope check) maps to EHEM_ERR_STATE (REQ-API-013); firmware 1.3.1 enforces the exact scope `system:config` the SDK already requests; the KAT now runs in the background, `fragmented` is a percentage and `freeslots` counts free 32-B chunks; the fw 1.2.2 live records move to History; verified → needs-reverify until STEP-M14-090 is done. Normative statement unchanged
source: ARCHITECTURE.md §11 (M7: system group); encedo-hem-api-doc system/selftest.md; encedo_firmware api_system.c:260 api_get_system_selftest (fw v1.2.2); approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D17 (ehem_selftest_info gains cc_mode, fls_raw, the selftests booleans has_selftests / st_kat / st_trng / st_temp / st_integrity) and D2 (device status mapping, REQ-API-013) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 1699-1797 (`GET /api/system/selftest`: what runs 1705-1718 — every test, also those disabled by `cc_mode`, the TRNG / temperature / policy / repository / configuration-CRC tests synchronous, the KAT in a background task, `kat_busy` —, access 1720-1726 — exact `system:config` when initialised, no token when not, 409 busy —, check order 1728-1731, one on-demand run at a time 1733-1734, example 1761-1771, 403 1780-1784, 409 1787-1791), 10191-10246 (`SystemSelftestReply`: `cc_mode` 10218-10220, `fls_raw` 10221-10223, `selftests` 10224-10231, `repo_stats` 10232-10243 — `fragmented` a percentage, `freeslots` free 32-B chunks, broken ranges not counted) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:364 (`api_get_system_selftest`; busy 409 at :372-375, the DEV-501 exact `system:config` check at :393-398, the run-in-progress 409 at :406-407) at tag 1.3.1; the M14 system study 2026-11-26 (item selftest-shape-scope; SDK src/proto_system.c:810-868, include/ehem/system.h:334-361); baseline run 2026-11-26 on the virtual HEM (fls_state 0, kat_busy 0, se_state 0, repo total 2 / deleted 316 / invalid 0 / fragmented 0 / freeslots 510, about 4 s; test_selftest_live passes)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013", "REQ-SYS-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings"]
---

# Binding for /api/system/selftest — run the self-test battery and read repo stats

The SDK SHALL provide `ehem_system_selftest(ctx, &out)` over
`GET /api/system/selftest`, returning a caller-owned typed struct.

- **Side effect by design** (rev 3, firmware 1.3.x): every call re-runs
  all self-tests, also those `cc_mode` disables at runtime (their
  failures go to `fls_raw` only). The TRNG, temperature, policy,
  key-repository and configuration-CRC tests run synchronously in the call;
  the KAT runs in a background task — a call made while no KAT runs starts
  one, a call made while one runs reports `kat_busy` true and does not
  start another (OAS 1705-1718). The repository test holds the
  key-repository lock while it reads every record, so key operations wait.
  The binding documents this; the integration harness accounts for the
  latency.
- Struct fields (tolerant parse; OAS 10191-10246): `last_selftest_ts`,
  `last_fls_state` (FLS before this run), `last_entropytest_ts`,
  `last_kat_ts`, `fls_state` (0 = nominal — the required field; bits as
  the `EHEM_FLS_*` constants of REQ-SYS-001), `selftest_ts`, `kat_busy`
  (absent → false), `repo_stats` {total, deleted, invalid, fragmented —
  the deleted space as an integer percentage, freeslots — free 32-byte
  chunks after the end of the key log; broken key-chain ranges are
  skipped and not counted}, `se_state` (PPA-only; absent → −1).
  `repo_stats` is ONLY available here (not in status).
- **New members** (decision D17): `int64_t cc_mode` and `int64_t fls_raw`
  (−1 when absent); `bool has_selftests` with `bool st_kat, st_trng,
  st_temp, st_integrity` (true = the test runs at runtime and sets FLS,
  false = disabled by `cc_mode`; all false when `has_selftests` is
  false). The OAS lists `cc_mode`, `fls_raw` and `repo_stats` as required
  (OAS 10194); the SDK keeps `fls_state` its only required field
  (design question 2 of the system study).
- **Auth** (rev 3): on an initialised device the firmware demands the
  exact scope `system:config` (403, audit-logged, otherwise — DEV-501,
  api_system.c:393-398); a device that is not initialised needs no token.
  The SDK requests `system:config`, as before, and shares that token with
  REQ-SYS-004.
- **Errors** (REQ-API-013): 409 → `EHEM_ERR_STATE` — busy (software
  install or disk format, checked before the token) or another on-demand
  run in progress (checked after the scope; one run at a time, a second
  call is not queued — OAS 1728-1734); 403 → `EHEM_ERR_SCOPE_DENIED`; 401
  → the auth path as usual; 500 → `EHEM_ERR_DEVICE`. The binding does not
  retry a 409.

**Rationale:** M7 milestone "remaining system group". fls_state is the
device's own health verdict and repo_stats the only visibility into key
slot exhaustion — both feed the hem-tool selftest subcommand
(REQ-TOOL-013) and give integration suites a device-health probe.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** the reply carries the
CC-mode mask, the raw failure bits of tests that `cc_mode` keeps from
setting FLS, and which tests run at runtime (OAS 10218-10231) — the user
decided to surface them (D17). The 1.x header described "a synchronous
full battery" and "any bearer, no scope check"; on 1.3.1 the KAT is
asynchronous and the firmware enforces `system:config` (DEV-501: any token
holder could keep the device busy with the long test). The 1.x choice to
request `system:config` "future-proof if the check tightens" is what now
keeps the binding working unchanged. 1.3.1 also allows one on-demand run
at a time: concurrent suite runs against one shared module can meet the
run-in-progress 409, which the live test tolerates. The normative
statement is unchanged.

**Acceptance criteria:**
- [x] Rev 3 (unit, tests/unit/test_config.c): the OAS example (OAS
      1761-1771) parses into the struct including `cc_mode` 0, `fls_raw` 0
      and `has_selftests` with all four `st_*` true; a fixture with
      `selftests.trng` false and `cc_mode` 2 parses accordingly; the
      minimal fixture (no kat_busy / se_state / cc_mode / fls_raw /
      selftests / repo_stats) → defaults false / −1 / −1 / −1 /
      `has_selftests` false / −1 each; missing `fls_state` →
      `EHEM_ERR_PROTOCOL`. — 2026-11-27 (STEP-M14-090):
      `test_selftest_full_shape` (the OAS example: every member incl. the
      four timestamps, `se_state` 0, `kat_busy` false (absent), repo
      12 / 1 / 0 / 0 / 240; then `cc_mode` 2, `fls_raw` 2
      (`EHEM_FLS_TRNG`), `selftests.trng` false with the other three true
      and an unknown member, `kat_busy` true, one login for both runs),
      `test_selftest_minimal_and_missing` (the minimal body: false / −1 /
      −1 / −1 / `has_selftests` false with every `st_*` false / −1 for all
      five `repo_*`; a `selftests` array and a string `cc_mode` read as
      absent; an object lacking `temp` / `integrity` with a non-boolean
      `trng` → `has_selftests` true, only `st_kat` true; no `fls_state` →
      PROTOCOL naming `'fls_state'`, `*out` NULL); `src/proto_system.c`
      `ehem_system_selftest` (`implements: REQ-SYS-007`).
- [x] Rev 3 (unit): a 409 → `EHEM_ERR_STATE` with http_status 409 and one
      request (no retry); 403 → `EHEM_ERR_SCOPE_DENIED`; the request
      declares scope `system:config`. — 2026-11-27 (STEP-M14-090):
      `test_selftest_409_and_403` — an empty 409 → STATE, 409, no payload,
      "/api/system/selftest: HTTP 409 (device state: …", three requests in
      all (the login's two + ONE GET; the reply queued for a retry never
      consumed); a 403 → SCOPE_DENIED, 403, the detail naming "declared
      scope 'system:config'".
- [x] Rev 3: include/ehem/system.h documents the new members, the
      background KAT and `kat_busy`, the exact-scope rule, the two 409
      causes, `fragmented` as a percentage and `freeslots` as 32-byte
      chunks; docs/API-GUIDE.md lists the new members. — 2026-11-27
      (STEP-M14-090): system.h — the section header (exact
      `system:config`), `ehem_selftest_info` (`cc_mode`, `fls_raw`,
      `has_selftests`, `st_kat` / `st_trng` / `st_temp` / `st_integrity`
      appended; the 1.3.1 meanings of `fls_state`, `last_fls_state`,
      `kat_busy`, `repo_fragmented` (percent of the deleted space),
      `repo_freeslots` (free 32-byte chunks), broken ranges not counted;
      library-allocated, may grow), `ehem_system_selftest` (what runs
      synchronously, the background KAT, the key-storage lock, access — the
      exact scope on an initialised device; the firmware's token-less
      access on a device that is not initialised is out of the binding's
      reach, as it always acquires its `system:config` bearer first: no
      login → `EHEM_ERR_AUTH_EXPIRED` with nothing sent, the login's 409 →
      `EHEM_ERR_STATE` with no self-test sent (unit:
      `test_selftest_needs_initialised_device`) —, the busy and
      run-in-progress 409s → STATE without a retry, 403 / 401 / 500);
      docs/API-GUIDE.md — the module row (the same access rule) and the
      "Migrating from 1.x" row `ehem_selftest_info` members.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_config_live.c `test_selftest_live` →
      `EHEM_OK`, `fls_state` 0, `repo_total` ≥ 0, `cc_mode` and
      `has_selftests` printed; an `EHEM_ERR_STATE` (run in progress on the
      shared module) is retried once after a pause before it fails; the
      wall-clock latency is recorded here. — 2026-11-27 (STEP-M14-090,
      `v1.3.1-sim`, under the hem.lock): green alone (gcc / wolfSSL 21:55Z;
      OpenSSL 22:12Z) and in `EHEM_TEST_REPEAT=1 ./dev test it --virtual`
      (26 / 26, 21:57-22:10Z): `fls_state` 0, `last_fls_state` 0, `kat_busy`
      0, `se_state` 0, `cc_mode` 0, `fls_raw` 0, `selftests` present with
      kat / trng / temp / integrity all 1, repo total 2 / deleted 1897 /
      invalid 0 / fragmented 0 / freeslots 510. **Latency: about 4 s**
      wall clock per call (3-4 s in every run; the fw 1.2.2 device about
      5 s). The retry: two `test_config_live` processes started together
      (22:12Z) — one self-test met the module's 409 → `EHEM_ERR_STATE`,
      paused (a fresh context paced at 2 s per request) and passed on its
      one retry (about 9 s for the retried call, the pace included); the
      other passed at once. Difference log: the self-test rows (the reply,
      the one-run 409; the simulator's `fragmented` 0 / `freeslots` 510 do
      not follow the contract — passed through, not asserted).
- [x] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade; `se_state` present (PPA).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA on fw 1.3.1: test_selftest_live passed.
      fls_state 0, kat_busy 0, se_state 0 (present; absent would be -1),
      cc_mode 4, selftests {kat 1, trng 1, temp 0, integrity 1}, latency about
      2 s, first call.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): full-shape fixture parsed into the struct;
      minimal fixture (no kat_busy/se_state) → defaults false/−1;
      missing `fls_state` → `EHEM_ERR_PROTOCOL`; error mapping.
- [x] Live (my.ence.do fw v1.2.2-DIAG, 2026-07-18): fls_state == 0,
      selftest_ts sane, repo_stats present (total=4 keys, deleted=1554,
      fragmented=99, freeslots=1616 — heavy EHEMTEST churn history
      visible); **se_state present (=0) → the dev device is a PPA build**
      (ATECC secure enclave live) — the shared PPA/EPA determination for
      REQ-SYS-009/010/011. `kat_busy` observed true mid-run.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-18):** latency ≈ 5 s wall-clock —
      fits the 30 s default total timeout comfortably; no special
      guidance needed beyond the don't-poll-in-a-loop note.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18, python-driven):** a
      `keymgmt:list`-scoped token IS accepted by selftest (any-scope
      confirmed, matching the firmware's "Scope: any"); the SDK keeps
      requesting `system:config`. *(Rev 3: 1.3.1 refuses it with 403 —
      DEV-501.)*
- [x] Record of the 1.x bullets replaced at rev 3: "the endpoint
      synchronously re-runs the full battery (`self_check(0xFF)` — KAT,
      entropy, FLS) on every call"; "Auth: any valid bearer, NO scope check
      (firmware 'allowed JTW Scope: any')"; "Errors: 401 → auth path as
      usual; 500 → `EHEM_ERR_DEVICE`".
