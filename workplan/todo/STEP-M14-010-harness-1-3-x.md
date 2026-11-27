---
id: STEP-M14-010
title: "Live harness for a 1.3.x target — firmware gate in ehem_require_test_url, no device-identity pins + EHEM_TEST_HOSTNAME, ./dev test it|all --virtual, the double reboot fixed, docs/FW-1.3.1-DIFFERENCES.md started with the 2026-11-26 baseline"
milestone: M14
implements: ["REQ-TEST-008", "REQ-TEST-009", "REQ-BUILD-004", "REQ-TEST-005"]
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `./dev test it --virtual` runs the live suite against the virtual
HEM (hem.env `VIRTUAL_EHEM_URL` / `VIRTUAL_EHEM_PASSPHRASE`); every live
binary first reads the target's firmware (`GET /api/system/version`) and
exits 1 with a clear message unless `fwv` names a 1.3.x firmware (override
`EHEM_TEST_ANY_FIRMWARE=1`); no live test asserts the device's host name,
key inventory or build; reboot-each reboots once per binary; and
`docs/FW-1.3.1-DIFFERENCES.md` exists, holding the 2026-11-26 baseline and
the OpenAPI-vs-virtual-HEM differences known so far (phase 1, D20, D21).

**Notes:**

*Firmware gate (REQ-TEST-008)* — `tests/support/integration_env.h`
(header-only, public API only): `ehem_require_test_url()` (:207-216) keeps
the unset-URL skip (exit 77, REQ-TEST-002) and then, BEFORE the reboot-each
hook, calls a new `ehem_test_require_firmware()`: one `ehem_test_ctx()` +
`ehem_system_version()` (no token, any state, OAS 1632-1635). A pure
classifier `ehem_test_fw_is_13x(const char *fwv)` takes the LAST
`v<major>.<minor>.<patch>` token of `fwv` (optionally followed by a
`-suffix`) and accepts major 1 / minor 3 — the release name `Encedo nGINE FW
v1.3.1` (OAS 1666), the `-DIAG` / `-DEBUG` suffixes (firmware
`Firmware/src/main.h` :41, :68-78) and the sim's `v1.3.1-sim` /
`v1.3.2-sim` (REQ-TEST-008's rule). On a pass the fwv is logged once per
binary on stderr. Anything else prints
`target firmware "<fwv>" is not 1.3.x — the encedo-hem 2.x live suite
refuses it (EHEM_TEST_ANY_FIRMWARE=1 overrides)` and `exit(1)`: a failure,
not a skip (D20). An unreachable target or a failed version GET also exits 1
with the rc and the `ehem_last_error()` message. `EHEM_TEST_ANY_FIRMWARE=1`
prints "[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE" on stderr and
continues without the probe. The version GET is the only request a refused
run sends (unauthenticated, read-only — L4). `ehem_require_disruptive()` reaches the gate through
`ehem_require_test_url()`. The gate keeps its own 1.3.x rule;
`ehem_system_check_firmware` (STEP-M14-080) accepts newer minors and is not
used here. encedo-hem-tool includes this header from its SDK submodule, so
its suites inherit the gate at its pin bump (record for its decomposition).

*Identity pins (REQ-TEST-009)* — new `ehem_test_hostname()` →
`getenv("EHEM_TEST_HOSTNAME")`, NULL when unset or empty; never derived from
`EHEM_TEST_URL`:
- `tests/integration/test_config_live.c:53` (`cfg->hostname == "my.ence.do"`)
  → compare with `ehem_test_hostname()` when set, else assert non-empty and
  print. The `devid` assert/print (:50, :55-56) goes with the field in
  STEP-M14-080; until then the function stops earlier on the SDK's `devid`
  requirement (baseline root cause 5).
- `tests/integration/test_checkin_live.c:45-60` (leaf CN `my.ence.do`) →
  compare the leaf with `EHEM_TEST_HOSTNAME`, else with the host name
  `ehem_system_config()` returned in the same run, by the device's rule
  (exact, or a wildcard as the whole left-most label); skipped with a stderr
  note when neither is available. 1.3.1 matches a certificate to the host
  name by SAN DNS, or CN without SAN (OAS 1935-1939), and `ehem_cert_info`
  carries `subject_cn` only.
- `tests/integration/test_system_live.c:51` (`assert_non_null(ver->blv)`) →
  print only: the bootloader fields exist only when the bootloader footer's
  Publisher equals the firmware's (OAS 1644-1647).
- `tests/integration/test_keymgmt_live.c:44-47` (`listed > 0` because "the
  repository always holds the protected TLS pair", `listed == total`) →
  assert the page envelope only (`listed <= total`, `entries` non-NULL
  exactly when `listed > 0`); the inventory is printed.
- The review of every other live file for inventory, build-variant and
  timing assumptions — `test_logger_live.c:9-10, :73-74` (PPA presumed),
  `test_config_live.c:113-119` (the EPA 404 attestation branch),
  `test_storage_live.c`, `test_auth_live.c:173-178` (the "~8%-fast RTC"
  ordering note) and the rest: each finding fixed or justified, the list in
  the step evidence.
- 1.2.2 / physical-device comments in the live files and
  `tests/support/ehem_test_keys.h:43-46` (the "31-byte label limit": 1.3.1
  allows 1..64, OAS 11397-11404; REQ-TEST-003 record) updated.

*Reboot-each (REQ-TEST-005)* — `test_notify_session_live.c:68`,
`test_ext_pair_live.c:259` and `test_ext_login_live.c:349` call
`ehem_test_reboot_if_requested()` right after `ehem_require_test_url()`
(:67, :254, :344), which already ran it: the second calls go. The wait
message (`integration_env.h:194`, "~90 s") is aligned with the real bound
(180 s deadline, 180 attempts). The header comments (:12-19, :38-44, :96-115)
stop claiming "the watchdog is disabled": 1.3.1 arms the RSWDT at 16 s
(firmware `Firmware/src/main.c:331-338`, fed at :1820); reboot-each stays an
opt-in diagnostic and never runs against a shared module, because a reboot
invalidates every bearer device-wide (per-boot session key, OAS 216-221).

*./dev (REQ-BUILD-004)* — `test it|all` gain `--virtual`: source hem.env when
`VIRTUAL_EHEM_URL` is not in the environment (`maybe_source_hem_env
VIRTUAL_EHEM_URL`), die when it is still empty, export
`EHEM_TEST_URL=$VIRTUAL_EHEM_URL` and
`EHEM_TEST_PASSPHRASE=$VIRTUAL_EHEM_PASSPHRASE` (overriding, with a `warn`
line, an `EHEM_TEST_URL` already set), log "target: virtual HEM <url>" on
stderr (never the passphrase); combinable with `-d`, `--reboot-each` and
`--openssl`; `--virtual` on `ut` or `asan` is a usage error, like `-d`. The
option parser (dev:214-219), the usage text (dev:381-411) and the completion
word list (dev:369) gain it; `shellcheck dev` clean. Without `--virtual`
nothing changes: hem.env's `EHEM_TEST_URL` is still the physical fw-1.2.2
unit, which the gate now refuses. Such a run sends it only the gate's
unauthenticated, read-only version GET (acceptable, L4 — D28's "not touched"
means no authenticated or mutating request), but the step does not use the
unit before STEP-M14-310: it proves the refusal against a local stub
instead (e.g. `python3 -m http.server` serving a canned
`api/system/version` with `fwv` `Encedo nGINE FW v1.2.2-DIAG` over
`http://127.0.0.1:<port>`). `EHEM_TEST_REPEAT` (until-pass:3) and
`EHEM_TEST_PACE_MS` (150) defaults are unchanged; the record run of this
step uses `EHEM_TEST_REPEAT=1` so that flakes show.

*Not in this step:* test serialisation (`RESOURCE_LOCK`, a cross-process
lock) and run-namespaced labels (phase 6, STEP-M14-280 / 290); the
passphrase-skip helper consolidation.

*Unit test* — new `tests/unit/test_live_gate.c` (`ehem_add_unit_test`,
includes `integration_env.h`; `verifies: REQ-TEST-008`): the classifier
vectors — accepted `Encedo nGINE FW v1.3.0`, `v1.3.1`, `v1.3.1-DIAG`,
`v1.3.1-DIAG-DEBUG`, `v1.3.1-sim`, `v1.3.2-sim`; refused `v1.2.2-DIAG`,
`v1.4.0`, `v1.30.0`, `v11.3.1`, `""`, NULL, `garbage`.

*Docs* — `tests/README.md` "Running integration tests" (:112-144) and
"Running disruptive tests" (:145-): the virtual HEM how-to
(`./dev test it --virtual`), the gate and its override,
`EHEM_TEST_HOSTNAME`, reboot-each as a diagnostic. README.md's test-label
paragraph points there.

*Difference log (D21)* — create `docs/FW-1.3.1-DIFFERENCES.md`: purpose and
precedence (device > firmware source > OAS; the virtual HEM is the test
vehicle — REQUIREMENTS-MANAGEMENT.md §8); one table (date | area / endpoint |
OAS line | OAS 1.3.1 says | virtual HEM (fwv) | physical device
(STEP-M14-310) | SDK disposition); a "Baseline 2026-11-26" section from the
study (21 integration binaries on `v1.3.1-sim`: 8 pass / 13 fail; the nine
root causes and the new findings N1-N10, each mapped to the M14 step that
fixes it); the rows known now — `fwv` `Encedo nGINE FW v1.3.1-sim` (was
`v1.3.2-sim` on 2026-11-15; the audit log on the module still starts
`# Encedo nGINE FW v1.3.2-sim`); the logger-key proof over the raw nonce on
`v1.3.2-sim` vs the label on `v1.3.1-sim` (OAS 512-513); status without
`hostname` (the Host-header rule, OAS 1566-1568); the attestation issuer
`Encedo EPA Custody CA` on `hwv` `PPA rev 2.2`; the TLS front end (Let's
Encrypt `*.playground.ence.do` — the URL host is not the module's configured
host name); the OAS-internal post-init-busy conflict (OAS 966-967 vs 157-166;
firmware `misc.c:154-167` blocks every endpoint except status/version) —
and the open probes for later steps (plain HTTP / 418 and the 7300 B 413:
STEP-M14-030; HTTP/2 via ALPN at the front end: STEP-M14-190; defrag routes:
STEP-M14-250). The study's raw wire logs stay in the scratchpad (they carry
the device config body); the log carries findings only.

*Size:* M.

**Definition of done**
- [ ] Gate in `ehem_require_test_url()`, before the reboot-each hook: exit
      77 unchanged (no request) when `EHEM_TEST_URL` is unset; exit 1 with
      the message for a non-1.3.x `fwv`, and with the rc and detail for a
      failed version GET (a closed local port: exit 1, not 77);
      `EHEM_TEST_ANY_FIRMWARE=1` prints its note and sends nothing;
      `implements: REQ-TEST-008` at the gate.
- [ ] `tests/unit/test_live_gate.c` green with the listed vectors
      (`verifies: REQ-TEST-008`).
- [ ] Refusal shown against a local stub serving `fwv`
      `Encedo nGINE FW v1.2.2-DIAG`: every integration and disruptive binary
      exits 1 with the message naming v1.2.2-DIAG and 1.3.x and the stub
      sees only `GET /api/system/version` — also with
      `EHEM_TEST_REBOOT_EACH=1` (no login, no reboot); with
      `EHEM_TEST_ANY_FIRMWARE=1` the gate sends nothing (scratch script and
      log in the evidence). The physical unit is not contacted.
- [ ] REQ-TEST-009: `git grep -n 'my.ence.do' tests/integration
      tests/disruptive` shows no assertion (comments and prints only, listed
      in the evidence); the `blv` and TLS-pair inventory pins are gone; the
      live-file review list recorded; `test_checkin_live` run once with
      `EHEM_TEST_HOSTNAME` set to the virtual HEM's configured host name and
      once unset, both green; `implements: REQ-TEST-009` at
      `ehem_test_hostname()` (the `test_config_live` both-ways run waits for
      the `devid` removal of STEP-M14-080, which records it).
- [ ] Double reboot: the three second calls removed; the wait message
      matches its bound; the header comments describe 1.3.1 (watchdog,
      token loss on reboot).
- [ ] `./dev test it|all --virtual`: env mapping, override warning, the
      target named on stderr without the passphrase, refusal (nonzero, the
      variable names, nothing run) when `VIRTUAL_EHEM_URL` is in neither the
      environment nor `hem.env`, `./dev test ut --virtual` a usage error,
      usage and completion updated; `shellcheck dev` clean; `./dev test it`
      without `--virtual` behaves as before.
- [ ] `EHEM_TEST_REPEAT=1 ./dev test it --virtual`: the gate passes on
      `v1.3.1-sim` for all 21 integration binaries; `test_system_live`,
      `test_checkin_live`, `test_keymgmt_live`, `test_keymgmt_mutate_live`,
      `test_keymgmt_search_live`, `test_notify_session_live`,
      `test_derive_live` and `test_auth_live` green; every other result is
      recorded in the difference log's baseline section with its owning step,
      and none fails for a harness or identity-pin reason.
- [ ] `docs/FW-1.3.1-DIFFERENCES.md` created (baseline, the known
      differences, the open probes); `tests/README.md` and the
      `integration_env.h` header comment document the gate (rule,
      override) and `EHEM_TEST_HOSTNAME`.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer); MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for one integration test
      source (the header is compiled on the Windows legs).
- [ ] `implements:` tags kept or added for REQ-BUILD-004 (`dev`) and
      REQ-TEST-005 (`dev:230`, the reboot helper); REQ-TEST-008 / 009 /
      BUILD-004 / TEST-005 criteria ticked with evidence; TRACE regenerated
      (`scripts/trace/trace_gen.py requirements/TRACE.md`, prose in
      `scripts/trace/trace_cfg.py`).
