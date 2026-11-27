---
id: STEP-M14-010
title: "Live harness for a 1.3.x target — firmware gate in ehem_require_test_url, no device-identity pins + EHEM_TEST_HOSTNAME, ./dev test it|all --virtual, the double reboot fixed, docs/FW-1.3.1-DIFFERENCES.md started with the 2026-11-26 baseline"
milestone: M14
implements: ["REQ-TEST-008", "REQ-TEST-009", "REQ-BUILD-004", "REQ-TEST-005"]
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: ["c350a38", "181b17c"]   # start; the implementation (gate, hostname helper, ./dev --virtual, difference log); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit: `tests/unit/test_live_gate` (new; `ehem_add_unit_test`, includes `integration_env.h`; `verifies: REQ-TEST-008`, `supports: REQ-TEST-009`) green. `ehem_test_fw_is_13x` accepts `Encedo nGINE FW v1.3.0`, `… v1.3.1`, `… v1.3.1-DIAG`, `… v1.3.1-DIAG-DEBUG`, `… v1.3.1-sim`, `… v1.3.2-sim` (+ a bare `v1.3.1`, `… v1.3.17`, a trailing blank, `… v1.2.2 then v1.3.1`) and refuses `… v1.2.2-DIAG`, `… v1.2.2`, `… v1.4.0`, `… v1.30.0`, `… v11.3.1`, `… v2.3.1`, `\"\"`, NULL, `garbage` (+ `… v1.3.1 then v1.2.2`, `v1.3`, `v1.3.`, `v1.3.1.4`, `v1.3.1x`, `V1.3.1`, `FWv1.3.1`, `v01.3.1`, `v1.03.1`); `ehem_test_cert_name_matches` (exact, ASCII case-insensitive, a wildcard only as the whole left-most label): 4 accepted, 12 refused vectors. Unit suite 39/39 (was 38). Since the review the wildcard vector uses example names (`*.playground.example` / `m1.playground.example`) — no device's host name is in the file; `grep -rn` for the module's host name over the tree (hem.env and build dirs aside) finds nothing."
    - "2026-11-27, refusal proof against a local stub (scratchpad step010/stub/: fw_stub.py run with `python3 -I`, driver refusal_proof.sh, log refusal_proof.log, per-binary outputs in out/): a python http.server on `http://127.0.0.1:<port>` serves `GET /api/system/version` = `{hwv: 'PPA rev 2.2', fwv: 'Encedo nGINE FW v1.2.2-DIAG'}`, 404 to anything else, and logs method, path and whether an Authorization header came. (1) All 24 binaries (21 integration + 3 disruptive; EHEM_ALLOW_DISRUPTIVE=1, a dummy passphrase): exit 1 with `[firmware-gate] target firmware \"Encedo nGINE FW v1.2.2-DIAG\" is not 1.3.x — the encedo-hem 2.x live suite refuses it (EHEM_TEST_ANY_FIRMWARE=1 overrides)`; the stub saw exactly 24 x `GET /api/system/version auth=no`. (2) The same with EHEM_TEST_REBOOT_EACH=1: exit 1 x 24, again 24 x the version GET only — no login, no reboot. (3) EHEM_TEST_ANY_FIRMWARE=1, no passphrase (test_notify_session_live left out: past the gate it goes to the Encedo broker): 23 binaries print `[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE`; the 20 passphrase-gated ones then exit 77 without a request; the stub saw only test_checkin_live's own `GET /api/system/checkin` and test_system_live's own `GET /api/system/status` (both then exit 1 on the stub's 404; test_keygen_matrix_live's setup fails without a passphrase before any request) — no version GET, the gate sent nothing. (4) A closed local port (test_system_live, test_config_live, test_storage_live): exit 1, `[firmware-gate] GET /api/system/version on \"http://127.0.0.1:<port>\" failed: EHEM_ERR_UNREACHABLE (/api/system/version: Failed to connect to 127.0.0.1 port <port> after 0 ms: Couldn't connect to server) — the configured target is unusable` — not 77. (5) EHEM_TEST_URL unset: exit 77 with the skip message, nothing to contact. hem.env was not sourced by the driver; the physical unit was not contacted."
    - "2026-11-27 (review fix), the gate over TLS (scratchpad step010/fix/tls/: scripts/mkcerts.py — a CA plus a valid and an expired leaf for 127.0.0.1 / localhost; scripts/tls_stub.py, run with `python3 -I` — HTTPS on 127.0.0.1, `fwv` `Encedo nGINE FW v1.2.2-DIAG`, 404 to anything else, logs each HTTP request and each refused handshake; scripts/control_autocheckin.c; driver scripts/tls_refusal_proof.sh -> tls_refusal_proof.log; every binary under `env -i`, hem.env not sourced, EHEM_TEST_CACERT = the CA). (1) Expired leaf, all 24 binaries (a dummy passphrase, EHEM_ALLOW_DISRUPTIVE=1): exit 1 with `[firmware-gate] GET /api/system/version on \"https://127.0.0.1:<port>\" failed: EHEM_ERR_NETWORK (/api/system/version: SSL certificate problem: certificate has expired) — the configured target is unusable` and `[firmware-gate] the target's TLS certificate has expired; the gate runs no check-in (it would send the device a mutating request before its firmware is known) — refresh the certificate with a check-in first, or set EHEM_TEST_ANY_FIRMWARE=1 for a target known to be on 1.3.x`; the stub logged 24 x `TLS-HANDSHAKE-FAILED SSLV3_ALERT_CERTIFICATE_EXPIRED` and no HTTP request — no `/api/system/checkin`. (2) The same with EHEM_TEST_REBOOT_EACH=1: identical. (3) A valid leaf from the same CA: 24 x exit 1 with the refusal naming v1.2.2-DIAG; the stub saw 24 x `GET /api/system/version auth=no`. (4) Control — the gate's former context (ehem_test_ctx(), recovery on) + ehem_system_version() against the expired leaf: rc EHEM_ERR_NETWORK, tls_expired=1, and the stub saw `GET /api/system/checkin auth=no` (leg 1 of the check-in; the stub's 404 stopped it before the cloud and the device POST). The plain-HTTP proof above re-run on the final build (stub/refusal_proof.sh -> fix/http_refusal_proof.log): the same results in every mode."
    - "2026-11-27, ./dev hermetic check of the script before the review fixes (scratchpad step010/devsim/: a copy of `dev` next to a fake hem.env, fake `cmake` / `ctest` on PATH that print the target environment — never a passphrase value; run_devsim.sh -> devsim.log, run_devsim2.sh -> devsim2.log): `test it --virtual` with VIRTUAL_* only in hem.env -> the hem.env notice, `==> target: virtual HEM <VIRTUAL_EHEM_URL>`, ctest sees EHEM_TEST_URL = VIRTUAL_EHEM_URL and the virtual passphrase (hem.env's own EHEM_TEST_URL, the physical stand-in, overridden; no warning, it was not in the caller's environment); EHEM_TEST_URL / EHEM_TEST_PASSPHRASE preset -> `warning: --virtual overrides EHEM_TEST_URL=<preset> (and EHEM_TEST_PASSPHRASE) from the environment`, then the same mapping; VIRTUAL_* in the environment and no hem.env -> `test all --virtual` runs unit, then integration on them; `--virtual -d --reboot-each --openssl` combine (build-openssl, EHEM_TEST_REBOOT_EACH=1, the disruptive label with EHEM_ALLOW_DISRUPTIVE=1); VIRTUAL_EHEM_PASSPHRASE empty -> EHEM_TEST_PASSPHRASE unset + a warning (another target's passphrase is never handed on); VIRTUAL_EHEM_URL in neither place -> `error: --virtual: VIRTUAL_EHEM_URL is set neither in the environment nor in ./hem.env (set VIRTUAL_EHEM_URL and VIRTUAL_EHEM_PASSPHRASE)`, exit 1, no cmake / ctest call (it and all); `test ut --virtual`, `test asan --virtual`, `test --virtual` -> `error: test: --virtual applies only to 'it' or 'all'`, exit 1; `test it` and `test all -d` without --virtual -> as before (build, then hem.env's EHEM_TEST_URL, until-pass:3, pace 150; -d adds the disruptive label with EHEM_ALLOW_DISRUPTIVE=1). No passphrase value in any dev output. Completion (sourced, `_dev_complete` driven): subcommands, `ut it all asan`, `test it <tab>` -> `-d --disruptive --reboot-each --virtual --openssl`, `--v` -> `--virtual`, build / `--deps` / ci / clean / install-dependencies words. Compiler selection: default -> build/ (gcc), EHEM_DEV_CC=clang -> build-clang/, EHEM_DEV_CC=clang --gcc -> build/, --both -> both, --clang --openssl -> build-clang-openssl/. `shellcheck dev` clean. `./dev help` lists --virtual and the VIRTUAL_* / EHEM_TEST_HOSTNAME / EHEM_TEST_ANY_FIRMWARE variables."
    - "2026-11-27 (review fixes), ./dev hermetic re-check of the final script (scratchpad step010/fix/devsim/: run_devsim.sh -> devsim.log; each case under `env -i`; fake cmake / ctest print the target environment incl. EHEM_TEST_CACERT / _INSECURE / _HOSTNAME, a passphrase only as its length and which variable it came from): both VIRTUAL_* only in hem.env -> `warning: VIRTUAL_EHEM_URL and VIRTUAL_EHEM_PASSPHRASE not in environment — sourcing ./hem.env for device credentials`, both mapped; VIRTUAL_EHEM_URL in the environment with the passphrase only in hem.env -> `VIRTUAL_EHEM_PASSPHRASE not in environment — sourcing ./hem.env …`, the environment's URL and hem.env's virtual passphrase; the reverse -> hem.env's URL and the environment's passphrase; both in the environment -> hem.env not sourced; EHEM_TEST_URL / _PASSPHRASE preset -> the override warning, then the mapping; a hem.env carrying EHEM_TEST_CACERT and EHEM_TEST_HOSTNAME (`-d --virtual --reboot-each --openssl`) -> `warning: --virtual: EHEM_TEST_CACERT=/phys/ca.pem is set and applies to the virtual HEM too (unset it if it describes another target)` and the same for EHEM_TEST_HOSTNAME, both passed through unchanged (REQ-BUILD-004 rev 6: every other EHEM_TEST_* variable passes through), build-openssl, REBOOT_EACH=1, the disruptive label with EHEM_ALLOW_DISRUPTIVE=1; EHEM_TEST_INSECURE=1 in the environment -> the same warning; the passphrase nowhere -> `warning: --virtual: VIRTUAL_EHEM_PASSPHRASE is set neither in the environment nor in ./hem.env — the authenticated live tests will skip`, EHEM_TEST_PASSPHRASE unset; VIRTUAL_EHEM_URL nowhere -> the error, exit 1, no cmake / ctest call (it and all); `test ut|asan --virtual` -> the usage error, exit 1; `test it` and `test all -d` without --virtual -> as before. No passphrase value in the log (grep count 0). `shellcheck dev` clean."
    - "2026-11-27, record run (the code before the review fixes) `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under flock (scratchpad step010/live/it_virtual.log + LastTest.it_virtual.log): `dev: warning: VIRTUAL_EHEM_URL not in environment — sourcing ./hem.env`, `==> target: virtual HEM https://<module>.playground.ence.do` (no passphrase printed); all 21 integration binaries logged `[firmware-gate] target firmware \"Encedo nGINE FW v1.3.1-sim\" (1.3.x) — OK` once and ran. 8 pass — test_system_live, test_checkin_live, test_keymgmt_live, test_keymgmt_mutate_live, test_keymgmt_search_live, test_notify_session_live, test_derive_live, test_auth_live; 13 fail at the baseline's first failures (config :48 devid; keymgmt_get :116; update_import :151 / :164 / :193 / :268; wrap :129 / :246; ext_pair :157; ext_login :270; logger :52; sign :187; verify :94; ecdh :124 / :161 / :195; hmac :105; cipher :105 / :189 / :281; pqc :118 / :167) — each in docs/FW-1.3.1-DIFFERENCES.md 'Record run 2026-11-27' with its owning step; none for a harness or identity-pin reason. 261.7 s; ./dev exited 8 (ctest's status propagated). test_system_live printed `blv` (present on this build), test_keymgmt_live `total=2 listed=2` (printed, not asserted); test_config_live's selftest and attestation functions passed (deleted-record counter 418)."
    - "2026-11-27 (review fixes), the record run repeated on the final code, under flock (scratchpad step010/fix/live/it_virtual.log + LastTest.it_virtual.log): `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (VIRTUAL_* and EHEM_TEST_* not in the environment) -> `dev: warning: VIRTUAL_EHEM_URL and VIRTUAL_EHEM_PASSPHRASE not in environment — sourcing ./hem.env for device credentials`, `==> target: virtual HEM https://<module>.playground.ence.do`; 21 x `[firmware-gate] target firmware \"Encedo nGINE FW v1.3.1-sim\" (1.3.x) — OK` (the gate's probe now with no_auto_checkin); the same 8 pass and 13 fail, at exactly the record run's failure sites (file:line lists identical); 257.3 s; ./dev exited 8. Neither passphrase nor the physical unit's host name occurs in either log (grep counts 0)."
    - "2026-11-27, test_checkin_live on the virtual HEM both ways, under flock (scratchpad step010/live/checkin_both.sh / .log): EHEM_TEST_HOSTNAME unset -> pass; EHEM_TEST_HOSTNAME = the module's configured host name (as its config reported on 2026-11-26) -> pass. The check-in answered status OK without a newcrt chain both times (`harvest: current_serial=(absent) newcrt_chain=(absent)`), so the leaf comparison had nothing to compare on this module; the rule itself is unit-proven (test_live_gate). test_config_live's both-ways run waits for STEP-M14-080 (devid), as the DoD says. Same session, the TLS peer: `openssl s_client` -> Let's Encrypt YE1, CN playground.ence.do, SAN *.playground.ence.do + playground.ence.do, TLSv1.3 TLS_AES_256_GCM_SHA384; ALPN offer h2,http/1.1 -> http/1.1 (a first look for STEP-M14-190)."
    - "2026-11-27 (review fixes), verification matrix on the final tree: `./dev test` 39/39 (test_live_gate green); `./dev ci` — gcc 39/39, clang 39/39; `./dev ci --openssl` — gcc 39/39, clang 39/39; `./dev test asan` 39/39; the seven gates green on every leg; no compiler warning in any log (scratchpad step010/fix/dev_test_ut.log, ci.log, ci_openssl.log, asan.log). MinGW cross, the flags below, clean for all 25 sources that include integration_env.h (21 integration, 3 disruptive, tests/unit/test_live_gate.c). `python3 -I scripts/trace/trace_gen.py` (summary, TRACE.md not written): no broken anchors, no orphan tags, 77 distinct tagged IDs, REQ-TEST-008 / 009 not under 'unimplemented approved' (the one transition candidate, REQ-TEST-007 'verified but no test tag', is attended-only by nature and predates this step)."
    - "2026-11-27, verification matrix (before the review fixes): `./dev ci` — gcc 39/39, clang 39/39 (system wolfSSL 5.6.6); `./dev ci --openssl` — gcc 39/39, clang 39/39; `./dev test asan` 39/39; `./dev test` 39/39 (unit only); the gates green on every leg — export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer; every TU compiled under -Wall -Wextra -Werror without a warning (scratchpad step010/ci.log, ci_openssl.log, asan.log, dev_test_ut.log). MinGW cross `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -Wformat=2 -Iinclude -Isrc -Itests/support -fsyntax-only` (the host's cmocka.h copied alone into a scratch include dir) clean for test_checkin_live.c, test_config_live.c, test_system_live.c, test_keymgmt_live.c, test_notify_session_live.c, test_ext_pair_live.c, test_ext_login_live.c, test_logger_live.c, test_auth_live.c and tests/unit/test_live_gate.c. Trace generator summary run (no OUT, TRACE.md not written): no broken anchors, no orphan tags, 77 distinct tagged IDs; REQ-TEST-008 / 009 have left 'unimplemented approved'."
    - "2026-11-27, REQ-TEST-009 grep: `git grep -n 'my.ence.do' tests/integration tests/disruptive` -> one line, a comment — tests/integration/test_config_live.c:57 (the factory defaults PPA my.ence.do / EPA _unknown_.cloud.ence.do, OAS 42); no assertion or comparison. `assert_non_null(ver->blv)` and the `listed > 0` / `listed == total` inventory pins are gone. `ehem_test_reboot_if_requested()` is called only by ehem_require_test_url() (git grep)."
  notes: "Gate: `ehem_test_require_firmware()` in tests/support/integration_env.h (`implements: REQ-TEST-008`; the classifier `ehem_test_fw_is_13x` likewise), called by `ehem_require_test_url()` after the unset-URL skip and before the reboot-each hook; one ehem_system_version(), no token, on a context with ehem_test_ctx()'s options — the new `ehem_test_options()` (TLS mode from EHEM_TEST_INSECURE / EHEM_TEST_CACERT, the pace), which ehem_test_ctx() and ehem_test_ctx_timeout() now share — and `no_auto_checkin = 1` (review fix: on an ehem_test_ctx() context an expired device certificate made the probe run the SDK's check-in recovery — device GET, cloud POST, then a mutating device POST — before fwv was read; now it is a TLS failure, exit 1 with the rc, the detail and a hint (refresh the certificate with a check-in, or EHEM_TEST_ANY_FIRMWARE=1 for a target known to be on 1.3.x), and nothing else is sent; REQ-TEST-008 rev 2, record only, names the probe context). On a pass one stderr line names the fwv; refusal, a failed context or a failed GET exit 1 with the reason (rc + ehem_last_error message). `EHEM_TEST_ANY_FIRMWARE=1` (exactly \"1\") prints the note and sends nothing. `ehem_require_disruptive()` still skips (77, no request) without EHEM_ALLOW_DISRUPTIVE=1 and reaches the gate through ehem_require_test_url(). For encedo-hem-tool's decomposition: its live suites include this header from the SDK submodule and inherit the gate (and EHEM_TEST_HOSTNAME) at their pin bump; the header stays public-API-only. Identity: `ehem_test_hostname()` (`implements: REQ-TEST-009`) and `ehem_test_cert_name_matches()` (the device's newcrt rule: firmware Firmware/src/misc.c:1593 tls_cert_check -> wolfSSL CheckHostName with WOLFSSL_LEFT_MOST_WILDCARD_ONLY at tag 1.3.1, OAS 1935-1939); test_checkin_live compares the leaf CN with EHEM_TEST_HOSTNAME, else with ehem_system_config()'s hostname from its own login in the same run (needs the passphrase; until STEP-M14-080 the config call fails on devid and the check is skipped with the reason on stderr), and skips with a note for a CN-less (SAN-only) leaf — ehem_cert_info carries subject_cn only. test_checkin_live's header now `verifies:` REQ-TEST-009 too. Live-file review (REQ-TEST-009; F = fixed here, J = justified / left to its owner): test_system_live F (`blv` printed, OAS 1644-1647); test_checkin_live F (leaf pin); test_config_live F (host-name pin; the EPA-404 attestation branch kept — the build is read from the device's 404, allowed by the REQ's build-variant bullet; comment updated, 1.3.1 serves it on every build, OAS 2571, STEP-M14-260 revisits; the selftest asserts fls_state 0 / selftest_ts / repo stats are device-reported health, not identity) — the devid assert/print J -> STEP-M14-080; test_keymgmt_live F (envelope only, inventory printed); test_keymgmt_mutate_live, test_keymgmt_search_live J (own EHEMTEST keys only; search's fw-1.2.2 no-match note -> STEP-M14-100); test_keymgmt_get_live, test_update_import_live, test_wrap_live, test_derive_live, test_sign_live, test_verify_live, test_ecdh_live, test_hmac_live, test_cipher_live, test_pqc_live J (own keys only; their 1.2.2 behaviour pins and comments are API-contract pins rewritten by STEP-M14-100 / 110 / 070 / 120 / 050 / 040 / 170 / 060 / 220 / 030); test_notify_session_live, test_ext_pair_live, test_ext_login_live F (double reboot) and J (ext_pair get-descr pin, ext_login devid -> STEP-M14-150); test_logger_live F (the PPA presumption in the comments — the build is read from the 404 -> skip; `total >= 1` is the run's own audit events) and J (raw-nonce proof, 406 FR_LOCKED -> 409: STEP-M14-180); test_auth_live F (the '~8%-fast RTC' ordering note reworded: the check-in resyncs whatever drift the target has, no clock offset or speed assumed; TTL >= 3000 rests on the SDK's own now+3600 request within the 12 h cap, not on a unit); disruptive: test_storage_live J (1.2.2 UB rationale and the PPA-only route read from the device -> STEP-M14-180), test_notify_register_live J (broker + ext/init, no identity), test_keygen_matrix_live J (1.2.2 vocabulary, stall quarantine and TCP-close retry rationale -> STEP-M14-100). Header lines 'against the real dev-machine HEM' -> 'the configured live HEM (EHEM_TEST_URL)' in eleven files; ehem_test_keys.h's label comment names the SDK cap 32 and 1.3.1's 1..64 (OAS 11397-11404; fw 1.2.2 31 as history); tests/disruptive/CMakeLists.txt's 1.2.2 placement rationales left to STEP-M14-100 / 180. Reboot-each: the second calls in test_notify_session_live, test_ext_pair_live and test_ext_login_live removed (main() comment: skip, gate, optional reboot); the failure message names the real bound (180 s / 180 status probes, with the probes and seconds used); the header comments describe 1.3.1 (RSWDT at 16 s, main.c:331-338 / :1820; a reboot ends every bearer on the module, OAS 216-221; a diagnostic, never on a shared module). The reboot path itself was not run live (the virtual HEM is a shared module; the stub proof shows the gate stops it first). ./dev: `select_virtual_target` (sources hem.env when it exists and VIRTUAL_EHEM_URL or VIRTUAL_EHEM_PASSPHRASE is missing from the environment, then puts the environment's own values back on top, so each variable comes from the environment, else hem.env — review fix, before it read hem.env only for a missing URL; warns when EHEM_TEST_CACERT, EHEM_TEST_INSECURE or EHEM_TEST_HOSTNAME is set, which pass through unchanged as REQ-BUILD-004 rev 6 requires — review fix; the override warning compares with the caller's EHEM_TEST_URL captured before sourcing, so hem.env's own physical-unit value never triggers it); `--virtual` on ut / asan / no suite is a usage error; the usage text, the completion word list and the header comment gained it; the old usage text's stray 'and EHEM_ALLOW_DISRUPTIVE=1' under --reboot-each moved to -d. Defaults EHEM_TEST_REPEAT (3 attempts: ctest `--repeat until-pass:3`) and EHEM_TEST_PACE_MS (150) unchanged; tests/README.md's wording of EHEM_TEST_REPEAT (it read like a mode string) corrected in review. Docs: tests/README.md 'Running integration tests' / 'Running disruptive tests' rewritten (virtual HEM how-to, variables table, the gate with its rule, message and override, EHEM_TEST_HOSTNAME, reboot-each as a diagnostic) + the label table; README.md's test-label paragraph and the ./dev block point there; docs/FW-1.3.1-DIFFERENCES.md created — purpose and precedence, six rows (fwv, the logger-key proof, status hostname, the attestation issuer, the TLS front end, the OAS-internal post-init busy conflict settled by the firmware source), the 2026-11-26 baseline (21 binaries, 8 / 13, the nine root causes and N1-N10 with their owning steps), the 2026-11-27 record run, and the open probes (plain HTTP / 418 and the 7300 B 413: STEP-M14-030; HTTP/2 via ALPN: STEP-M14-190; defrag: STEP-M14-250). Findings only — the raw wire logs and the config body stay in the scratchpad; the module's host name is not written into the repository. Not done here: TRACE.md regeneration and REQ status changes (the lead, at the trace regeneration); REQ-BUILD-004's first original criterion (every command from a fresh checkout — not re-run from a fresh clone; `install-dependencies` not exercised because scripts/install-deps-linux.sh runs `sudo apt-get update` before any prompt); its shellcheck criterion is ticked, with the MSYS2 half deferred to the next Windows session as the criterion allows; GCC 16 / clang 21 not available on the host this session (no gcc16 / clangscan environment found) — the new code was reviewed by hand for -Wuninitialized-const-pointer (every pointer passed as an out-parameter is initialised) and -Wextra string-initialisation patterns. Review fixes (2026-11-27): the gate's probe context (above); `./dev --virtual` per-variable hem.env fallback and the pass-through warning (above); test_live_gate's wildcard vector neutral; tests/README.md (the --virtual sourcing rule and pass-through warning, the expired-certificate case of the gate, EHEM_TEST_REPEAT); REQ-TEST-009 rev 2 and REQ-TEST-008 rev 2, both record only (009: the front end need not carry the module's configured name — on this module the configured name equals the URL host, as the difference log records; 008: the probe context); REQ-BUILD-004's shellcheck criterion ticked. Found in passing, not this step's (pre-existing SDK defect, REQ-NET-005's recovery path): src/proto_common.c:176-178 passes ehem_last_error(ctx)->message — the context's own err_message buffer — as a %s argument to ehem_ctx_fail(), which vsnprintf()s into that same buffer (overlapping source and destination, undefined behaviour; the control probe printed a garbled, nested 'automatic check-in recovery failed: …' detail). proto_auth.c:302-312 / :586-596 and proto_ext.c:352-362 copy the message out first ('no aliasing'); proto_common.c does not. Reported to the lead for an owning step."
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
run sends (unauthenticated, read-only — L4); the probe's context has the
SDK's automatic check-in recovery off (`no_auto_checkin`, added in review),
so an expired device certificate cannot start a check-in — whose last leg
is a mutating device POST — and is a TLS failure (exit 1) instead.
`ehem_require_disruptive()` reaches the gate through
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
`http://127.0.0.1:<port>`). `EHEM_TEST_REPEAT` (3 attempts, until-pass:3) and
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
Encrypt `*.playground.ence.do` — the TLS peer is the front end; the URL
host turned out to equal the module's configured host name, which in general
it need not); the OAS-internal post-init-busy conflict (OAS 966-967 vs 157-166;
firmware `misc.c:154-167` blocks every endpoint except status/version) —
and the open probes for later steps (plain HTTP / 418 and the 7300 B 413:
STEP-M14-030; HTTP/2 via ALPN at the front end: STEP-M14-190; defrag routes:
STEP-M14-250). The study's raw wire logs stay in the scratchpad (they carry
the device config body); the log carries findings only.

*Size:* M.

**Definition of done**
- [x] Gate in `ehem_require_test_url()`, before the reboot-each hook: exit
      77 unchanged (no request) when `EHEM_TEST_URL` is unset; exit 1 with
      the message for a non-1.3.x `fwv`, and with the rc and detail for a
      failed version GET (a closed local port: exit 1, not 77);
      `EHEM_TEST_ANY_FIRMWARE=1` prints its note and sends nothing;
      `implements: REQ-TEST-008` at the gate.
- [x] `tests/unit/test_live_gate.c` green with the listed vectors
      (`verifies: REQ-TEST-008`).
- [x] Refusal shown against a local stub serving `fwv`
      `Encedo nGINE FW v1.2.2-DIAG`: every integration and disruptive binary
      exits 1 with the message naming v1.2.2-DIAG and 1.3.x and the stub
      sees only `GET /api/system/version` — also with
      `EHEM_TEST_REBOOT_EACH=1` (no login, no reboot); with
      `EHEM_TEST_ANY_FIRMWARE=1` the gate sends nothing (scratch script and
      log in the evidence). The physical unit is not contacted.
      *(Re-run on the final header, and added in review over TLS: a valid
      leaf → the same refusal, only the version GET; an expired leaf → exit
      1 with the transport detail and the gate's hint, no HTTP request at
      all — no check-in — also with `EHEM_TEST_REBOOT_EACH=1`.)*
- [x] REQ-TEST-009: `git grep -n 'my.ence.do' tests/integration
      tests/disruptive` shows no assertion (comments and prints only, listed
      in the evidence); the `blv` and TLS-pair inventory pins are gone; the
      live-file review list recorded; `test_checkin_live` run once with
      `EHEM_TEST_HOSTNAME` set to the virtual HEM's configured host name and
      once unset, both green; `implements: REQ-TEST-009` at
      `ehem_test_hostname()` (the `test_config_live` both-ways run waits for
      the `devid` removal of STEP-M14-080, which records it).
- [x] Double reboot: the three second calls removed; the wait message
      matches its bound; the header comments describe 1.3.1 (watchdog,
      token loss on reboot).
- [x] `./dev test it|all --virtual`: env mapping, override warning, the
      target named on stderr without the passphrase, refusal (nonzero, the
      variable names, nothing run) when `VIRTUAL_EHEM_URL` is in neither the
      environment nor `hem.env`, `./dev test ut --virtual` a usage error,
      usage and completion updated; `shellcheck dev` clean; `./dev test it`
      without `--virtual` behaves as before.
- [x] `EHEM_TEST_REPEAT=1 ./dev test it --virtual`: the gate passes on
      `v1.3.1-sim` for all 21 integration binaries; `test_system_live`,
      `test_checkin_live`, `test_keymgmt_live`, `test_keymgmt_mutate_live`,
      `test_keymgmt_search_live`, `test_notify_session_live`,
      `test_derive_live` and `test_auth_live` green; every other result is
      recorded in the difference log's baseline section with its owning step,
      and none fails for a harness or identity-pin reason.
- [x] `docs/FW-1.3.1-DIFFERENCES.md` created (baseline, the known
      differences, the open probes); `tests/README.md` and the
      `integration_env.h` header comment document the gate (rule,
      override) and `EHEM_TEST_HOSTNAME`.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer); MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for one integration test
      source (the header is compiled on the Windows legs).
- [x] `implements:` tags kept or added for REQ-BUILD-004 (`dev`) and
      REQ-TEST-005 (`dev:230`, the reboot helper); REQ-TEST-008 / 009 /
      BUILD-004 / TEST-005 criteria ticked with evidence; TRACE regenerated
      (`scripts/trace/trace_gen.py requirements/TRACE.md`, prose in
      `scripts/trace/trace_cfg.py`).
      *(2026-11-27, status: the tags hold — `implements: REQ-BUILD-004`
      dev:5, `implements: REQ-TEST-005` dev:286, `implements: REQ-TEST-009`
      integration_env.h:72, `implements: REQ-TEST-008` :210 / :269; the
      criteria this step can prove are ticked, the rest open with their
      reason (REQ-TEST-009's test_config_live both-ways run → STEP-M14-080;
      REQ-BUILD-004's fresh-checkout criterion; the physical validations →
      STEP-M14-310; REQ-TEST-005's were ticked before); the generator's
      summary on the final tree is clean (evidence). Unticked until the
      TRACE regeneration itself, which §5.4 step 8 places after the move
      to `done/` — the lead's `[STEP-M14-010] done; TRACE` commit, with
      trace_cfg.py's prose and the status transitions.)* *(2026-11-27, done
      commit: REQ-TEST-008 / 009 approved → implemented, REQ-BUILD-004
      needs-reverify → implemented; the open criteria are carried by
      STEP-M14-080 (REQ-TEST-009), STEP-M14-300 (REQ-BUILD-004) and
      STEP-M14-310 (REQ-TEST-008 / 009), each listing the REQ; TRACE
      regenerated.)*
