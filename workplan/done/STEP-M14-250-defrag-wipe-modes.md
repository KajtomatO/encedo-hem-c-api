---
id: STEP-M14-250
title: "Defrag and wipe modes — ehem_system_defrag_check (typed reclaim report), ehem_system_defrag_start (202 → started + token cache dropped, 200 → not started, 409 with report → STATE), ehem_system_wipeout(ctx, mode) with EHEM_WIPE_CLASSIC or EHEM_WIPE_FACTORY with the 1.3.1 facts (400 refusal, FLS, http://, /tmp TLS kept)"
milestone: M14
implements: ["REQ-SYS-016", "REQ-SYS-017", "REQ-SYS-014", "REQ-SYS-022"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080"]
evidence:
  commits: ["2f7efa4", "615189a"]   # start; the implementation (defrag check / start, the wipe modes; cherry-picked from m14/250 — the run was resumed once after a usage-limit stop); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), new tests/unit/test_defrag.c 16/16 (`verifies: REQ-SYS-016, REQ-SYS-017`, registered in tests/unit/CMakeLists.txt): check — test_check_oas_example (OAS 3987-3998: all eleven members, one GET /api/system/defrag/check with a bearer and no body, a clean success state), test_check_optional_members (a 1.3.0-shaped report → broken / broken_size -1, reserved NULL; a minimal report → every optional number -1, an unknown reserved passed through, a non-number broken read as absent, unknown members ignored), test_check_required_members (nine rows: keys / deleted / invalid / reclaimable missing or of another JSON type → PROTOCOL / 200 naming the member, *out NULL), test_check_not_an_object (array, malformed, empty 200 → PROTOCOL / 200 with the exact detail), test_check_statuses (403 → SCOPE_DENIED naming system:config, 409 → STATE, 503 → STATE with the exact reclaim-RAM message, 500 → DEVICE), test_check_null_args (NULL ctx / out → ARG with zero requests, the previous 409 replaced); start — test_start_202_report_drops_cache (the OAS report, the exact GET, the next ensure-token runs a fresh auth/token GET + POST: 3 → 5 requests), test_start_202_empty_and_out_null (202 empty → started, *out NULL; out NULL; a 202 with an unreadable report → still OK / started; the cache dropped each time), test_start_200_not_started (report / empty / out NULL, cache kept, one login), test_start_409_report (STATE / 409, the payload byte-identical, 'reclaim refused: 2 records fail the record check', cache kept), test_start_refusals (409 empty and non-report 409 → the table's STATE detail and payload, 503 → STATE with the reclaim-RAM detail, 500 → DEVICE, 403 → SCOPE_DENIED; started false / *out NULL each), test_start_unreadable_200_and_other_2xx (an unreadable 200 report → PROTOCOL, 201 / 204 → PROTOCOL 'unexpected HTTP'), test_start_null_args, test_any_2xx_variant (ehem_proto_request_raw: empty 200 / 202 → PROTOCOL; ehem_proto_request_any_2xx: empty 200 / 202 → OK, body NULL, the status; a body with its status; the path's own 409 → STATE, body NULL, status 409; a login-challenge 503 → STATE, status 0), test_auth_layer_failure_keeps_detail (a 503 of the login challenge for check and start → the shared soft-brick detail, one request to /api/auth/token, no reclaim-RAM text — fails when the origin check is removed; a challenge 409 with a report → no 'reclaim refused', an outcome guard only), test_free_null_safe"
    - "2026-11-27, unit, tests/unit/test_config.c 37/37 (`verifies: REQ-SYS-014, REQ-SYS-022` added to the header list): test_wipeout_200_drops_session (EHEM_WIPE_CLASSIC: exactly {\"wipeout\":true}, length asserted, POST /api/system/config with a bearer, clean success state, session and credential gone), test_wipeout_factory_body (exactly {\"wipeout\":\"factory\"}; 200 drops the session; 400 / 403 / 409 → ARG / SCOPE_DENIED / STATE with the session intact; the 403 names system:config), test_wipeout_400_refused (the 1.x 406 test, now 400 → ARG), test_wipeout_bad_mode (modes 2 / -1 / 7 → ARG, http_status 0, the mode named, zero requests; a previous 409 and its payload replaced), test_wipeout_403, test_wipeout_409_state, test_wipeout_401_reacquire (one re-acquire + resend of the same body on a fresh connection → AUTH_FAILED / 401, 6 requests), test_wipeout_over_http (both modes sent on an http:// context), test_wipeout_other_2xx (an empty 204 for either mode, a 202 / 201 with a body → PROTOCOL 'unexpected HTTP <n>' with the status and the body as payload, the session kept); tests/unit/test_status_map.c 9/9 (test_http_context_tls_only_paths calls the two-argument wipeout)"
    - "2026-11-27, verification matrix before the review fixes, after `./dev clean --all`: `./dev ci` — gcc 42/42, clang 42/42; `./dev ci --openssl` — gcc 42/42, clang 42/42; `./dev test asan` 42/42 (ASan / LSan clean); on every leg export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; no compiler warning in any log (scratchpad step-m14-250/ci_gcc_clang.log, ci_openssl.log, asan.log). MinGW x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only: src/proto_system.c, src/proto_common.c, tests/unit/test_defrag.c, test_config.c, test_status_map.c, tests/integration/test_defrag_live.c, tests/disruptive/test_defrag_start_live.c (cmocka.h from scratchpad step010/mingw-inc) and include/ehem/system.h alone — 8/8 clean (step-m14-250/mingw.sh, mingw.log)"
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock; single binaries through step-m14-250/run_virtual.sh): test_defrag_live alone 12:56Z green (used 1158480, keys 2, deleted 2141, deleted_size 1158116, invalid 0, duplicates 0, reclaimable true, reclaimable_size 1158116, broken 0, broken_size 0, reserved idle; a second call unchanged); the disruptive test_defrag_start_live ONCE with EHEM_ALLOW_DISRUPTIVE=1, 12:56Z, green — outcome STARTED: an EHEMTEST AES256 key created, check reclaimable true (keys 3, deleted 2141) → defrag_start EHEM_OK, started true, the report returned (reclaimable = started asserted) → the module answered from a new instance at the first status probe (~1 s, uptime 1, no defrag / keystore member) → check after used 524, keys 3, deleted 0, reclaimable false → the key listed with the same KID and label; teardown deleted it (live_defrag_check.log, live_defrag_start.log)"
    - "2026-11-27, `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the lock, 13:16-13:25Z (gcc, wolfSSL 5.6.6, 23 binaries): 19 pass / 4 fail — test_defrag_live green (deleted 1 after the reclaim); the failures are the STEP-M14-120 ones at the same lines (test_update_import_live:165/178/207, test_wrap_live:129/153/246, test_logger_live:52, test_ecdh_live:124/161/195); test_defrag_live alone afterwards green (deleted 127, deleted_size 71272, reclaimable true, keys 2 — no residue) (it_virtual.log, live_defrag_check_after_suite.log)"
    - "2026-11-27, after the review fixes, verification matrix after `./dev clean --all` (13:52-13:54Z; then once more on the final sources after comment-only edits, 13:58-14:07Z — `./dev ci --openssl`, `./dev test asan`, MinGW, `./dev ci` — with the same results: fix2_ci_openssl.log, fix2_asan.log, fix2_mingw.log, fix2_ci_gcc_clang.log): `./dev ci` — gcc 42/42, clang 42/42; `./dev ci --openssl` — gcc 42/42, clang 42/42; `./dev test asan` 42/42 (ASan / LSan clean); export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; no compiler warning in any log (step-m14-250/fix_ci_gcc_clang.log, fix_ci_openssl.log, fix_asan.log); unit binaries alone: test_defrag 16/16, test_config 37/37, test_status_map 9/9; MinGW -fsyntax-only 8/8 clean (the same seven files and system.h alone; fix_mingw.log). Mutation check: with the origin check in defrag_failure removed, test_auth_layer_failure_keeps_detail fails (test_defrag.c:871); restored byte-identical"
    - "2026-11-27, after the review fixes, live on the virtual HEM (`v1.3.1-sim`, under the hem.lock, run_virtual.sh): test_defrag_live alone 13:54:20Z green (used 137180, keys 2, deleted 233, deleted_size 136816, invalid 0, reclaimable true, broken 0 / broken_size 0 asserted for the reported firmware 1.3.1, a second call unchanged); the disruptive test_defrag_start_live with EHEM_ALLOW_DISRUPTIVE=1 ONCE more, 13:54:32Z, green — outcome STARTED again: check keys 3 / deleted 233 / reclaimable true → EHEM_OK, started true, the report returned → a new instance at the first probe (~1 s, uptime 1, no defrag / keystore) → check after used 524, keys 3, deleted 0, reclaimable false → the EHEMTEST key with the same KID and label, deleted by the teardown; test_defrag_live right after 13:54:55Z green (keys 2, deleted 1, reclaimable false) (fix_live_defrag_check.log, fix_live_defrag_start.log, fix_live_defrag_check_after.log)"
    - "2026-11-27, after the review fixes, `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the lock, 13:57-14:07Z (gcc, wolfSSL 5.6.6, 23 binaries): 19 pass / 4 fail — test_defrag_live green; the same four failures at exactly the lines of the earlier run and of STEP-M14-120 (test_update_import_live:165/178/207, test_wrap_live:129/153/246, test_logger_live:52, test_ecdh_live:124/161/195): the request core's refusal-status change altered no other binding's outcome (fix_it_virtual.log)"
    - "2026-11-27, attended script dry run, read-only phases only (no grant set): `attended_wipe.sh preflight` (fwv -sim guard, status, login, config; the personalisation saved 0600 in step-m14-250/attended/) and `observe` (status over the https URL and over http:// — `https` true; GET /api/auth/init on the initialised module → 409); the mutating phases refuse without ATTENDED_WIPE_GRANT=yes (checked, no device contact). No wipe and no init ran (L14)"
  notes: "Resumed run: the previous implementer was cut off after the 12:56Z live runs; its working-tree changes were reviewed and kept (one test strengthened: test_wipeout_bad_mode now proves the previous error is replaced) and the whole matrix re-run. Review fixes (a fixer pass after the reviewers' nine findings, all verified and fixed): (1) the API-GUIDE status-table row split — ehem_system_wipeout: a 200 with or without a body; ehem_system_defrag_start: 202 / 200, another 2xx or an unreadable 200 report → PROTOCOL; (2) the reclaim details only for the route's own reply — request_core now reports the status of the path's own refusal through ehem_proto_request_any_2xx's status_out (0 when the request was never answered: precheck, the bearer acquisition and its login challenge, transport, certificate recovery), defrag_failure relabels only on that status, and defrag_check moved onto the variant for it (an empty 2xx still PROTOCOL); a login-challenge 503 keeps the shared soft-brick detail; (3) ehem_system_wipeout accepts only the firmware's 200 (another 2xx → PROTOCOL 'unexpected HTTP <n> to the wipe (200 expected)', session kept — REQ-SYS-014's 'on a 200 reply'); (4) both live tests exit EHEM_SKIP_EXIT (77, CTest 'Skipped') after a 404 instead of cmocka's skip() exit 0; (5) system.h / API-GUIDE / REQ-SYS-014 no longer claim the SDK can wipe under a remote lock: the handler has no FLS check, but under FLS 0x40 the user login is refused (401) until power-up and the SDK has no master login, and a soft brick (0x80) answers 503 (OAS 710-711, 1918-1922, 2167-2168; api_auth.c:436) — REQ-SYS-014's device-facts bullet clarified (record only, no meaning change: its revision bump is the lead's at done); (6) test_defrag_live asserts broken / broken_size >= 0 only when ehem_system_version() reports 1.3.1 or later (-1 accepted on 1.3.0). Because src/proto_common.c, src/proto_system.c and test_defrag_start_live.c changed after the 12:56Z runs, both live binaries ran again at 13:54Z (the disruptive one once more, outcome started again) and the integration suite again (see the evidence). Public API (D17): include/ehem/system.h — typedef enum ehem_wipe_mode { EHEM_WIPE_CLASSIC = 0, EHEM_WIPE_FACTORY = 1 }; ehem_system_wipeout(ctx, ehem_wipe_mode mode) (signature change; the comment rewritten: both bodies, what each erases, /tmp TLS kept on a classic PPA wipe, the factory disk format and the web UI, EPA as classic, HTTPS before / after the re-init, ehem_tls_recover / ehem_device_init / ehem_system_checkin, FLS and http:// allowed, 400 → ARG, 403, 409, the session drop); the 'Key-storage reclaim' section: ehem_defrag_report (eleven members, -1 / NULL when absent), ehem_system_defrag_check, ehem_system_defrag_start (DISRUPTIVE, the outcomes), ehem_defrag_report_free; the keystore and ehem_tls_recover comments corrected. Code: src/proto_common.c — the shared path is now request_core behind ehem_proto_request_raw (unchanged: an empty 2xx is PROTOCOL) and the new internal ehem_proto_request_any_2xx (any 2xx with or without a body is success, the status returned — and on a failure the status of the path's own refusal, 0 when no reply to the path arrived; src/proto_common.h); src/proto_system.c — ehem_system_wipeout on the variant (the 406-sentinel comment gone; the 1.x http_status == 200 re-check replaced by status != 200 → PROTOCOL with the session kept), parse_defrag_report (tolerant: keys / deleted / invalid / reclaimable required, PROTOCOL naming the member), parse_defrag_body, defrag_failure (keyed on the route's own reply status: its 503 → the reclaim-RAM detail; a start 409 whose payload has invalid > 0 → 'reclaim refused: <n> records fail the record check', payload kept; rc always the table's), the two bindings (bare ARG only for ctx NULL, then clear-error, then ehem_ctx_fail — the STEP-M14-190 pattern; no secrets involved), ehem_defrag_report_free. Exports: the three names in tests/unit/exports_baseline_2.0.txt (sorted). Docs: API-GUIDE status-table rows, the 'Upgrading a device to firmware 1.3.1' procedure, the system index rows, three 'Migrating from 1.x' rows (wipeout signature; 406 → 400 and the 1.3.1 effects; the reclaim); tests/README.md lists the fourth disruptive test. Live tests: tests/integration/test_defrag_live.c (read-only, integration label, a 404 → skip with the reason and exit 77; broken / broken_size required from 1.3.1) and tests/disruptive/test_defrag_start_live.c (disruptive label, ehem_require_disruptive, a 404 → exit 77, the restart wait = a new instance within 180 s / 180 probes >= 1 s apart, the EHEMTEST sweep and teardown). Difference log: three rows (defrag/check, defrag/start, the N8 churn after the reclaim — about 70 KB of holes per suite run), the STEP-M14-250 run section, the open-probe item closed. Wipes (REQ-TEST-007, L14): not run; the attended criteria of REQ-SYS-014 and REQ-SYS-022 stay open with 'attended run by the lead (session grant) or STEP-M14-310'. Hand-off: scratchpad step-m14-250/attended_wipe.sh + attended_wipe.c — virtual HEM only (refuses the physical URLs and any fwv not ending in -sim), every phase under hem.lock, mutating phases only with ATTENDED_WIPE_GRANT=yes (and a typed confirmation on a tty); `run` = preflight → classic wipe (or --factory) → observe (status over https and http://, the auth/init challenge) → check-in → observe → ehem_device_init with the same passphrase, the saved personalisation and policy raw_ecdh_enabled | pubkey_in_search | pubkey_in_list → format wait / reboot if required → verify (login, policy read back, a second init → STATE); it refuses to start before STEP-M14-140 has added ehem_init_params.policy (ATTENDED_ALLOW_PRE_140=1 overrides) so the shared module is never left wiped; the re-init generates a NEW master mnemonic into attended/master_mnemonic.txt (0600, never printed — the original master secret of the module is not in hem.env); `tls-recover` only if HTTPS does not answer afterwards. Cross-repo (record): encedo-hem-tool c/src/wipe.c calls ehem_system_wipeout(ctx) → (ctx, EHEM_WIPE_CLASSIC) with a factory option for a change of owner; a defrag command is the tool's choice. Not in this step: KNOWN-ISSUES' 1.2.2 TLS-after-wipe item and docs/COVERAGE.md's 1.1.0 wipeout note (STEP-M14-270's sweep)."
reopened: []
cancelled: null
---

**Goal:** the key-storage reclaim and the wipe modes are bound (D17).
`ehem_system_defrag_check` returns the dry-run reclaim report as a typed,
caller-owned struct; `ehem_system_defrag_start` requests the reclaim and
reports whether it was started (202: the device reboots, the context's token
cache is dropped), not needed (200), or refused (409 with the report →
EHEM_ERR_STATE, the report JSON kept in `ehem_last_error()->device_payload`).
`ehem_system_wipeout(ctx, mode)` sends the
classic (`true`) or the factory (`"factory"`) wipe, refuses any other mode
client-side, maps the device's refusal (400) to EHEM_ERR_ARG, and documents
the 1.3.1 behaviour: works in an FLS state and over `http://`, a PPA classic
wipe keeps the `/tmp` TLS files, a factory wipe formats the internal disk.
The reclaim start is tested under the `disruptive` label; the wipes stay
attended-only (REQ-TEST-007).

**Notes:**

*Device facts* —
- `GET /api/system/defrag/check` (new in 1.3.0, DEV-437; OAS 3946-4014;
  SystemOpsDefragReport 11169-11216; firmware `api_system.c:3280-3336`): a dry
  run, nothing written; report {used, keys, deleted, deleted_size, invalid,
  duplicates, reclaimable, reclaimable_size, broken, broken_size (1.3.1,
  DEV-521), reserved idle | ours | erased | foreign}; check order 409 (install
  / disk format) → 409 (not initialised) → 401 → 403 (exactly `system:config`)
  → 409 (key storage not ready) / 503 (about 144 KB of RAM not free now — retry)
  / 500 → 200 (OAS 3969-3976, 4005-4014); all builds, plain HTTP allowed, no
  FLS check, not audited, holds the key-storage lock. Example OAS 3988-3998.
- `GET /api/system/defrag/start` (OAS 4016-4115; `api_system.c:3341-3396`):
  409 in any FLS state first, then the check's access; 409 with the report
  when `invalid` > 0; 200 + report when nothing is reclaimable; 500 when the
  REQUEST entry is not written; 202 + report (`Connection: close`) and a
  restart about 2 s later — the reclaim runs at boot, keys in broken ranges
  are lost, the others keep their KIDs (OAS 4021-4045, 4055-4063, responses
  4068-4115); a repeated call while pending → 202 again; no body when the
  report could not be allocated. A reboot invalidates every bearer
  device-wide (OAS 216-221).
- Wipe (`POST /api/system/config` `wipeout`, OAS 2318-2328, 10547-10558;
  `api_system.c:1613-1643`): `true` = configuration (with its RESERVED copy)
  and key flash erased, `/x509` and `/app` emptied, `/tmp` kept on PPA (the TLS
  files of the device domain — HTTPS starts again after the wipe; 1.3.1,
  DEV-519); `"factory"` = the same plus the internal-disk format on PPA (the
  web UI must be uploaded again; EPA same as `true`); 200 with an empty body,
  the wipe 2 s later, then a reboot; `false` or another string → 400 (was
  406); works in an FLS state (1.3.1) and over plain HTTP; exact
  `system:config`, role U / M. After a 1.3.1 upgrade the old key storage is
  unreadable, so the device is wiped over HTTP (OAS 452-463) — the path
  STEP-M14-310 takes.

*Public API (D17)* — `include/ehem/system.h`:
- `typedef struct ehem_defrag_report { int64_t used, keys, deleted,
  deleted_size, invalid, duplicates; bool reclaimable; int64_t
  reclaimable_size, broken, broken_size; char *reserved; }
  ehem_defrag_report;`
  `EHEM_API ehem_rc ehem_system_defrag_check(ehem_ctx *ctx, ehem_defrag_report
  **out);` `EHEM_API ehem_rc ehem_system_defrag_start(ehem_ctx *ctx, bool
  *started, ehem_defrag_report **out /* may be NULL */);` `EHEM_API void
  ehem_defrag_report_free(ehem_defrag_report *r);`
- `typedef enum ehem_wipe_mode { EHEM_WIPE_CLASSIC = 0, EHEM_WIPE_FACTORY }
  ehem_wipe_mode;` `EHEM_API ehem_rc ehem_system_wipeout(ehem_ctx *ctx,
  ehem_wipe_mode mode);`

*Code* — `src/proto_system.c`:
- `parse_defrag_report`: tolerant (ARCHITECTURE §6) — `keys`, `deleted`,
  `invalid`, `reclaimable` required (PROTOCOL otherwise); the other integers
  −1 when absent, `reserved` NULL when absent, an unknown `reserved` string
  passed through; a missing required member or a non-boolean `reclaimable`
  → PROTOCOL naming the member (REQ-SYS-016's set).
- `ehem_system_defrag_check`: NULL ctx / out → ARG, no I/O; GET, scope
  `system:config`; 409 → STATE, 503 → STATE with the detail "device has not
  enough free RAM for the reclaim check now (retry later), or it is remotely
  locked" (REQ-SYS-016's text; the D2 table maps 503 to STATE, L3), 403 →
  SCOPE_DENIED, 500 → DEVICE, a 200 without a JSON object → PROTOCOL.
  `implements: REQ-SYS-016`.
- `ehem_system_defrag_start`: NULL ctx / `started` → ARG, no I/O (`out` may
  be NULL); 202 → EHEM_OK, `*started = true`, the report parsed when a body
  came, `ehem_auth_invalidate(ctx, NULL)` (like `ehem_system_reboot`,
  :736-764); 200 → EHEM_OK, `*started = false`, report, cache kept; 409 with
  a report body → EHEM_ERR_STATE, http_status 409, the report JSON kept in
  `ehem_last_error()->device_payload`, detail "reclaim refused: <invalid>
  records fail the record check"; an empty 409 → STATE, 503 → STATE with the
  reclaim-RAM detail, 500 → DEVICE, 403 → SCOPE_DENIED. On every return
  other than EHEM_OK, `*started` is false and `*out` NULL (REQ-SYS-017).
  An empty 2xx is accepted through an internal variant of the request call
  that returns the status for an empty 2xx body (study item empty-2xx-helper;
  today an empty 2xx is PROTOCOL and bindings re-check `http_status == 200`,
  e.g. `src/proto_system.c:753, :792`). Header: DISRUPTIVE — reboots and
  rewrites the key storage; keys in broken ranges are lost. `implements:
  REQ-SYS-017`.
- `ehem_system_wipeout` (:770-804): body `{"wipeout":true}` for CLASSIC,
  `{"wipeout":"factory"}` for FACTORY, any other value → ARG with no I/O; the
  "406 sentinel" comment (:795) goes — the refusal is 400 → ARG through the
  table, session kept; success unchanged (session and credential dropped).
  Over `http://` it is sent (STEP-M14-030's pre-check covers only
  `/api/keymgmt/` and `/api/crypto/`). `implements: REQ-SYS-014` (classic /
  the binding), `REQ-SYS-022` (the factory mode).

*Header* — system.h :290-312 rewritten: the modes; afterwards the device is
uninitialised; on PPA the classic wipe keeps `/tmp` TLS (HTTPS answers
before re-init; after `ehem_device_init` + reboot HTTPS needs the keystore TLS
record → `ehem_tls_recover`), the factory wipe removes `/tmp` and the web UI
(HTTP only until re-provisioned); FLS and plain HTTP allowed; 400 → ARG for a
refused value. The defrag section with the report fields and the outcomes.

*Unit tests* — `tests/unit/test_config.c` (`verifies: REQ-SYS-014,
REQ-SYS-022`): `test_wipeout_200_drops_session` (:391-) → body exactly
`{"wipeout":true}`; new `test_wipeout_factory_body` (`{"wipeout":"factory"}`,
scope `system:config`, 200 → session and credential dropped; 400 / 403 /
409 → ARG / SCOPE_DENIED / STATE with the session intact);
`test_wipeout_406_session_intact` (:425-) → `test_wipeout_400_refused` (ARG,
http_status 400, session intact); new `test_wipeout_bad_mode` (mode 2 and −1
→ ARG, zero requests); `test_wipeout_403` (:450) kept; 409 → STATE; an
`http://` context's wipeout is sent. New `tests/unit/test_defrag.c`
(`verifies: REQ-SYS-016, REQ-SYS-017`): the OAS example report (OAS
3987-3998) parsed into every member; a report without broken / broken_size /
reserved → −1 / −1 / NULL; a missing required member or a non-boolean
`reclaimable` → PROTOCOL; scope `system:config`; check 403 / 409 / 503 (the
detail) / 500 mapping, NULL ctx / out → ARG with zero requests; start 202
with a report → started, cache dropped (the next authenticated call runs a
fresh auth/token exchange on the fake transport), 202 empty → OK, started,
`*out` NULL; 200 with a report → not started, cache kept; 200 empty → not
started, `*out` NULL; 409 with a report (`invalid` 2) → STATE, the report
JSON in device_payload, the detail naming 2 records, `started` false, `*out`
NULL; empty 409 / 503 → STATE, 500 → DEVICE, 403 → SCOPE_DENIED; NULL ctx /
`started` → ARG, `out` NULL accepted; the internal empty-2xx variant accepts
an empty 200 / 202 while the plain shared path still reports an empty 200
as PROTOCOL; free NULL-safe.

*Live tests (virtual HEM)* —
- new `tests/integration/test_defrag_live.c` (`ehem_add_integration_test`,
  read-only; `verifies: REQ-SYS-016`): EHEM_OK, keys ≥ 0, deleted ≥ 0,
  invalid 0, `reserved` one of the four values; the report printed and
  recorded in the difference log — the record of the module's append-only
  churn (baseline N8: 316 deleted records at selftest); a 404 (route not
  served by the sim) is logged and leaves the criterion open.
- new `tests/disruptive/test_defrag_start_live.c` (label `disruptive`,
  `ehem_require_disruptive()`; `verifies: REQ-SYS-017`): when the check says
  reclaimable → start → `started`, the device returns (the reboot-each wait
  bound — the test waits until `ehem_system_status` answers again), a later
  check shows fewer deleted records, an EHEMTEST key created before the call
  still lists with the same KID and label; otherwise start → 200, `started`
  false; cleanup per REQ-TEST-003. Run on
  the virtual HEM with `EHEM_ALLOW_DISRUPTIVE=1` (D20, D28) — never in an
  unattended shared run.
- Wipes: no live CTest (REQ-TEST-007, attended-only). Attended evidence: on
  the virtual HEM in a session where the user grants the wipe (D28 covered
  the decomposition session only; L14) — classic wipe, check-in, re-init with
  the same passphrase; the factory wipe only if hem-playground supports the
  disk format — or, without a grant, deferred to STEP-M14-310 as the open
  REQ-SYS-014 / REQ-SYS-022 criteria, recorded in `evidence.notes`. A factory
  wipe of the physical PPA removes its web UI; that run needs the user's
  go-ahead, and if none runs before the release gate the REQ-SYS-022
  criterion stays open with the reason.

*Docs* — API-GUIDE `<ehem/system.h>` rows: `ehem_system_defrag_check`,
`ehem_system_defrag_start`, `ehem_defrag_report`, `ehem_defrag_report_free`,
`ehem_wipe_mode` (`EHEM_WIPE_CLASSIC` / `EHEM_WIPE_FACTORY`); the
`ehem_system_wipeout` row (:338 "erases … TLS material") rewritten; the
1.3.1 upgrade procedure (wipe over `http://` against the unreadable key
storage, re-init, `ehem_tls_recover`; REQ-SYS-014). "Migrating from 1.x":
`ehem_system_wipeout` gains `mode` (pass `EHEM_WIPE_CLASSIC`); the refused
value 406 → 400 ARG. KNOWN-ISSUES' "A wipe
does not always remove the TLS material (fw v1.2.2)" is resolved in
STEP-M14-270 with the 1.3.1 explanation.

*Exports* — append `ehem_system_defrag_check`, `ehem_system_defrag_start`,
`ehem_defrag_report_free` to `exports_baseline_2.0.txt`.

*Difference log* — defrag routes and report values on `v1.3.1-sim`; whether
the sim restarts on 202 and runs the reclaim; the wipe modes on the sim if run
attended.

*Cross-repo* — encedo-hem-tool `c/src/wipe.c:166` calls
`ehem_system_wipeout(ctx)` → `(ctx, EHEM_WIPE_CLASSIC)`, with a factory option
for a change of owner; a `defrag` command is its own choice. Record.

*Size:* M.

**Definition of done**
- [x] `ehem_system_defrag_check` / `ehem_system_defrag_start` /
      `ehem_defrag_report_free` and the report type; `test_defrag.c` green
      incl. 202 → cache dropped and the 409-with-report path (`verifies:
      REQ-SYS-016, REQ-SYS-017`). — 2026-11-27: src/proto_system.c
      (`parse_defrag_report`, `defrag_failure`, the two bindings, the
      free) on the internal `ehem_proto_request_any_2xx`
      (src/proto_common.c); tests/unit/test_defrag.c 16/16 on all five
      legs (`test_start_202_report_drops_cache` 3 → 5 requests,
      `test_start_409_report`; after the review fixes
      `test_auth_layer_failure_keeps_detail` — the reclaim details only
      for the route's own reply).
- [x] `ehem_system_wipeout(ctx, mode)`: the two bodies byte-exact, a bad mode
      → ARG with zero requests, 400 → ARG with the session intact
      (`verifies: REQ-SYS-014, REQ-SYS-022`). — 2026-11-27:
      tests/unit/test_config.c 37/37 (`test_wipeout_200_drops_session`,
      `test_wipeout_factory_body` — string and length;
      `test_wipeout_bad_mode` — 2 / −1 / 7, zero requests;
      `test_wipeout_400_refused`; `test_wipeout_other_2xx` — only the
      200 drops the session); test_status_map 9/9.
- [x] system.h texts rewritten (modes, `/tmp` TLS, factory disk format, FLS,
      http://, the reclaim outcomes); `implements: REQ-SYS-014 / 016 / 017 /
      022` tags. — 2026-11-27: include/ehem/system.h (`ehem_wipe_mode`, the
      wipeout comment, the "Key-storage reclaim" section, the
      `ehem_tls_recover` and `keystore` comments); the tags at the wipeout
      comment and binding (014, 022), the reclaim section, both bindings
      and `parse_defrag_report` (016, 017), the file header of
      src/proto_system.c and the any-2xx variant (017).
- [x] `exports_baseline_2.0.txt` gains the three defrag names; `./dev ci`
      (gcc + clang) and `./dev ci --openssl` green; `./dev test asan` green;
      gates green; MinGW `-fsyntax-only` clean for `src/proto_system.c` and
      `src/proto_common.c`. — 2026-11-27: `ehem_defrag_report_free`,
      `ehem_system_defrag_check`, `ehem_system_defrag_start` in their
      sorted places; after `./dev clean --all` (again after the review
      fixes): `./dev ci` gcc 42/42, clang 42/42, `./dev ci --openssl` gcc
      42/42, clang 42/42, `./dev test asan` 42/42, the seven gates Passed
      on every leg, no compiler warning; MinGW clean for both sources, the
      five touched test files and system.h alone.
- [x] `./dev test it --virtual` (serialised): `test_defrag_live` green; the
      disruptive `test_defrag_start_live` run once on the virtual HEM with
      `EHEM_ALLOW_DISRUPTIVE=1` and green (outcome recorded: started or not).
      — 2026-11-27: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the
      lock, 13:16-13:25Z: 19 / 23 pass, `test_defrag_live` green; the four
      failures are STEP-M14-120's at the same lines. `test_defrag_start_live`
      at 12:56Z: green, outcome **started** (2141 → 0 deleted, the key
      kept). The review fixes changed sources it exercises (the request
      core, `defrag_check` / `defrag_failure`, the test's 404 exit), so it
      ran once more at 13:54Z: green, outcome **started** again (233 → 0
      deleted, the key kept); `test_defrag_live` green alone before and
      after it, and the suite re-run (see the evidence).
- [x] Attended wipe evidence recorded — on the virtual HEM in a session
      with the user's wipe grant, or the REQ-SYS-014 / REQ-SYS-022 attended
      criteria handed to STEP-M14-310 with the reason (L14). — 2026-11-27:
      the second alternative. No wipe ran (no user grant in this run, L14);
      both "Attended run" criteria stay open with the note "attended run
      by the lead (session grant) or STEP-M14-310", and the ready-to-run
      sequence is the scratch script step-m14-250/attended_wipe.sh (see
      the evidence notes).
- [x] API-GUIDE rows for the new symbols, the wipeout row corrected, the
      "Migrating from 1.x" rows written. — 2026-11-27: the
      `<ehem/system.h>` rows (`ehem_system_wipeout`, `ehem_wipe_mode`;
      `ehem_system_defrag_check`, `ehem_defrag_report`,
      `ehem_defrag_report_free`; `ehem_system_defrag_start`), the status
      table (separate `ehem_system_wipeout` and `ehem_system_defrag_start`
      rows matching the code; the defrag 503 / 409 details, the route's
      own reply only),
      "Upgrading a device to firmware 1.3.1", three "Migrating from 1.x"
      rows; docs_coverage Passed.
- [x] REQ-SYS-014 / 016 / 017 / 022 criteria ticked with evidence (the
      RC-gate grep criteria are STEP-M14-300's, the "Physical validation
      (STEP-M14-310)" ones stay open for it); difference-log rows added;
      TRACE regenerated. — 2026-11-27: criteria ticked (REQ-SYS-016 5 of
      6, REQ-SYS-017 6 of 7, REQ-SYS-014 rev 3 3 of 5, REQ-SYS-022 2 of 4;
      open: physical validation, the RC-gate greps, the two attended
      runs with their note); three difference-log rows, the run section
      and the closed open-probe item added. Left unticked: TRACE
      regeneration and the REQ statuses are the lead's.
