---
id: STEP-M14-030
title: "Device status mapping 2.0 — EHEM_ERR_STATE and EHEM_ERR_VERIFY_FAILED appended, one table for device requests (400/413/418 ARG, 409/503 STATE) beside the 1.x table for cloud legs, the 7300 B body and http:// pre-checks, map_406_not_found removed, the auth RTC-403 rule (403 on the four RTC endpoints = EHEM_ERR_DEVICE device RTC not set)"
milestone: M14
implements: ["REQ-API-013", "REQ-API-003", "REQ-NET-007", "REQ-KEY-004", "REQ-AUTH-003"]
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport"]
depends_on: ["STEP-M14-020"]
evidence:
  commits: ["6403b80", "04a84be"]   # start; the implementation (device vs cloud status tables, two new rc values, auth RTC-403 rule, request pre-checks, map_406_not_found removed); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), new tests/unit/test_status_map.c (`verifies: REQ-API-013, REQ-NET-007`, registered in tests/unit/CMakeLists.txt), 9/9 green: test_device_table_every_status (one authenticated device GET per status 400, 403, 404, 405, 406, 409, 411, 412, 413, 414, 418, 500, 501, 502, 503 — rc, http_status and the WHOLE message asserted per row, e.g. `/api/keymgmt/list: HTTP 409 (device state: not initialised / … / repository not ready or full)`, `HTTP 403 (scope, role or device policy; declared scope 'keymgmt:list')`, plain `HTTP 405`; 401 twice → one re-login + a fresh-connection retry → AUTH_FAILED `HTTP 401 (authentication)`; 302 → PROTOCOL; a 409 body kept as device_payload), test_device_table_function (both tables for every status; the RTC rule is exact-path), test_cloud_leg_generic_table (the same statuses on an absolute URL: 400 / 409 / 413 / 418 / 503 → DEVICE, message `<url>: HTTP <n>`), test_auth_403_rows (GET / POST auth/token, GET / POST auth/init, POST ext/request, POST ext/token → DEVICE `HTTP 403 (device RTC not set)`; ext/init, ext/validate, ext/mac → SCOPE_DENIED), test_checkin_on_login_409_state_once (STATE once, no recovery leg, no second check-in), test_body_limit_7300 (7301 B → ARG, http 0, `request body 7301 B exceeds the device limit of 7300 B`, 0 requests — no login; 7300 B sent), test_mldsa87_verify_refused_before_login (4627-B signature + 2048-B message → ARG, 0 requests), test_cloud_leg_body_not_limited (8000 B sent), test_http_context_tls_only_paths (http:// + ehem_key_list and + ehem_sign → ARG with the TLS detail, 0 requests; then ehem_system_status, GET + POST /api/auth/token and ehem_system_wipeout's POST /api/system/config are sent)."
    - "2026-11-27, unit, the auth rows (`verifies: REQ-AUTH-003, REQ-API-013`): test_auth 30/30 (34/34 after the review fixes, entry below) — test_rtc_unset_optout (no_auto_checkin → DEVICE `device RTC not set`, 403, 1 request), new test_rtc_unset_recovery_still_403 (5 requests, DEVICE), test_rtc_unset_checkin_fails (the failed-check-in branch keeps DEVICE), test_token_post_403_rtc (token POST 403 → DEVICE), test_challenge_409_state (STATE, `device not initialised, or busy (software install / disk format after init)`, 1 request), test_drift_recovery_budget_composes (spent recovery → DEVICE), test_scoped_403_scope_denied (the declared scope in the detail), new test_unauthenticated_bindings_no_bearer (status, version and the 3 check-in legs carry no Authorization on a context with a cached bearer); test_ext 14/14 (15/15 after the review fixes) — test_request_rtc_403_recovery (second 403 → DEVICE), test_request_403_no_auto_checkin (ext/request and ext/token → DEVICE), new test_token_rtc_403_and_409 (ext/token after its recovery → DEVICE; 409 → STATE on ext/token and ext/request, no check-in), new test_pairing_403_scope_denied (validate / mac → SCOPE_DENIED naming auth:ext:pair), test_init_missing_field_and_403 (ext/init SCOPE_DENIED + scope), test_mac_happy_and_missing (409 → STATE); test_init test_init_device_errors (challenge and commit 403 → DEVICE `device RTC not set`, 409 → STATE, 400 → ARG, each status asserted)."
    - "2026-11-27, unit, the status-keyed assertions moved to the 2.0 table: test_context test_rc_str_covers_every_value (to EHEM_ERR_VERIFY_FAILED; +1 → `EHEM_ERR_UNKNOWN`) and new test_rc_numeric_values_pinned (0 … 14, STATE 15, VERIFY_FAILED 16) (`verifies: REQ-API-003`); test_keymgmt test_list_409_state, test_create_400_arg, test_search_400_arg, test_get_404_not_found_406_device, test_update_404_not_found_406_device, test_delete_404_406_409 + test_delete_401_after_retry + test_delete_403_scope (`verifies: REQ-KEY-004`); test_sign / test_verify / test_ecdh / test_hmac / test_cipher device-error cases (400 → ARG, 409 → STATE added, 406 → DEVICE kept); test_pqc test_pqc_device_errors (400 → ARG, 409 → STATE); test_config install-cert 400 → ARG, test_install_cert_409_in_progress and test_shutdown_409 → STATE; test_mobile device 503 → STATE / 503; test_logger_storage 409 → STATE; test_confirm.c and test_notify.c unchanged (`git diff` empty) and green."
    - "2026-11-27, verification matrix on the first-round tree (re-run on the review-fixed tree: the review-fixes entry below): `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40; on every leg the gates export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed and test_status_map Passed; no compiler warning in any log (scratchpad step-m14-030/final/ci.log, ci_openssl.log, asan.log). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_common.c, src/context.c, src/proto_keymgmt.c, src/proto_auth.c, src/proto_ext.c, src/proto_notify.c and every changed test (the 15 unit files incl. test_status_map.c, the 3 integration files; cmocka.h from step010/mingw-inc) (mingw.log). `grep -n map_406_not_found src/` → nothing."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock): test_keymgmt_mutate_live alone green (`second delete: rc=EHEM_ERR_NOT_FOUND http=404`, `get of the deleted kid: rc=EHEM_ERR_NOT_FOUND http=404`); test_derive_live alone green with the dedup branch reached (`derive ED25519 twice: second → rc=EHEM_ERR_STATE http=409`, the same for SECP521R1). `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (262.6 s): 8 pass / 13 fail — the same binaries as the STEP-M14-010 record run; no binary that passed there fails; test_pqc_live test_mldsa87_long_verify_refused_locally OK (`rc=EHEM_ERR_ARG http=0 (/api/crypto/pqc/mldsa/verify: request body 8965 B exceeds the device limit of 7300 B)`), its other two functions fail on STEP-M14-040 / -220 pins; inside the failing test_wrap_live, test_alignment_probes now fails at :153 (wrap of 20 B: device 400 → ARG, the pin expects DEVICE — STEP-M14-070's pin, kept there by the Notes); test_pqc_live's first failure moves :118 → :119 (truncated ML-KEM ct: 400 → ARG). Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-030 …)' (scratchpad step-m14-030/live/)."
    - "2026-11-27, review fixes (6 findings): unit — test_auth 34/34 (new test_token_post_409_state: challenge 200, POST 409 → STATE / 409 with the login detail, 2 requests, no check-in; test_rtc_unset_checkin_409_state: challenge 403, check-in leg 1 409 → STATE / 409, `/api/auth/token: HTTP 403 (device RTC not set; automatic check-in failed: /api/system/checkin: HTTP 409 (device state: …))`, 2 requests; test_drift_checkin_409_state: drifted 401, check-in 409 → STATE / 409, 3 requests; test_drift_checkin_fails_keeps_auth_failed: check-in 500 → AUTH_FAILED / 401, REQ-AUTH-004 unchanged), test_ext 15/15 (new test_ext_login_checkin_409_state: ext/request and ext/token 403, check-in 409 → STATE / 409, no retry), test_checkin 14/14 (new test_recovery_checkin_409_state: expired certificate, check-in 409 → STATE / 409, tls_expired 1, 2 requests; test_recovery_failure_reports_original now asserts the whole message — the overlapping-copy fix), test_status_map 9/9 (test_mldsa87_verify_refused_before_login adds the 799 B → refused / 798 B → 7297-B body sent boundary). The new test objects were linked against the reviewer's pre-fix library (scratchpad step-m14-030-review/build): the 6 cases that pin changed behaviour fail there (test_token_post_409_state, test_rtc_unset_checkin_409_state, test_drift_checkin_409_state, test_ext_login_checkin_409_state, test_recovery_checkin_409_state, test_recovery_failure_reports_original) and pass on the fixed tree; test_drift_checkin_fails_keeps_auth_failed passes on both (unchanged behaviour), and the ML-DSA boundary pins unchanged pre-check code. Matrix on the final code: `./dev ci` gcc 40/40, clang 40/40; `./dev ci --openssl` gcc 40/40, clang 40/40; `./dev test asan` 40/40; the seven gates Passed on every leg; 0 warnings (scratchpad step-m14-030/fix/ci.log, ci_openssl.log, asan.log); docs_coverage / ascii_strings / export_symbols / public_headers_dep_free re-run green after the last API-GUIDE wording edit. MinGW `-std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_auth.c, src/proto_ext.c, src/proto_common.c, tests/unit/test_auth.c, test_ext.c, test_checkin.c, test_status_map.c and include/ehem/ehem.h, auth.h, crypto.h on their own (fix/mingw.log). Live on the virtual HEM (`v1.3.1-sim`, under the hem.lock, 05:20Z): test_auth_live 2/2 and test_keymgmt_mutate_live 1/1 green (`second delete: rc=EHEM_ERR_NOT_FOUND http=404`, `get of the deleted kid: rc=EHEM_ERR_NOT_FOUND http=404`); the changed branches (a busy check-in, a token-POST 409) are not provokable on this idle, initialised, RTC-set module (L14)."
    - "2026-11-27, raw probes of the virtual HEM with curl, not the SDK (scratchpad step-m14-030/probe_http.sh, probe418.sh; the host is never printed): plain HTTP on port 80 is served (version 200, keep-alive); GET /api/keymgmt/list over HTTP without a bearer → 401; with a bearer whose scope grants nothing (keymgmt:use: of an absent KID, acquired over HTTPS, kept in a 0600 file, shredded after) GET /api/keymgmt/get/<kid> over HTTP → `HTTP/1.1 418 ` (empty reason, empty body), POST /api/crypto/hmac/hash → 418, the same get over HTTPS → 404, GET /api/system/status over HTTP → 200; an 8000-B JSON POST to /api/system/status → 413, 7300 B → 404 (past the size check), small → 404. The auth 403 / 409 are not provokable on this initialised, RTC-set module (init / wipe not allowed in this run, L14)."
  notes: "Enum (REQ-API-003): include/ehem/ehem.h appends EHEM_ERR_STATE (15) then EHEM_ERR_VERIFY_FAILED (16) after EHEM_ERR_BACKEND_MISMATCH, each with its meaning; src/context.c ehem_rc_str names both. No exported symbol changes (exports_baseline_2.0.txt untouched); enum values are not checked by docs_coverage — both are named in API-GUIDE by hand. EHEM_ERR_VERIFY_FAILED is defined only; no binding produces it yet (STEP-M14-040 / -180 / -210). Table (REQ-API-013): src/proto_common.c ehem_proto_map_device_status(path, status) (the 2.0 table, incl. L1's exact-path RTC 403 rule for /api/auth/token, /api/auth/init, /api/auth/ext/request, /api/auth/ext/token) beside the unchanged generic ehem_proto_map_http_status(status); ehem_proto_request_raw chooses by path[0] == '/' (device) vs an absolute URL (check-in leg 2, the tls-recover register call: generic); proto_notify.c keeps the generic table (comment added). Message classes are REQ-API-013's rows (`<path>: HTTP <n> (<class>)`, plain `HTTP <n>` for the rest; a scope 403 on a scoped request appends `; declared scope '<scope>'`); %ld / %lu with casts only (the MinGW gotcha). Auth (REQ-AUTH-003, L1): fetch_challenge and ext_login_post keep their single check-in + retry; a standing 403 is the table's DEVICE `device RTC not set` (the failed-check-in branch keeps the table's rc, except a check-in refused for the device state — below); a challenge 409 (also after the retry) and a token-POST 409 (review fix) are re-detailed to STATE `device not initialised, or busy (software install / disk format after init)` by the shared fail_login_409(), no check-in; the token POST's 403 has no recovery of its own (DEVICE at once); init_explain's comment now says the rc is the table's (its 1.3.1 causes stay STEP-M14-140's). L2: the ext/token 401 / 406 → AUTH_FAILED remap stays and is listed in API-GUIDE. L3: 503 → STATE in the table; no binding-specific 503 detail exists yet (defrag is STEP-M14-250). Pre-checks (REQ-NET-007): precheck_device_request() in ehem_proto_request_raw before ehem_auth_ensure_token — a device JSON body over EHEM_DEVICE_JSON_BODY_MAX (7300, an internal macro in src/proto_common.h = firmware MAX_POST_JSON_BODY) → ARG `request body N B exceeds the device limit of 7300 B`; an http:// ctx->url with /api/keymgmt/ or /api/crypto/ → ARG `TLS required: the device serves /api/keymgmt/ and /api/crypto/ only over https://`; /api/auth/* and /api/system/* stay allowed; attestation-with-kid stays STEP-M14-260's. Keymgmt (REQ-KEY-004): map_406_not_found and its three call sites removed; delete / update / get pass the table's rc through; the ehem_key_delete doc in keymgmt.h rewritten (any record type, every copy, 404 / 406 / 409); other keymgmt comments name the 2.0 rcs; the search 404 → empty page stays (STEP-M14-100). Docs: API-GUIDE 'Error model' (the two values with producers, the HTTP mapping table, the cloud rule, the binding remaps that stay, 'Device request limits'), 'TLS trust' (http:// refuses keymgmt / crypto), 'Automatic recoveries' (the RTC 403 ends in DEVICE `device RTC not set`; a 409 surfaces as STATE once, no loop) and 9 'Migrating from 1.x' rows (enum, 400, 409 / 503, 413 / 418, get / delete / update 406, the RTC 403, the challenge 409, the 7300 B and http:// pre-checks); auth.h ehem_login (new paragraph: 401 / RTC 403 / 409), ehem_device_init (403 on either leg DEVICE `device RTC not set`, 409 → STATE, 400 → ARG) and the ext-login block (a standing 403 → DEVICE, 409 → STATE). Open by design (REQ-API-013's header criterion): other per-binding header notes still name 1.x rcs (keymgmt.h list / search / get / update / import / derive, crypto.h, storage.h, system.h install-cert / selftest / shutdown, auth.h ext/init) — each owning step rewrites its paragraph; the grep is recorded in REQ-API-013. Live: test_keymgmt_mutate_live gains the 404 asserts on the second delete and a get of the deleted kid; test_derive_live accepts the dedup 409 as STATE / 409; test_pqc_live gains test_mldsa87_long_verify_refused_locally (`verifies: REQ-NET-007`). Difference log: 4 rows (plain HTTP + 418, the 413 limit, the unknown-KID 404, the auth 403 / 409 not provokable) and the run section; the 'Plain HTTP and 418 / 413' open probe closed. Cross-repo (for encedo-hem-tool's decomposition): it maps EHEM_ERR_ARG to its usage exit code (c/src/keys.c:104 and others), so a device 400 now exits as a usage error there until its pin bump refines by http_status (also stated in the API-GUIDE migration row). Not done here (the lead's): TRACE.md regeneration and the REQ status changes; `scripts/trace/trace_gen.py` (summary only) could not be run in this session (the permission was denied), so the orphan / anchor check rests on a manual grep of the new tags (all name existing REQs). Review fixes (2026-11-27): (1) REQ-API-013's recovery bullet ('a 409 (busy) during one of them surfaces as EHEM_ERR_STATE and nothing loops') did not hold when the recovery's own check-in met the 409 (1.3.1 checks busy on check-in, OAS 157-166; the auth handlers check the RTC first, OAS 152-156) — the RTC-403 recoveries (fetch_challenge, ext_login_post), the drift recovery (ehem_auth_ensure_token) and the expired-certificate recovery (ehem_proto_request_raw) returned the original rc. Fixed in code (the reviewer's option a — the approved REQ text, the step Notes and the study item status-map-device-2-0 all say STATE): when ehem_checkin_run() returns EHEM_ERR_STATE (only a device leg can — the cloud leg 2 maps through the generic table) each branch returns EHEM_ERR_STATE with the check-in's http_status (409) and the original cause first in the detail; every other check-in failure keeps the original rc (tls_expired stays 1 on the certificate path either way); `implements: REQ-API-013` at the four branches. Note for the lead: REQ-AUTH-004 ('the check-in failure itself is reported only via last-error detail, never as the primary rc') and REQ-NET-005's ticked recovery-failure criterion ('the ORIGINAL TLS error is returned') read as general rules; REQ-API-013 names both recoveries and is applied as their specific exception for the busy 409 — a record-only cross-reference in those two REQs would remove the apparent conflict (a §6.1 edit, not made here). (2) The token-POST 409 now gets the login detail too (REQ-AUTH-003 'a 409 on the login exchange', OAS 716-717). (3) The expired-certificate branch passed ehem_last_error(ctx)->message into the ehem_ctx_fail() that writes that buffer (overlapping copy, UB, garbled detail — found at STEP-M14-010 and reported then): the message is now copied out first. (4) auth.h ehem_login: the RTC-403 recovery is scoped to the challenge GET (the token POST reports it at once), the 409 to either leg, plus the busy-check-in outcome; the ext-login block names it too; ehem.h no_auto_checkin names the certificate path's busy outcome. (5) API-GUIDE: the RTC 403 mapping row and the migration row say which paths recover (challenge GET, ext/request, ext/token) and which report at once (token POST, ehem_device_init), no_auto_checkin advice limited to the recovering paths; 'Automatic recoveries' states the failed-check-in outcomes and the busy exception; the 'Login 409' migration row covers both legs; a new migration row for a recovery whose check-in the device refuses with 409. (6) REQ-NET-007's header-note clause: the ehem_mldsa_verify note in crypto.h now states the 7300 B limit (798 B of message with an ML-DSA-87 signature and no sig_ctx, pinned by test_mldsa87_verify_refused_before_login; API-GUIDE 'Device request limits' says 798 B too); the other two bindings the clause names do not exist yet and take the sentence with them — ehem_hpke_* (STEP-M14-230) and ehem_ecdh_hkdf's hkdf_args (STEP-M14-170); STEP-M14-220 rewrites the ML-DSA note per parameter set / mode. Seen in passing, not changed (not one of REQ-API-013's listed recoveries): the REQ-AUTH-009 broker drift recovery (src/proto_ext.c, ehem_ext_confirm_begin) keeps the broker's rc when its check-in fails but leaves the check-in's failure in last-error, so rc and ehem_last_error() disagree there."
reopened: []
cancelled: null
---

**Goal:** every device request (path starting with `/`) maps a non-2xx
status through one 2.0 table — 400 / 413 / 418 → `EHEM_ERR_ARG`
(`last_error.http_status` 400 / 413 / 418 tells it from local validation,
where it is 0), 401 → `EHEM_ERR_AUTH_FAILED` after the single re-acquire,
403 → `EHEM_ERR_SCOPE_DENIED` except on the four RTC endpoints (`GET` /
`POST /api/auth/token`, `GET` / `POST /api/auth/init`,
`POST /api/auth/ext/request`, `POST /api/auth/ext/token`), where it is
`EHEM_ERR_DEVICE` "device RTC not set" after the login's one check-in
recovery (D2, L1), 404 → `EHEM_ERR_NOT_FOUND`, 409 / 503 → the
new `EHEM_ERR_STATE`, 406 / 405 / 411 / 412 / 414 / 5xx / 501 →
`EHEM_ERR_DEVICE` — while the cloud legs keep the 1.x table (D2);
`EHEM_ERR_STATE` and `EHEM_ERR_VERIFY_FAILED` are appended to `ehem_rc`; a
JSON body over 7300 B and a `/api/keymgmt/` or `/api/crypto/` request on an
`http://` context are refused with `EHEM_ERR_ARG` before any token
acquisition or network I/O (D8); `map_406_not_found` is gone (delete: 404 →
NOT_FOUND, 406 → DEVICE).

**Notes:**

*Error enum (REQ-API-003)* — `include/ehem/ehem.h:77-96`: append
`EHEM_ERR_STATE` then `EHEM_ERR_VERIFY_FAILED` after
`EHEM_ERR_BACKEND_MISMATCH` (D2; never renumber). Comments: STATE = the
device state forbids the operation now (HTTP 409 / 503: not initialised,
already initialised, busy — software install or the PPA post-init disk
format — self-test failure (FLS), object already exists, read-only record,
repository not ready or full, ML-DSA lock, remote soft brick); VERIFY_FAILED
= a verification ran and the result is "not valid" (`verified:false`, OTP
mismatch, logger proof mismatch) — produced from STEP-M14-040 on.
`src/context.c:24-45` `ehem_rc_str` names both.

*The table (REQ-API-013)* — `src/proto_common.c:39-51` / `proto_common.h`:
split into `ehem_proto_map_device_status(const char *path, long status)`
(the 2.0 table; OAS 334-358, the clean-up OAS 434-435) and the unchanged
generic `ehem_proto_map_http_status(long status)` (1.x: 401 / 403 / 404 +
DEVICE) for absolute URLs: the check-in leg 2 (`src/proto_system.c:419`), the
tls-recover register call (:994) and the broker (`src/proto_notify.c:126-130`
calls the generic one directly — a broker 503 must not read as device
state). `ehem_proto_request_raw` (:245-251) chooses by `path[0] == '/'` (the
test `join_url` uses, `src/transport_curl.c:158-159`). Message classes are
REQ-API-013's table, row by row (400 "HTTP 400 (rejected input)", 409
"HTTP 409 (device state: not initialised / already initialised / busy /
self-test failure / exists / read-only / repository not ready or full)",
413 "HTTP 413 (request body too large)", 418 "TLS required: use an
https:// URL", 503 "device remotely locked (soft brick); only check-in is
served", the rest "HTTP <n>"). Format strings use `%ld` / `%lu` with casts
only (no `%zu` / `%lld` in `ehem_ctx_fail` — the MinGW printf-attribute
gotcha). The automatic recoveries (check-in on login, cert recovery, RTC /
drift recovery) surface a 409 as STATE once and do not loop. `implements:
REQ-API-013` at the table.

*Auth rows (REQ-API-013, REQ-AUTH-003; L1)* — the device table carries the
RTC exception itself: a 403 on `/api/auth/token`, `/api/auth/init`,
`/api/auth/ext/request` or `/api/auth/ext/token` (exact paths; OAS 345,
643-646, 716, 863, 934, 1312, 1417) → `EHEM_ERR_DEVICE` "device RTC not
set"; a 403 on `/api/auth/ext/init`, `ext/validate` and `ext/mac` (no RTC
check; scope / role, OAS 1068-1075, 1144-1147, 1243-1247) stays
`EHEM_ERR_SCOPE_DENIED` like every other scope 403, whose detail now names
the declared scope (1.3.1 error bodies are empty, OAS 327).
`fetch_challenge` (`src/proto_auth.c:286-318`) keeps its single check-in +
retry and, when the recovery is off (`no_auto_checkin`), spent, or met by a
second 403, returns that DEVICE (was SCOPE_DENIED; the failed-check-in
branch at :303-312 keeps the rc the table gave — except a check-in the
device refuses with 409, which surfaces as STATE per the recovery rule
above, a review fix); `ext_login_post`
(`src/proto_ext.c:341-369`, the ext/request and ext/token legs) likewise;
`init_explain` already reports DEVICE (:844) — its wording aligns with "device RTC
not set". A login-challenge 409 → STATE with the detail "device not
initialised, or busy (software install / disk format after init)" and no
check-in leg (OAS 643-646, 692-693). The scope-set half of REQ-AUTH-003
(set requests, the 401 retry per set) is STEP-M14-160's; REQ-AUTH-003
stays needs-reverify until both steps are done. `implements: REQ-AUTH-003`
at the auth rows and at `fetch_challenge`.

*Pre-checks (REQ-NET-007, D8)* — in `ehem_proto_request_raw` before the
token acquisition (:141): a device path with `strlen(json_body) > 7300`
(internal `EHEM_DEVICE_JSON_BODY_MAX 7300` = `MAX_POST_JSON_BODY`, firmware
`Firmware/src/api.h:78`, OAS 104, 352) → ARG "request body N B exceeds the
device limit of 7300 B"; a context URL (`ctx->url`, `src/context.h:29`)
starting `http://` with a path under `/api/keymgmt/` or `/api/crypto/` (OAS
289-296) → ARG naming https:// — nothing sent, no bearer fetched over
cleartext. `/api/auth/*` and `/api/system/*` stay allowed over http:// (the
phase-8 wipe-over-HTTP path, OAS 452-463). `POST
/api/system/config/attestation` with `kid` (also 418, OAS 292-294) is
checked by its binding (STEP-M14-260). `implements: REQ-NET-007`.

*Keymgmt (REQ-KEY-004)* — `src/proto_keymgmt.c:365-381` `map_406_not_found`
and its call sites delete (:541), update (:612) and get (:1049) are deleted:
the table gives 404 → NOT_FOUND (OAS 4627, 4707, 4977), 406 → DEVICE
(storage failure, OAS 4631, 4711, 4981), 409 → STATE. The
`ehem_key_delete` doc (`include/ehem/keymgmt.h:152-161`) is rewritten here
(`implements: REQ-KEY-004`); the get / update header texts follow in
STEP-M14-100 / 110, but their unit tests change here. The search 404 →
empty-page remap (:869-878) stays until STEP-M14-100 (REQ-KEY-002).

*Unit tests* — new `tests/unit/test_status_map.c` (`ehem_add_unit_test` in
`tests/unit/CMakeLists.txt`; `verifies: REQ-API-013, REQ-NET-007`): one
device GET per status in {400, 401 twice, 403, 404, 405, 406, 409, 411, 412,
413, 414, 418, 500, 501, 502, 503} asserting rc, `http_status` and the
message class; the absolute-URL variant keeps 400 / 409 / 413 / 418 / 503 →
DEVICE; a 403 on each of the four RTC paths → DEVICE "device RTC not set",
on `ext/init` / `ext/validate` / `ext/mac` → SCOPE_DENIED; a 7301-byte body
→ ARG (detail with both numbers, `http_status` 0) with
`fake_transport_request_count() == 0` and no login; 7300 bytes are sent; an
`ehem_mldsa_verify` with an ML-DSA-87-sized signature and a 2048-byte
message on a context with no cached token → ARG, zero requests; an
absolute-URL request over 7300 B is not refused; an `http://` context +
`ehem_key_list` and + `ehem_sign` → ARG with the TLS detail, zero requests;
the same context still sends `ehem_system_status`, auth/token and
`ehem_system_wipeout`'s `POST /api/system/config`; a 409 under
`checkin_on_login` → STATE once. Auth rows (`verifies: REQ-AUTH-003`,
`tests/unit/test_auth.c`, `test_ext.c`, `test_init.c`):
`test_rtc_unset_optout` (:327-) and the spent-recovery case (:470-490) →
DEVICE "device RTC not set", `http_status` 403; a token-POST 403 → DEVICE;
`test_ext.c` `test_request_rtc_403_recovery` (second 403, :430) and
`test_request_403_no_auto_checkin` (:455) → DEVICE, plus an ext/token 403
after its recovery → DEVICE; both init legs 403 → DEVICE (`test_init.c`);
`test_init_missing_field_and_403` (ext/init) and new validate / mac 403
cases stay SCOPE_DENIED; `test_scoped_403_scope_denied` (:967) also asserts
the declared scope in the detail; a login-challenge 409 → STATE with the
"not initialised, or busy" detail and zero check-in legs. Status-keyed
assertions updated: `test_context.c` `test_rc_str_covers_every_value`
iterates to `EHEM_ERR_VERIFY_FAILED`, the value after it gets the
out-of-range string, and a new case pins every enumerator's number
(`EHEM_OK` 0 … `EHEM_ERR_BACKEND_MISMATCH` 14, `EHEM_ERR_STATE` 15,
`EHEM_ERR_VERIFY_FAILED` 16) (`verifies: REQ-API-003`); `test_keymgmt.c`
`test_delete_406_not_found` / `test_update_406_not_found` /
`test_get_406_not_found` → 404 → NOT_FOUND plus 406 → DEVICE cases, and a
delete 409 → STATE (`verifies: REQ-KEY-004` on the delete ones),
`test_list_409_device` →
STATE, `test_create_400_device` / `test_search_400_device` → ARG;
`test_sign.c` `test_sign_device_errors`, `test_verify.c`
`test_verify_device_errors`, `test_hmac.c` `test_hmac_device_errors`,
`test_cipher.c` `test_cipher_device_errors`, `test_ecdh.c` (device errors),
`test_pqc.c` `test_pqc_device_errors` (400 → ARG, 409 → STATE);
`test_config.c` (install-cert 400 → ARG, `test_install_cert_409_in_progress`
and `test_shutdown_409` → STATE); `test_ext.c` (409 → STATE);
`test_mobile.c` (device 503 → STATE); `test_logger_storage.c` (409 →
STATE); `test_init.c` `test_init_device_errors` (409 → STATE, 400 → ARG).
`test_confirm.c` and `test_notify.c` stay unchanged (broker = generic table).

*Live tests* — `test_keymgmt_mutate_live.c:129` (second delete) also
asserts `http_status == 404` (`verifies: REQ-KEY-004`), and a get of the
deleted kid → NOT_FOUND / 404 (`verifies: REQ-API-013`);
`test_derive_live.c:210` accepts the dedup 409 as `EHEM_ERR_STATE` (was
DEVICE; the derive redesign is STEP-M14-120); `test_pqc_live.c` gains the
REQ-NET-007 leg — `ehem_mldsa_verify` with an ML-DSA-87 `EHEMTEST` key, its
valid signature and a 2048-byte message → ARG with `http_status` 0
(`verifies: REQ-NET-007`). REQ-API-013's other two live legs — the
duplicate import → STATE / 409 and a cross-family ECDH peer → ARG / 400 —
are the rewritten pins of STEP-M14-100 (`test_update_import_live.c:287`)
and STEP-M14-170 (`test_ecdh_live.c:174`); that criterion is ticked when
both have run green. The other 406-era live pins
stay with the step that owns their REQ: `test_verify_live.c:97/:104`,
`test_hmac_live.c:108`, `test_pqc_live.c:114-118` (040);
`test_cipher_live.c:218` (060); `test_wrap_live.c` alignment probes (070);
`test_update_import_live.c:164/:194` (110), `:287/:335` (100);
`test_ext_pair_live.c:198` (150); `test_ecdh_live.c:174` (170);
`test_logger_live.c:94` (180).

*Docs* — `docs/API-GUIDE.md` "Error model" (:97-127): the two new rc rows
and the HTTP-mapping paragraph (:119-126) rewritten to the 2.0 table (the
docs_coverage gate does not check enum values — a checklist item), with the
auth RTC-403 row and the binding remaps that stay; "Automatic recoveries"
(:225-243): the RTC-403 recovery ends in DEVICE "device RTC not set"; the
7300 B and https-only rules. `include/ehem/auth.h` RTC-403 / 409 texts of
the login, device-init and ext-login blocks (:207-210, :321-324). "Migrating
from 1.x" rows: device 400 → ARG (was DEVICE), 409 / 503 → STATE (was
DEVICE), 413 / 418 → ARG, delete / get / update 406 → DEVICE (was
NOT_FOUND), a 403 from the four RTC endpoints → DEVICE (was SCOPE_DENIED on
the login and ext-login paths), the two pre-checks. The other per-binding
header error paragraphs are rewritten by the step that owns each binding.

*Difference log* — what the virtual HEM answers for the classes this step
can observe: the unknown-kid delete (404, empty body, baseline N6); whether
it serves plain HTTP at all (a 418 probe with a raw HTTP client such as
`curl`, not through the SDK, whose pre-check now refuses it — or "port 80
closed"); whether it enforces 413 (same raw probe; not a CTest); the 403 /
409 the auth endpoints answer, if a probe can provoke them.

*Cross-repo* — encedo-hem-tool maps `EHEM_ERR_ARG` to its usage exit code
(`c/src/keys.c:104` and others): device 400s would exit as usage errors there
until its pin bump refines by `http_status` (record for its decomposition).

*Size:* M.

**Definition of done**
- [x] `EHEM_ERR_STATE` and `EHEM_ERR_VERIFY_FAILED` appended in that order;
      `ehem_rc_str` names them; `test_rc_str_covers_every_value` iterates to
      the new last value and the numeric values are pinned
      (`verifies: REQ-API-003`).
- [x] Device table and generic table split; `test_status_map.c` green over
      every listed status for a device path and an absolute URL
      (`verifies: REQ-API-013`).
- [x] Auth rows: 403 on the four RTC endpoints → DEVICE "device RTC not set"
      (the login's and ext-login's single check-in recovery kept, also with
      `no_auto_checkin`), 403 on ext/init / validate / mac → SCOPE_DENIED
      with the scope named, login-challenge 409 → STATE with no check-in
      leg; unit cases green (`verifies: REQ-AUTH-003`, `REQ-API-013`).
- [x] Pre-checks: a 7301-byte body, the ML-DSA-87 verify body and an
      http:// keymgmt / crypto request → ARG with zero transport calls and
      no login; auth / system requests over http:// and an oversized cloud
      leg still sent (`verifies: REQ-NET-007`).
- [x] `map_406_not_found` and its three call sites removed; delete 404 →
      NOT_FOUND, 406 → DEVICE and 409 → STATE unit cases (`verifies:
      REQ-KEY-004`); the `ehem_key_delete` doc rewritten.
- [x] Every status-keyed unit assertion in the listed files updated;
      `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer).
- [x] MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_common.c`, `src/context.c`, `src/proto_keymgmt.c`,
      `src/proto_auth.c` and `src/proto_ext.c`.
- [x] `./dev test it --virtual`: `test_keymgmt_mutate_live` green with the
      404 asserts; `test_derive_live` still green; the new `test_pqc_live`
      ML-DSA-87 2048-byte leg → ARG / 0 passes (that binary's other
      failures are STEP-M14-040's pins); no integration test that passed in
      the STEP-M14-010 record fails.
- [x] API-GUIDE "Error model" rows, the mapping paragraph, "Automatic
      recoveries", the auth.h RTC texts and the "Migrating from 1.x" rows
      written.
- [x] `implements:` tags (REQ-API-013 table, REQ-NET-007 pre-checks,
      REQ-API-003 enum, REQ-KEY-004 delete, REQ-AUTH-003 auth rows); REQ
      criteria this step meets ticked with evidence (REQ-API-013's live
      criterion after the STEP-M14-100 / -170 legs, its physical one at
      STEP-M14-310; REQ-AUTH-003's scope-set criteria by STEP-M14-160;
      REQ-NET-007's physical one at STEP-M14-310); difference-log rows
      added; TRACE regenerated. — Not ticked: everything but the last
      clause is done (the tags; REQ-API-003 7/7, REQ-NET-007 7 of 8 —
      physical open, REQ-KEY-004 rev-3 2/2, REQ-AUTH-003 7 of 8 — the
      two-value set open, REQ-API-013 4 of 8 — the search-404 half, the
      header half, the import / ECDH live legs and the physical one open;
      4 difference-log rows and a run section); TRACE regeneration is the
      lead's (this run was told not to regenerate it).
- [x] Tracing (lead decision 2026-11-27): the REQ-AUTH-003 criteria other than the two-value scope-set one are ticked here — Bearer header, the single 401 re-login and retry on a fresh connection, ordinary 403 → SCOPE_DENIED, RTC 403 → DEVICE "device RTC not set", the ext/init / validate / mac 403 → SCOPE_DENIED, the challenge 409 → STATE, the non-idempotent-retry note; the set criterion closes in STEP-M14-160.
