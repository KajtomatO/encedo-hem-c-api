---
id: STEP-M14-130
title: "Scope grammar checked client-side, token payload decode sized from the segment + 300 s fallback for seeded bearers, an uptime-clock challenge is no drift evidence, the authreq iat peek for any size"
milestone: M14
implements: ["REQ-AUTH-013", "REQ-AUTH-002", "REQ-AUTH-004", "REQ-AUTH-009"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["fe2b0ef", "eb9e62b"]   # start; the implementation (scope grammar, storage disk range, token payload sizing, seeded fallback, iat peek, uptime-clock rule; cherry-picked from m14/130); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport, pinned clock), tests/unit/test_auth.c 42/42 (`verifies: REQ-AUTH-013, REQ-AUTH-002, REQ-AUTH-004`): new test_scope_value_grammar (the 14 fixed names, count asserted; keymgmt:use: + 32 lower / upper / mixed hex = 44 chars; storage:disk0 / disk1 / disk1:ro / disk0:rw / disk0:ro / disk1:rw accepted — keymgmt:use: + 31 / 33 hex / one non-hex, `keymgmt:use:`, `keymgmt:use`, storage:disk2 and disk2:rw, disk1:xx, `storage:disk`, disk1:, disk01, disk1:RW, keymgmt:all, KEYMGMT:LIST, Keymgmt:list, x509:ca / tls / cert, leading / trailing data, a two-value string, two 45-char values, `\"\"` and NULL refused); new test_scope_list_grammar (eight distinct values and the 359-byte longest list accepted; nine values, a duplicate, `storage:disk0 storage:disk1:ro`, two disk0 values, a leading / trailing / double space, a tab, an invalid member, `\" \"`, `\"\"`, NULL refused); new test_ensure_token_invalid_scope_no_io (8 invalid values in passphrase and in mobile mode, checkin_on_login on → ARG, http 0, `auth: invalid scope '<value>' - expected one exact value ...`, 0 requests; a 299-char value cut with `...`); new test_token_post_400_names_scope (POST 400 → ARG / 400, `/api/auth/token: HTTP 400 (device refused the requested scope 'storage:disk1:rw')`, 2 requests); new test_cache_large_bearer_payload (login bearers with a 1500-char payload segment and of exactly 2048 chars, exp now+120 → hit at +59, re-acquired at +60); new test_seeded_unreadable_exp_300s (ehem_auth_cache_seed with an undecodable payload and with one without exp → hit at +239, AUTH_EXPIRED with 0 requests at +240); new test_login_unreadable_exp_keeps_3600s (hit at +3539, re-acquired at +3540); new test_drift_uptime_clock_no_recovery (challenge exp 101 + 401 → AUTH_FAILED / 401, one GET + one POST, no check-in leg; exp 1631049999 the same; exp 1631050000 + 401 → 3 check-in legs + a fresh login → OK, 11 requests); test_arg_validation now uses keymgmt:list."
    - "2026-11-27, unit, tests/unit/test_confirm.c 8/8 (`verifies: REQ-AUTH-009, REQ-AUTH-013`): new test_begin_drift_recovery_large_authreq (an authreq whose payload segment is 1706 chars, iat far ahead, event/new 401 → 9 requests: 3 legs, 3 check-in legs, session / ext/request / event/new once more); new test_begin_invalid_scope_no_leg (keymgmt:all, storage:disk2, KEYMGMT:LIST, a two-value string, `\"\"` → ARG, http 0, `confirm: invalid scope '<value>'`, no handle, 0 requests, confirm_notice not called); the eight placeholder begins (`\"s\"` / `\"s2\"`) use keymgmt:gen / keymgmt:del. tests/unit/test_ext.c 16/16 (`verifies: REQ-AUTH-013`): test_request_arg_bounds — the 1024-char scope case replaced by a 45-char value, storage:disk2, KEYMGMT:LIST, a two-value string and `\"\"` → ARG, http 0, `ext/request: invalid scope '<value>'`, 0 requests; its other `\"s\"` cases and test_request_403_no_auto_checkin use keymgmt:list; new test_request_400_names_scope_and_epk (device 400 → ARG / 400, `/api/auth/ext/request: HTTP 400 (device refused the request: scope 'keymgmt:derive', or the epk - not a valid X25519 key, or a low-order point)`, 1 request). tests/unit/test_logger_storage.c 8/8: test_storage_errors_and_guards adds ehem_storage_unlock(ctx, 2, 1) and ehem_storage_lock(ctx, 2) → ARG, each with http 0 and the whole detail `storage/unlock: disk must be 0..1` / `storage/lock: disk must be 0..1`, 0 requests — the bindings' own 0..1 range check, which refuses before any scope is built (REQ-SYS-010, under the file header's tag; the inline `verifies: REQ-AUTH-013` was dropped), so it is not evidence of the REQ-AUTH-013 validator, whose storage:disk2 refusal test_scope_value_grammar proves. (The first version asserted http 0 after the unlock only and no detail — fixed after review, see the review-fix entry below.)"
    - "2026-11-27, unit, before the tests were changed: the unit suite with the new validator ran 37/40 — only test_ext (test_request_403_no_auto_checkin), test_confirm (4 functions) and test_auth (test_arg_validation) failed, each on its placeholder scope; every other binary green, so no binding requests an invalid scope (scratchpad step-m14-130/ut0.log). Mutation check on a copy of the tree (scratchpad step-m14-130/mut): with the client check disabled, the bearer decode and the authreq peek capped at 1024 again, the seeded fallback at 3600 s, the epoch floor removed and both 400 re-details removed, test_auth fails test_drift_uptime_clock_no_recovery, test_cache_large_bearer_payload, test_seeded_unreadable_exp_300s, test_ensure_token_invalid_scope_no_io and test_token_post_400_names_scope; test_confirm fails test_begin_drift_recovery_large_authreq and test_begin_invalid_scope_no_leg; test_ext fails test_request_arg_bounds and test_request_400_names_scope_and_epk — every new behaviour test fails without its change (test_logger_storage stays green: the binding's own 0..1 range also refuses disk 2)."
    - "2026-11-27, verification matrix on the final tree (scratchpad step-m14-130/final/): `./dev ci` gcc 40/40, clang 40/40; `./dev ci --openssl` gcc 40/40, clang 40/40; `./dev test asan` 40/40; on every leg export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed; 0 compiler warnings in any log. (The first matrix run failed the clang legs on -Wstring-concatenation in a test_auth.c array initializer — fixed with a named string; first-run logs in step-m14-130/ci*.log.) MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_auth.c, src/proto_ext.c, src/proto_storage.c, tests/unit/test_auth.c, test_confirm.c, test_ext.c, test_logger_storage.c, tests/integration/test_auth_live.c, and include/ehem/auth.h and storage.h on their own (cmocka.h from step010/mingw-inc; final/mingw.log)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock; scratchpad step-m14-130/live/): test_auth_live alone twice, 3/3 functions each — checkin_on_login login OK (no breadcrumb); the scope-claim login `scope=keymgmt:list sub=U TTL=3598s` / `3599s` and the cache hit; new test_live_scope_grammar_refusals (`verifies: REQ-AUTH-013`): a raw login built with the internal eJWT signer and scope `keymgmt:list` → EHEM_OK, `storage:disk2` → EHEM_ERR_ARG / 400, a nine-value array of valid distinct values → EHEM_ERR_ARG / 400 (two failures), then ehem_auth_ensure_token(ctx, storage:disk2) → ARG, http 0; challenge GET 311-324 ms, token POST 809-839 ms (the 200 and the 400s alike). `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (275 s): 9 pass / 12 fail — the same binaries as the STEP-M14-080 run, every failing one first failing at the same line (keymgmt_get :116, update_import :151, wrap :129, ext_pair :157, ext_login :270, logger :52, sign :187, verify :94, ecdh :124, hmac :105, cipher :105, pqc :119); test_auth_live and test_notify_session_live pass; test_ext_login_live reaches :270 after its system:config ext/request."
    - "2026-11-27, review fixes (scratchpad step-m14-130/fix/): (1) test_storage_errors_and_guards asserts http 0 and the whole `disk must be 0..1` detail after both disk-2 calls, and its comment names the binding's range check (REQ-SYS-010) instead of `verifies: REQ-AUTH-013`; mutation on a copy (fix/mut: proto_storage.c range back to 0..2) fails it at :344 — the validator then answers `auth: invalid scope 'storage:disk2:rw' ...`, so the test now tells the two checks apart; the REQ-AUTH-013 entry-point box no longer cites it. (2) The challenge-burn and login-delay rationale is limited to the token POST (passphrase-mode bindings) in auth.h `Scopes`, API-GUIDE `Scopes` (`every client's login replies to 1.5 s`), the migration row (1.x on ext/request, confirm_begin and mobile mode: a plain `EHEM_ERR_DEVICE` `HTTP 400`, no challenge consumed, no delay count — OAS 1309) and the ehem_scope_check comment (src/proto_auth.c, comment only); for ext/request the gain stated is the device request and, on the confirm paths, the broker session. Re-run on the fixed tree: `./dev ci` gcc 40/40, clang 40/40; `./dev ci --openssl` gcc 40/40, clang 40/40; `./dev test asan` 40/40; the seven gates Passed on every leg; 0 warnings; MinGW -fsyntax-only clean for the 3 sources, the 5 tests and auth.h / storage.h alone (fix/mingw.log). No live run: no behaviour changed (test assertions, comments and docs only)."
  notes: "Validators (REQ-AUTH-013): src/proto_auth.c ehem_scope_value_is_valid (the release build of the firmware's isvalid_scope: 14 fixed names, keymgmt:use: + ehem_proto_is_kid_hex, storage:disk0|1 [:ro|:rw], 1..44 chars) and ehem_scope_list_is_valid (1..8 values, single spaces, no duplicate, at most one storage:), declared in src/proto_auth.h with EHEM_SCOPE_VALUE_MAX 44 / EHEM_SCOPE_LIST_MAX 8; ehem_scope_check(ctx, what, scope) records EHEM_ERR_ARG / http 0 with `<what>: invalid scope '<first 48 chars>[...]' - expected one exact value of at most 44 chars: a fixed name such as keymgmt:list, keymgmt:use:<32 hex> or storage:disk<0|1>[:ro|:rw]` and is called first in ehem_auth_ensure_token (before the cache, the proactive check-in and the mobile branch), in ehem_ext_request (replacing the <= 1023-byte rule, after the epk check) and in ehem_ext_confirm_begin (before any allocation or leg). Decision recorded here: the three call sites take ONE value (ehem_scope_value_is_valid). On the 1.3.1 wire a JSON string is one value (scope_parse, api_auth.c:223-274), so a space-separated string would be the device's 400; the list validator is implemented and unit-tested for STEP-M14-160, whose notes move ext_request / confirm_begin / the token path to the space-separated set form together with the JSON-array wire form. Residual 400s: the token POST 400 → `/api/auth/token: HTTP 400 (device refused the requested scope '<scope>')`, the ext/request 400 → `... (device refused the request: scope '<scope>', or the epk - not a valid X25519 key, or a low-order point)`, both EHEM_ERR_ARG / 400 (empty 1.3.1 bodies, so no payload is kept — the fail_login_409 style). Storage: per the lead's note for this step, src/proto_storage.c refuses disk 2 itself (range 0..1, `disk must be 0..1`; the validator refuses storage:disk2 as well) and include/ehem/storage.h says 0..1; the rest of STEP-M14-180's storage work (403 → SCOPE_DENIED, docs, its tests) stays there. Token cache (REQ-AUTH-002): new internal ehem_jwt_payload_int64(jwt, claim, max_seg, out) decodes the payload into a heap buffer sized from the segment (scrubbed before release); decode_bearer_exp caps the segment at EHEM_BEARER_MAX 2048; ehem_auth_cache_seed falls back to AUTH_SEEDED_LIFETIME 300 (the confirm engine and the ehem_device_init bearer), the login keeps now + 3600; requested exp unchanged (now + 3600); the cache is still keyed by one scope string. Drift (REQ-AUTH-004): challenge_drift_evident returns no evidence for exp < 1631050000 (AUTH_EPOCH_FLOOR). Authreq peek (REQ-AUTH-009): peek_jwt_iat = ehem_jwt_payload_int64(jwt, iat, no limit). Tags: implements REQ-AUTH-013 at the validators, the check, the three call sites and both 400s; REQ-AUTH-002 at decode_bearer_exp and ehem_auth_cache_seed; REQ-AUTH-004 at challenge_drift_evident; REQ-AUTH-009 at peek_jwt_iat; file headers of proto_auth.c / proto_ext.c / auth.h list REQ-AUTH-013. Docs: auth.h new block `Scopes (REQ-AUTH-013)` after ehem_login_mobile (exact match, the value and list grammar, disk 2 refused, ARG / http 0 before any I/O, the residual 400) and the scope parameters of ehem_ext_request (the <= 1023 bytes text removed; the 400 detail) and ehem_ext_confirm_begin refer to it; API-GUIDE `Scopes` rewritten (plain strcmp → exact match + the grammar), `Authentication` (the cache lifetimes incl. the 300 s seeded fallback), `Automatic recoveries` (the uptime-clock rule, the authreq iat of any size), five `Migrating from 1.x` rows (an invalid scope → ARG before any I/O, was DEVICE `HTTP 400` after a burned challenge; ext_request / confirm_begin scope one value instead of <= 1023 bytes; storage disk 2 refused; the seeded 300 s fallback and the payload decode; no check-in on an uptime-clock 401). No new public symbol (exports_baseline_2.0.txt untouched; docs_coverage green). Difference log: rows for the scope grammar on auth/token (storage:disk2 and nine values → 400, a release-rules build), the login reply padding (~500 ms on every token POST against the undelayed challenge GET; the 1500 ms escalation not exercised) and the uptime clock (not provokable, L14), plus a run section. REQ criteria ticked: REQ-AUTH-013 5 of 7 (validator, lists, token-POST 400, valid scopes in the suite, live); left open: the entry-point criterion (ensure_token, ext_request and confirm_begin proven; ehem_auth_prefetch arrives with STEP-M14-160 — evidence noted under the box) and the docs criterion (prefetch's parameter, the same). REQ-AUTH-002: the payload-size and fallback criteria ticked; the other five rev-2 criteria are left for STEP-M14-160's set cache — their unit tests (test_cache_same_scope_reuse, test_cache_per_scope_isolation, test_cache_skew_window_reacquire, test_cache_device_shortened_exp, test_retention_off_expired_no_network, test_logout_drops_cache) stay green on the new decode. REQ-AUTH-004: the rev-2 unit criterion and the live criterion (login green on the virtual HEM, no drift at run time) ticked. REQ-AUTH-009: the rev-4 unit criterion ticked; the attended phone run is STEP-M14-310's. Not done here (the lead's): the REQ status changes and the TRACE.md regeneration. Seen in passing, not changed (other steps' items): auth.h ehem_login_mobile still advises `broader scopes` (exact matching makes that wrong — STEP-M14-160's header item), the proto_ext.c header comment still says the pairing trio PREFIX-matches its scope and crypto.h says `firmware strcmp` (the study item auth-scope-exact-match); the RTC-unset paths need a fresh module (unit-only here; STEP-M14-280)."
reopened: []
cancelled: null
---

**Goal:** every requested scope is checked against the firmware-1.3.1
grammar before any I/O (`EHEM_ERR_ARG`; D8, REQ-AUTH-013); the token cache
reads bearer payloads of any size up to the device's 2048-char cap and gives
a seeded external bearer whose `exp` cannot be read 300 s, not 3600 s (D10);
a challenge whose `exp` is device uptime is no drift evidence, so a wrong
passphrase on an RTC-unset device costs no check-in; the broker drift
recovery reads the `iat` of an authreq of any size. (The auth RTC-403
rule — 403 on the four RTC endpoints → `EHEM_ERR_DEVICE` "device RTC not
set" — is STEP-M14-030's, L1.)

**Notes:**

*Scope grammar (REQ-AUTH-013)* — internal validators (in
`src/proto_auth.c` or a small `src/scope.c` + header):
`bool ehem_scope_value_is_valid(const char *v)` = the AuthScopeValue pattern
(OAS 9199-9207; firmware `isvalid_scope`, `Firmware/src/api.c:86-130`): the
14 fixed names `auth:ext:pair`, `system:config`, `system:upgrade`,
`system:shutdown`, `logger:get`, `logger:del`, `keymgmt:list`,
`keymgmt:search`, `keymgmt:get`, `keymgmt:del`, `keymgmt:gen`,
`keymgmt:upd`, `keymgmt:imp`, `keymgmt:derive`, plus `keymgmt:use:<32 hex,
either case>` and `storage:disk<0|1>[:ro|:rw]` — disk 2 is DEBUG-only and
refused (D8) — at most 44 chars, exact and case-sensitive (OAS 263-287); and
`bool ehem_scope_list_is_valid(const char *s)` = 1..8 values separated by
single spaces, no duplicates, at most one `storage:*` value (AuthScope, OAS
9209-9226) — used by STEP-M14-160. Called in `ehem_auth_ensure_token`
(:485), `ehem_ext_request` (`src/proto_ext.c:371-`, replacing the
≤ 1023-byte rule at :392-395) and `ehem_ext_confirm_begin` → ARG with no
network I/O (a refused scope otherwise burns a device nonce and counts in
the device-wide failure delay, OAS 734-739, 812-817). x509 scopes are
refused. `ehem_storage_unlock(ctx, 2, …)` now fails ARG through the
validator; the binding's own disk range check is STEP-M14-180's. A residual
auth/token 400 (ARG by the STEP-M14-030 table, `http_status` 400) gets a
detail naming the requested scope ("device refused the requested scope
'<scope>'"); an ext/request 400 names the scope beside the `epk` (the
device can still refuse a non-X25519 or low-order epk, OAS 1374-1376).
`implements: REQ-AUTH-013` at the validators.

*Token cache (REQ-AUTH-002, D10)* — `decode_bearer_exp`
(`src/proto_auth.c:186-217`, today `uint8_t raw[1024]` and a 1024-char
segment cap) decodes a payload sized from the segment, for bearers up to
2048 chars after `Bearer ` (OAS 101; tokens reach about 1.3 KB with array
scopes, ctx, org and actx, OAS 9302-9304); `ehem_auth_cache_seed` (:228-) —
the fallback for an unreadable `exp` 3600 s → 300 s (the firmware default,
OAS 231); a login's fallback stays now + 3600 (the exp it requested). The
SDK keeps requesting exp = now + 3600 (cap 12 h, default 5 min — OAS 231,
9474-9485). The cache is still keyed by one scope string; scope sets are
STEP-M14-160. `implements: REQ-AUTH-002` at the decode / fallback.

*Drift (REQ-AUTH-004)* — `challenge_drift_evident` (:331-339): a challenge
`exp` below 1631050000 (the firmware's epoch floor, `api_auth.c:480`) means
the device clock is still uptime (OAS 741-749, 9387-9390) → no evidence → no
check-in on a 401. `implements: REQ-AUTH-004` there.

*authreq iat peek (REQ-AUTH-009)* — `peek_jwt_iat` (`src/proto_ext.c:558-585`,
the same 1024 cap) sized from the segment (an authreq grows with up to 8
sealed entries, ctx / note and array scopes, OAS 9892-9940). `implements:
REQ-AUTH-009` there.

*Unit tests* — `tests/unit/test_auth.c` (`verifies: REQ-AUTH-013,
REQ-AUTH-002, REQ-AUTH-004`): validator vectors — every fixed name;
keymgmt:use with 31 / 33 / non-hex / upper-case hex, and `keymgmt:use:`
alone; storage:disk0 / disk1 / :ro / :rw accepted, disk2, `storage:disk`
and `:xx` refused; `keymgmt:all`, `KEYMGMT:LIST`; x509 names; a 45-char
value; NULL / `""`; lists — eight distinct values accepted, 9 values, a
duplicate, two storage values, a leading / trailing / double space refused;
`ehem_auth_ensure_token` with an invalid scope → ARG, `http_status` 0, the
value in the detail, zero requests; a device 400 on the token POST → ARG
with `http_status` 400 and the scope in the detail; a bearer with a
~1500-char payload (and one at the 2048-char limit) → the cache honours its
exp; a seeded bearer with an unreadable payload expires after 300 s, a
login bearer with an unreadable payload keeps 3600 s (clock seam
`ehem_auth_test_set_clock`); new `test_drift_uptime_clock_no_recovery`
(challenge exp 101 + POST 401 → AUTH_FAILED, zero check-in legs, one POST;
a challenge exp of exactly 1631050000 still judged by the drift rule). The
fake scopes `"s"` / `"s2"` (test_auth.c:823-835, test_confirm.c:118, 219,
240, 294, 330, 347, 365, 381, test_ext.c:369-377, :455) switch to valid
values. `tests/unit/test_ext.c`:
`test_request_arg_bounds` (:359-371, the 1024-char scope) → an invalid
45-char value. `tests/unit/test_confirm.c`: an invalid scope through
`ehem_ext_confirm_begin` → ARG with no broker leg; an authreq payload over
1024 chars → the drift recovery still fires (`verifies: REQ-AUTH-009`).

*Live tests* — `tests/integration/test_auth_live.c`: the existing
assertions (scope claim, TTL ≥ 3000, cache hit) re-run; two raw logins
built with the internal eJWT builder past the validator — scope
`storage:disk2` and a nine-value array — are each refused by the device
with 400 (two failures stay under the delay escalation, OAS 736-737); a
target that accepts `storage:disk2` is a DEBUG build (OAS 287): recorded in
the difference log, that leg not asserted (`verifies: REQ-AUTH-013`). The
RTC-unset paths need a fresh module (unit-only; the self-hosted playground
of STEP-M14-280 could exercise them).

*Docs* — `include/ehem/auth.h`: the scope rules stated once (exact match,
the value grammar, disk 0..1, lists, ARG before any I/O), the scope
parameters of `ehem_ext_request` / `ehem_ext_confirm_begin` refer to them.
API-GUIDE "Scopes" (:178-187: "plain strcmp" → exact match + grammar).
"Migrating from 1.x": an invalid scope is ARG before any I/O (was DEVICE
"HTTP 400" after a burned challenge); storage disk 2 refused. No new public
symbol.

*Difference log* — whether the virtual HEM enforces the scope grammar (400)
and the reply padding (≥ 500 ms, OAS 734-739).

*Size:* M.

**Definition of done**
- [x] Value and list validators; the three call sites refuse with ARG before
      any I/O; `implements: REQ-AUTH-013`. — 2026-11-27:
      `ehem_scope_value_is_valid` / `ehem_scope_list_is_valid` /
      `ehem_scope_check` (src/proto_auth.c); called first in
      `ehem_auth_ensure_token`, `ehem_ext_request`, `ehem_ext_confirm_begin`
      (one value each — notes); 0 requests asserted for each.
- [x] Payload decode sized from the segment (bearers and the authreq peek);
      the 300 s seeded fallback; the uptime-clock rule; `implements:`
      REQ-AUTH-002 / 004 / 009. — 2026-11-27: `ehem_jwt_payload_int64`
      (bearers capped at 2048 chars, the authreq unlimited),
      `AUTH_SEEDED_LIFETIME` 300, `AUTH_EPOCH_FLOOR` 1631050000; tags at
      `decode_bearer_exp` / `ehem_auth_cache_seed`,
      `challenge_drift_evident`, `peek_jwt_iat`.
- [x] The residual auth/token and ext/request 400 details name the scope.
      — 2026-11-27: test_token_post_400_names_scope,
      test_request_400_names_scope_and_epk (whole messages asserted).
- [x] Unit cases listed above green (`verifies:` REQ-AUTH-013 / 002 / 004 /
      009); no unit test sends a placeholder scope. — 2026-11-27: test_auth
      42/42, test_confirm 8/8, test_ext 16/16, test_logger_storage 8/8; the
      `"s"` / `"s2"` scopes and the 1024-char case replaced; every new
      behaviour test fails on the mutated tree (evidence.tests).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`
      and `src/proto_ext.c` (and `src/scope.c` if added). — 2026-11-27:
      40/40 on all five legs, the seven gates Passed, 0 warnings; MinGW
      clean for the 3 sources, the 5 tests and auth.h / storage.h (no
      src/scope.c — the validators live in src/proto_auth.c).
- [x] `./dev test it --virtual`: `test_auth_live` green including the two
      raw-login refusals; every integration test green before this step
      still green (the validator refuses nothing the suite sends). —
      2026-11-27 (`v1.3.1-sim`, hem.lock): test_auth_live 3/3 alone twice;
      the suite 9 pass / 12 fail, the same binaries and first-failure lines
      as the STEP-M14-080 run.
- [x] auth.h docs, the API-GUIDE sections and the "Migrating from 1.x" rows
      written. — 2026-11-27: auth.h `Scopes (REQ-AUTH-013)` + the
      ext_request / confirm_begin parameters; API-GUIDE `Scopes`,
      `Authentication`, `Automatic recoveries`; five migration rows;
      storage.h disk 0..1.
- [x] REQ-AUTH-013 / 002 / 004 / 009 criteria this step meets ticked with
      evidence (REQ-AUTH-002's scope-set part is STEP-M14-160's,
      REQ-AUTH-009's attended phone run STEP-M14-310's); difference-log rows
      added; TRACE regenerated. — Not ticked: everything but the last
      clause is done (REQ-AUTH-013 5 of 7 — the entry-point and docs
      criteria wait for `ehem_auth_prefetch`, STEP-M14-160; REQ-AUTH-002
      the payload-size and fallback criteria; REQ-AUTH-004 both open
      criteria; REQ-AUTH-009 the rev-4 unit criterion; three difference-log
      rows and a run section); the TRACE regeneration is the lead's (this
      run was told not to regenerate it).
