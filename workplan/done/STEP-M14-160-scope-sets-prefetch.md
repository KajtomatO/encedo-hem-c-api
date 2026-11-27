---
id: STEP-M14-160
title: "Scope sets — the token cache keyed by scope set, eJWT and ext/request send an array for more than one value, ehem_auth_prefetch acquires one bearer (one login or one push) for up to 8 scopes"
milestone: M14
implements: ["REQ-AUTH-014", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-007", "REQ-AUTH-010", "REQ-AUTH-013"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130", "STEP-M14-150"]
evidence:
  commits: ["d5e3fc6", "6463dee"]   # start; the implementation (scope sets in the token cache, the array wire forms, the set 401 retry, ehem_auth_prefetch; cherry-picked from m14/160); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport, pinned clock), tests/unit/test_auth.c 51/51 (`verifies: REQ-AUTH-014, REQ-AUTH-002, REQ-AUTH-003, REQ-AUTH-013`): new test_prefetch_set_one_login (ehem_auth_prefetch of `keymgmt:list keymgmt:gen` → one challenge GET + one token POST whose eJWT scope claim is `[keymgmt:list, keymgmt:gen]` as a JSON array; lookups of each member and of `keymgmt:gen keymgmt:list` return that bearer with 0 requests; a keymgmt:list binding sends it; `keymgmt:del` → its own entry, string claim; the set entry still serves keymgmt:gen; acquisitions 1 → 2 via ehem_auth_test_acquisitions); new test_prefetch_covered_and_extended (a covered prefetch in the other order and a subset → 0 requests; adding keymgmt:del → one exchange with the three-value array; the newest entry serves the members); new test_set_binding_one_acquisition (ehem_proto_request_json declaring `keymgmt:use:<A> keymgmt:use:<B>` → 3 requests, the array claim in the declared order, the call carries that bearer; each member a hit; the set in the other order reuses it and its 403 detail names the declared set); new test_set_401_reacquires_dropped_set (401 on a keymgmt:list request served by the set's bearer → the re-login claim is the set's array, the retry on a fresh connection with the new bearer, both members then hit the new bearer, 6 requests); new test_set_401_failed_reacquire_drops_every_member (review fix: the drop for every member when the re-acquisition FAILS — retention off: the 401's re-acquisition AUTH_EXPIRED with no request, then keymgmt:gen, the set and a keymgmt:gen binding AUTH_EXPIRED with no request, 3 requests in all; retention on, the re-login's challenge GET 500 → EHEM_ERR_DEVICE, then a keymgmt:gen binding logs in for itself with the string claim and sends the new bearer, 7 requests); new test_invalidate_scoped_drops_covering_sets (review fix: ehem_auth_invalidate(ctx, `keymgmt:gen`) drops both sets holding it and keeps keymgmt:del; a pair no entry covers drops nothing; NULL ctx a no-op; the dropped members then re-acquire with their string claims); new test_set_skew_window_member_reacquires (set bearer exp now+120: a member hit at +59, at +60 one acquisition with the string claim of that member alone); new test_prefetch_arg_and_no_session (NULL ctx; NULL, empty, nine values, a duplicate, two storage values — also in a list longer than the 48 quoted characters (review fix) — an invalid member, leading / trailing / double space → ARG, http 0, the whole detail (it names the ninth, the repeated, the second storage and the invalid value; a spacing fault the spacing rule), passphrase and mobile mode with checkin_on_login on; logged out and never-logged-in → AUTH_EXPIRED; retention off: covered → OK, uncovered → AUTH_EXPIRED; 0 requests throughout); new test_set_login_rtc_403_device (challenge 403 with no_auto_checkin and token-POST 403 of a set login → EHEM_ERR_DEVICE / 403 `device RTC not set`, the POST claim the array, no acquisition counted); test_ensure_token_invalid_scope_no_io flipped: the two-value string is no longer refused, four invalid lists added. The other 42 functions (single-scope cache, 401 / 403, RTC, drift, check-in) unchanged and green on the set-keyed cache."
    - "2026-11-27, unit, the other suites: tests/unit/test_ejwt.c 7/7 (`verifies: REQ-AUTH-014`) — new test_ejwt_scope_set_claim: the whole decoded payload for `keymgmt:list` (string, the 1.x bytes), for `keymgmt:list keymgmt:gen` (`scope:[keymgmt:list, keymgmt:gen]` JSON array) and a three-value set in the caller's order; a set with an empty value → ARG; the python fixture test byte-identical. tests/unit/test_json.c 6/6 — new test_word_list_builder (ehem_json_add_word_list: two and three words → arrays in order, one word → string, embedded between other members; empty words and NULLs refused with the object unchanged; renamed from test_array_builders when the unused ehem_json_add_string_array was removed at review). tests/unit/test_ext.c 18/18 (`verifies: REQ-AUTH-007, REQ-AUTH-014`) — new test_request_scope_set_array (whole bodies: two values with ctx, the eight-value array, one value as a string; no Authorization, no login); test_request_arg_bounds flipped (the two-value string removed from the invalid values; the eleven invalid lists still ARG; a list detail names its invalid member). tests/unit/test_confirm.c 10/10 (`verifies: REQ-AUTH-014, REQ-AUTH-009`) — new test_begin_set_one_push_serves_members (the whole ext/request body with the JSON array, one notice with the set string, the approval seeds one entry serving both members and the set in the other order with 0 requests, a non-member is no hit, a system:config binding sends the bearer in one request); test_begin_invalid_scope_no_leg flipped (the two-value string replaced by three invalid lists). tests/unit/test_mobile.c 6/6 (`verifies: REQ-AUTH-010, REQ-AUTH-014`) — new test_prefetch_set_one_push (login_mobile, prefetch of `keymgmt:list keymgmt:search system:config` → 6 requests: session, ext/request with the three-value array, event/new, event/check 202, event/check 200, ext/token; confirm_notice once with the set string; review fix, per the lead note: driven by ext_sim — a wrapper transport around the fake plays the device (joins the ext/request array it received, seals the set for the paired authenticator under scheme A, answers the authreq; on ext/token verifies and opens the forwarded authreply) and the phone (opens its entry of the authreq the SDK relayed on event/new, answers the authreply): sealed, shown and redeemed are each `keymgmt:list keymgmt:search system:config`, and the notice string equals what the phone shows; one acquisition; then ehem_system_config and the keymgmt list / search request paths one request each with that bearer, no broker leg, no device auth request; the set again in another order sends nothing)."
    - "2026-11-27, mutation checks (scratchpad step-m14-160/mut, the tree restored and rebuilt after each): cache_find matching equal sets only → 5 test_auth set tests, test_confirm's and test_mobile's set tests fail; the 401 retry re-acquiring the declared value instead of the dropped set → test_set_401_reacquires_dropped_set fails; the eJWT scope always a string → test_ejwt_scope_set_claim and 5 test_auth tests fail; the ext/request scope always a string → test_ext, test_confirm and test_mobile set tests fail; the chokepoint back on the one-value rule → 7 test_auth, 2 test_ext, 1 test_confirm, 1 test_mobile tests fail. Review fixes (scratchpad step-m14-160/fix/mut, a scratch copy, never the worktree): ehem_auth_reacquire keeping the rejected entry → only test_set_401_failed_reacquire_drops_every_member fails (test_mobile, test_confirm green); the scoped ehem_auth_invalidate dropping equal sets only → only test_invalidate_scoped_drops_covering_sets fails; event/new relaying another value than the authreq → test_prefetch_set_one_push fails (test_auth, test_confirm green)."
    - "2026-11-27, verification matrix (scratchpad step-m14-160/): `./dev ci` gcc 40/40, clang 40/40 (ci.log); `./dev ci --openssl` gcc 40/40, clang 40/40 (ci-openssl.log); `./dev test asan` 40/40, no sanitizer report (asan.log); export_symbols (ehem_auth_prefetch added to tests/unit/exports_baseline_2.0.txt), public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed on every leg; MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_auth.c, src/proto_ext.c, src/ejwt.c, src/json.c, src/proto_common.c, tests/unit/test_auth.c, test_ejwt.c, test_json.c, test_ext.c, test_confirm.c, test_mobile.c, tests/integration/test_auth_live.c, test_ext_login_live.c (cmocka.h from step010/mingw-inc; mingw.log). After the review fixes, again (scratchpad step-m14-160/fix/): `./dev ci` gcc 40/40, clang 40/40 (ci.log); `./dev ci --openssl` gcc 40/40, clang 40/40 (ci-openssl.log); `./dev test asan` 40/40, no sanitizer report (asan.log); the seven gates Passed on every leg; MinGW clean for the same files plus a TU including <ehem/ehem.h> and <ehem/auth.h> (mingw.log)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock; scratchpad step-m14-160/): alone (live-alone-1.log) test_auth_live 4/4 — new test_live_prefetch_set: ehem_auth_prefetch(`keymgmt:list keymgmt:search`) one acquisition, the bearer's scope claim the JSON array of both in order, TTL 3599 s, 295 chars; ensure-token for each member and the reversed set → that bearer; ehem_key_list (2 entries) and ehem_key_search (prefix EHEMTEST, 0 matches) OK with the counter still 1; a second prefetch sends nothing; the three earlier functions unchanged (raw-login POSTs 807-838 ms). test_ext_login_live 1/1 — new set leg: ehem_ext_request(`keymgmt:list system:config`) → the sim's entry decrypts to `keymgmt:list system:config`, authreq exp−iat 3600, the redeemed bearer's scope claim the array of both, GET /api/system/config 200 and GET /api/keymgmt/list 200 with that bearer. `EHEM_TEST_REPEAT=1 ./dev test it --virtual`: start commit (an export of HEAD built in step-m14-160/base, baseline-it.log, 338 s) 15 pass / 6 fail; this tree (after-it.log, 345 s) 15 pass / 6 fail — the same six binaries at the same lines (keymgmt_get :116, update_import :151/164/193/268, wrap :129/153/246, logger :52, sign :187, ecdh :124/161/195); test_auth_live and test_ext_login_live pass in the suite. No disruptive run, no wipe / init (not needed by this step). After the review fixes (the library's list-fault details and json.c changed; no integration test matches them — grep), under the hem.lock on `v1.3.1-sim` (scratchpad step-m14-160/fix/live-*.log): test_auth_live 4/4 (prefetch `keymgmt:list keymgmt:search` → the array claim, TTL 3599 s; the raw-login grammar refusals 400 as before) and test_ext_login_live 1/1 (the set leg: the sealed entry decrypts to `keymgmt:list system:config`, the redeemed bearer's claim the array of both)."
  notes: "Design (lead decision L5, D4, D23). Internal set form: the space-separated string through the existing `scope` parameters — ehem_auth_ensure_token(ctx, `a b`, &tok), ehem_proto_request_raw / _json(…, scope = `keymgmt:use:<kid> keymgmt:use:<ext_kid>`, …) — documented in src/proto_auth.h (SCOPE SETS block) and src/proto_common.h, unit-tested by test_set_binding_one_acquisition; no new internal entry point for bindings (STEP-M14-220 / 230 pass the pair as their scope). Cache (src/proto_auth.c): struct token_entry holds the set as requested; cache_find returns the newest unexpired entry whose set contains every looked-up value in any order (set_has / set_covers, exact case-sensitive comparison); cache_put inserts the new entry at the head, replacing an entry for the same set in any order and scrubbing entries already expired; cache_find_set (equal set, expiry ignored) retrieves the mobile seed; entry_free scrubs every dropped bearer. Lookup path: ensure_set (scope check with the list grammar → covering hit → acquire_set) shared by ehem_auth_ensure_token (what = auth) and the new public ehem_auth_prefetch (what = prefetch; clears the error first; NULL ctx → ARG; NULL / invalid scopes → ARG with detail; covered → OK no I/O; no session → AUTH_EXPIRED no I/O); acquire_set = the former ensure-token body (mobile: one confirm_begin for the set → one ext/request with the array, one push, one notice; passphrase: proactive check-in, acquire_token with the set's array claim, the drift recovery) and counts successes (struct ehem_auth.acquisitions; test seam ehem_auth_test_acquisitions, hidden). 401 (src/proto_common.c): ehem_auth_reacquire(ctx, scope, bearer + 7, &tok) drops every entry holding the rejected bearer and acquires the dropped (newest) entry's whole set — never a cache hit; ehem_auth_invalidate(ctx, scope) now drops every covering entry (only the NULL form is called, reboot / wipe; the scoped form is kept for a later binding and unit-tested by test_invalidate_scoped_drops_covering_sets). Grammar diagnosis: ehem_scope_check runs the list grammar at all four entry points; its detail quotes the scope (48 chars) and names the offending value — the invalid member of a list, the repeated value, the ninth value, the second storage value (the last two named at review) — or, for a spacing fault, the spacing rule (scope_list_diagnose; ehem_scope_list_is_valid uses it); auth.h, API-GUIDE and proto_auth.h say exactly that. Wire: ehem_json_add_word_list (src/json.c; one word → string, several → array, an empty word refused) used by ehem_ejwt_build (an empty value → ARG) and by ehem_ext_request — the step's string-array builder; an ehem_json_add_string_array added beside it had no caller and was removed at review (STEP-M14-170 needs an array-of-objects primitive, not a string array). implements tags: REQ-AUTH-014 at ehem_auth_prefetch, cache_find, acquire_set, ensure_set, ehem_auth_cache_seed, ehem_auth_reacquire, the eJWT claim, json add_word_list and the confirm seed; REQ-AUTH-002 at cache_find; REQ-AUTH-003 at the 401 set retry (proto_common.c) and ehem_auth_reacquire; REQ-AUTH-007 at the ext/request array body; REQ-AUTH-010 at acquire_set's mobile set path; file headers of proto_auth.c, proto_ext.c, ejwt.c / .h and auth.h list REQ-AUTH-014. Docs: auth.h — the top comment, ehem_login (exact match, prefetch a set to cut logins), ehem_login_mobile (one push per acquisition, prefetch, the bearer lifetime = the authreply exp: app 15 min, cap 12 h, 5 min absent; no `broader` advice — grep 0), the Scopes block (prefetch among the checked calls, the three parameters take a value or a set, the wire form, the cache rule), the new ehem_auth_prefetch prototype, ehem_ext_request / ehem_ext_token / the confirm engine / begin / poll; API-GUIDE — Authentication (set-keyed cache, prefetch bullet, mobile push per acquisition and lifetime, the notice gets the set string), Scopes (a scope-sets paragraph, prefetch in the grammar paragraph, the parameters), the module-index row, two Migrating rows (ext_request / confirm_begin scope: a value or a set sent as an array; Fewer logins and pushes: broader scopes → ehem_auth_prefetch). Difference log: two rows (auth/token with an array — the token keeps the array type; ext/request with a two-value set through the SDK and the array ext/token bearer serving both scopes), the row-57 disposition pointer, a run section. Unit mobile set test: driven by ext_sim as the lead note asks (review fix) — a wrapper transport around the fake computes the device's authreq from the ext/request body the SDK sent, the phone's authreply from the authreq the SDK relayed, and opens the authreply the SDK forwarded; the broker legs stay scripted; the real device's seal is test_ext_login_live's. ehem.h: the confirm_timeout_ms and confirm_notice comments say per acquisition (one value or a whole set) and that the notice receives the set string (review fix). REQ criteria ticked: REQ-AUTH-014 10 of 11 (the attended phone criterion is STEP-M14-310's); REQ-AUTH-002 the five remaining rev-2 criteria (all 7 now); REQ-AUTH-003 the two-value-set criterion and the set clause appended to the 401 criterion (all 8 now); REQ-AUTH-007 the unit shapes, the live two-value approval and the rev-3 docs criterion (all 11 now); REQ-AUTH-010 the rev-4 docs criterion (3 of 4; the attended run stays STEP-M14-310's); REQ-AUTH-013 the entry-point and docs criteria (all 7 now). Not done here (the lead's): REQ status changes, TRACE.md regeneration, commits. Cross-repo (not done here): encedo-pkcs11 / encedo-hem-tool mobile users can prefetch at their pin bumps."
reopened: []
cancelled: null
---

**Goal:** one bearer can carry up to 8 scope values (D4): the token cache
holds scope SETS and serves every member from one bearer, the login eJWT
and ext/request send a string for one value and a JSON array for more, and
the new public `ehem_auth_prefetch(ctx, "a b c")` acquires one bearer — one
passphrase login, or one phone push in mobile mode — seeding the cache for
every member until it expires. With exact scope matching on 1.3.1 there is
no "broader scope" any more; a prefetched set is the way to cut logins and
pushes (REQ-AUTH-010). The internal set path is what X-Wing and HPKE with
`ext_kid` need (two `keymgmt:use` values in one token, STEP-M14-220 / 230,
D23).

**Notes:**

*Device facts* — `scope` in auth/token and ext/request is a string (one
value) or an array of 1..8 values, no duplicates, at most one `storage:*`
(OAS 263-268, 409-410, AuthScope 9209-9226); the issued token keeps the
type and grants every listed scope, matched exactly, the first matching
array value wins (OAS 228, 244-252); ext/request seals the values
space-separated and ext/token issues a string for one value and an array for
more (OAS 1446-1454).

*Public API (D4)* — `include/ehem/auth.h`:
`EHEM_API ehem_rc ehem_auth_prefetch(ehem_ctx *ctx, const char *scopes);` —
`scopes` = 1..8 values separated by single spaces, validated by
`ehem_scope_list_is_valid` (STEP-M14-130) → ARG with no I/O (also NULL
`ctx` / `scopes`); when one unexpired entry already covers every value
(superset match, any order — L5) → EHEM_OK with no I/O; a context with no
session → `EHEM_ERR_AUTH_EXPIRED` with no I/O (L5); otherwise ONE
acquisition for the whole set (values already cached elsewhere are not
dropped from it) — passphrase mode: one challenge GET + one token POST
(with the REQ-AUTH-004 / -005 check-ins as for any acquisition); mobile
mode: one ext/request + confirm + ext/token (one push, `confirm_notice`
called once with the set string). The bearer never crosses the public API.
`ehem_ext_request` / `ehem_ext_confirm_begin` accept the same
space-separated form (≤ 8 values) with unchanged signatures.

*Internal* — `src/proto_auth.c`: `struct token_entry` (:42-48) holds a scope
set (≤ 8 values); `cache_find` (:117) serves a request whose value(s) are all
members of an unexpired entry's set (a single-value lookup hits a set entry;
the newest wins); `cache_put` / `ehem_auth_invalidate` (:612) drop an entry
for all of its members — the REQ-AUTH-003 401 retry invalidates the set and
re-acquires the same set; an internal entry point for a set request (e.g.
`ehem_auth_ensure_token_set(ctx, const char *scopes, const char **token)`,
or `ehem_auth_ensure_token` accepting the space-separated form) that
`ehem_proto_request_raw` / `_json` use when a binding declares a set.
`src/ejwt.c` (:199-238) emits `scope` as a string for one value and a JSON
array for more; `src/json.h` gains an array builder (none today, :93-111;
e.g. `ehem_json_add_string_array`); the ext/request body likewise; the
mobile confirm passes the set (`src/proto_auth.c:532`), so one confirmation
covers it. The cache still reads only `exp` from the bearer (the token's
scope type is not parsed). `implements:` tags: REQ-AUTH-014 at
`ehem_auth_prefetch` / the set cache, REQ-AUTH-002 at the cache, REQ-AUTH-003
at the 401 set retry (`src/proto_common.c:219-241`), REQ-AUTH-007 at the
ext/request array body, REQ-AUTH-010 at the mobile set path.

*Header* — auth.h :54-90 (`ehem_login` / `ehem_login_mobile`: no broader
scope under exact matching — prefetch a scope set; the "15-minute bearer"
wording → the authreply exp, phone default 15 min, device cap 12 h),
:340-382 and :560-600 (the scope form of ext_request / confirm_begin), the
new prototype.

*Unit tests* — `tests/unit/test_ejwt.c`: the array claim bytes for two
values (`"scope":["keymgmt:list","keymgmt:gen"]`, exact body), the string
claim for one value unchanged (the python byte fixture of REQ-AUTH-001).
`tests/unit/test_auth.c` (`verifies: REQ-AUTH-014, REQ-AUTH-002,
REQ-AUTH-003`): prefetch `keymgmt:list keymgmt:gen` → exactly one challenge
GET + one token POST, then lookups of each member and of the set in the
other order → a cache hit with zero further requests, `keymgmt:del` →
an entry of its own (per-scope isolation for non-members); a second
prefetch of the covered set in another order → zero transport calls, one
that adds a value → the full new set in one exchange; a binding declaring a
two-value set → one acquisition for the set; a 401 on a request sent with
the set's bearer → the entry dropped for every member, one re-acquire whose
eJWT `scope` is the dropped set's array, the other member then a hit; a set
entry inside the skew window → a member lookup re-acquires that value;
prefetch NULL / `""` / 9 values / a duplicate / two storage values → ARG,
no session → AUTH_EXPIRED, zero requests each; the RTC-403 → DEVICE rule of
STEP-M14-030 re-asserted for a set login. `tests/unit/test_mobile.c`
(`verifies: REQ-AUTH-010, REQ-AUTH-014`): after `ehem_login_mobile`, a
three-value prefetch → one broker session, one ext/request whose `scope` is
the JSON array, one event/new, the polls, one ext/token, `confirm_notice`
once with the set string; then a binding per member → no broker leg and no
device auth request. `tests/unit/test_confirm.c`: `ehem_ext_confirm_begin`
with a two-value scope sends the array and the approval seeds one entry
serving both members. `tests/unit/test_ext.c` (`verifies: REQ-AUTH-007`): a
multi-value ext_request body is a JSON array, a one-value body a string.

*Live tests (virtual HEM)* — `tests/integration/test_auth_live.c` (links
internals): prefetch `keymgmt:list keymgmt:search` → the issued token's scope
claim is an array of both; `ehem_auth_ensure_token` for each member returns
that same bearer; `ehem_key_list` and `ehem_key_search` (an `EHEMTEST`
pattern) succeed on that one login (acquisitions counted through the
internal seam); TTL ≥ 3000. `tests/integration/test_ext_login_live.c`
(REQ-AUTH-007): `ehem_ext_request` with `keymgmt:list system:config` → the
sim's decrypted entry is `keymgmt:list system:config`; the redeemed
bearer's `scope` claim is the JSON array of both; both scopes usable. The
attended real-phone prefetch (one push for a two-value set) is
STEP-M14-310's.

*Docs* — API-GUIDE entry for `ehem_auth_prefetch` (docs_coverage), the
"Authentication: passphrase and mobile" and "Scopes" sections (:151-187);
"Migrating from 1.x": prefetch replaces the "request broader scopes" advice;
ext_request takes up to 8 space-separated values. Append
`ehem_auth_prefetch` to `tests/unit/exports_baseline_2.0.txt`. Cross-repo:
encedo-pkcs11 / encedo-hem-tool mobile users (fewer pushes) at their pin
bumps.

*Difference log* — array scopes on auth/token and ext/request as the virtual
HEM takes them; the issued token's scope type.

*Size:* M.

**Definition of done**
- [x] Set-keyed cache, array eJWT / ext_request bodies, the set 401 retry and
      `ehem_auth_prefetch` implemented; `implements:` tags at the five
      places.
- [x] Unit cases listed above green (`verifies:` REQ-AUTH-014 / 002 / 003 /
      007 / 010).
- [x] `ehem_auth_prefetch` appended to `tests/unit/exports_baseline_2.0.txt`;
      export_symbols and docs_coverage green.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`,
      `src/proto_ext.c`, `src/ejwt.c` and `src/json.c`.
- [x] `./dev test it --virtual`: `test_auth_live` (array token, two bindings
      on one login) and `test_ext_login_live` (two-value approval) green; no
      integration test green before this step fails after it.
- [x] auth.h docs, the API-GUIDE entry / sections and the "Migrating from
      1.x" rows written.
- [x] REQ-AUTH-014 / 002 / 003 / 007 / 010 criteria this step meets ticked
      with evidence (REQ-AUTH-003's set criteria here; its RTC-403, scope-403
      and login-409 criteria were ticked by STEP-M14-030); difference-log
      rows added; TRACE regenerated. — 2026-11-27: the criteria are ticked
      (REQ-AUTH-014 10 of 11, -002 7 of 7, -003 8 of 8, -007 11 of 11, -010
      3 of 4 — the open two are STEP-M14-310's attended phone runs) and the
      difference-log rows and run section are added; left unticked because
      the TRACE.md regeneration (with the status changes) is the lead's.
- [x] REQ-AUTH-013 (carried from STEP-M14-130): the entry-point criterion for ehem_auth_prefetch (an invalid value or list → EHEM_ERR_ARG, zero transport calls) and the docs criterion (prefetch's parameter in auth.h); the call sites switch from one value to the list validator with the JSON-array wire form, and the 'two-value string → ARG' asserts of test_auth / test_ext / test_confirm flip.
