---
id: STEP-M14-160
title: "Scope sets — the token cache keyed by scope set, eJWT and ext/request send an array for more than one value, ehem_auth_prefetch acquires one bearer (one login or one push) for up to 8 scopes"
milestone: M14
implements: ["REQ-AUTH-014", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-007", "REQ-AUTH-010", "REQ-AUTH-013"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130", "STEP-M14-150"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] Set-keyed cache, array eJWT / ext_request bodies, the set 401 retry and
      `ehem_auth_prefetch` implemented; `implements:` tags at the five
      places.
- [ ] Unit cases listed above green (`verifies:` REQ-AUTH-014 / 002 / 003 /
      007 / 010).
- [ ] `ehem_auth_prefetch` appended to `tests/unit/exports_baseline_2.0.txt`;
      export_symbols and docs_coverage green.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`,
      `src/proto_ext.c`, `src/ejwt.c` and `src/json.c`.
- [ ] `./dev test it --virtual`: `test_auth_live` (array token, two bindings
      on one login) and `test_ext_login_live` (two-value approval) green; no
      integration test green before this step fails after it.
- [ ] auth.h docs, the API-GUIDE entry / sections and the "Migrating from
      1.x" rows written.
- [ ] REQ-AUTH-014 / 002 / 003 / 007 / 010 criteria this step meets ticked
      with evidence (REQ-AUTH-003's set criteria here; its RTC-403, scope-403
      and login-409 criteria were ticked by STEP-M14-030); difference-log
      rows added; TRACE regenerated.
- [ ] REQ-AUTH-013 (carried from STEP-M14-130): the entry-point criterion for ehem_auth_prefetch (an invalid value or list → EHEM_ERR_ARG, zero transport calls) and the docs criterion (prefetch's parameter in auth.h); the call sites switch from one value to the list validator with the JSON-array wire form, and the 'two-value string → ARG' asserts of test_auth / test_ext / test_confirm flip.
