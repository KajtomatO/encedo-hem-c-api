---
id: REQ-AUTH-014
title: Multi-scope bearers — scope sets in the token cache and ehem_auth_prefetch
status: implemented
priority: must
revision: 3   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 2: 2026-11-27 (STEP-M14-160 done): approved → implemented — ten of eleven criteria ticked (6463dee: the set cache, the array eJWT, the set 401 retry, ehem_auth_prefetch live on the virtual HEM); the attended phone criterion is carried by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; D4 scope sets internal and public, `ehem_auth_prefetch`; D23 X-Wing and HPKE with ext_kid use a two-value set); ARCHITECTURE.md §11 M14 phase 3 (`scope` arrays) and the M14 decomposition record; OAS 1.3.1 228, 248-251, 263-268, 734-739, 770-772, 1342, 1361, 1446-1454, 7197-7198, 7275-7276, 7376-7377, 7507-7508, 9209-9226, 9975-9988 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.c:133-176 (scope_match / api_scope_find — exact match, array values checked in order, the first match grants), Firmware/src/api_auth.c:223-274 (scope_parse) and :2609-2614 (ext/token: one value → string, more → array) at tag 1.3.1; M14 study auth.json items scope-arrays-multi-scope-token and mobile-mode-consequences, pqc.json item multi-scope-token
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-009", "REQ-AUTH-010", "REQ-AUTH-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Multi-scope bearers — scope sets in the token cache and ehem_auth_prefetch

The SDK SHALL cache every bearer as one entry keyed by the scope set it was
requested for (1..8 values, REQ-AUTH-013) and serve each scope lookup from
an unexpired entry whose set contains every looked-up value, so that one
acquisition — one login, or one phone confirmation in mobile mode — covers
all members of the set.

- **Public call** (include/ehem/auth.h):
  `EHEM_API ehem_rc ehem_auth_prefetch(ehem_ctx *ctx, const char *scopes);`
  — `scopes` is 1..8 values separated by single spaces (REQ-AUTH-013; a
  NULL argument or a grammar failure is `EHEM_ERR_ARG` with no I/O). When
  one unexpired entry already covers every value it returns `EHEM_OK` with
  no I/O; otherwise it performs ONE acquisition for the whole set —
  passphrase mode: one challenge GET and one token POST (REQ-AUTH-001,
  with the REQ-AUTH-004 / REQ-AUTH-005 check-ins as for any acquisition);
  mobile mode: one confirmation (REQ-AUTH-009 begin / wait / cancel,
  bounded by `confirm_timeout_ms`, `confirm_notice` called once with the
  set string). A context with no session returns `EHEM_ERR_AUTH_EXPIRED`
  with no I/O (REQ-AUTH-002). The bearer never crosses the public API.
- **Wire form:** a one-value set is sent as a JSON string — the 1.x bytes,
  unchanged; a larger set as a JSON array of strings in the caller's
  order. This is the eJWT `scope` claim of `POST /api/auth/token` and the
  `scope` member of `POST /api/auth/ext/request` (OAS 228, 1361, 9209-9226);
  the device issues a token of the requested type (OAS 770-772), and
  `ext/token` issues a string for one approved value and an array for more
  (OAS 1446-1448; api_auth.c:2614).
- **Lookup:** a binding declares the value it needs — or, for an operation
  that needs two scopes in one token, the set (X-Wing and HPKE with
  `ext_kid`: `keymgmt:use:<kid> keymgmt:use:<ext_kid>`, OAS 7197-7198,
  7275-7276, 7376-7377, 7507-7508). An unexpired entry whose set contains every
  looked-up value serves it, in any order; on a miss the looked-up set is
  acquired. Entries for different sets coexist, and a value may belong to
  several entries (any unexpired one serves).
- **Expiry:** an entry expires as REQ-AUTH-002 computes it from its bearer,
  for all its members at once.
- **401:** a 401 on a request sent with an entry's bearer drops that entry
  for every member, and the single re-acquisition of REQ-AUTH-003 requests
  the dropped entry's set — a prefetched set comes back with one login or
  one confirmation, not one per member.
- **Mobile mode:** a miss fires one confirmation for the looked-up set;
  `ehem_auth_prefetch` fires one for the whole set; `ehem_ext_confirm_begin`
  accepts a set in `scope`. The approved bearer is seeded under the
  REQUESTED set — REQ-AUTH-009's rule; the device does not compare the
  app-approved scope with the request (OAS 1452-1454, 9986-9988).
- `ehem_logout` and a new `ehem_login` / `ehem_login_mobile` drop every
  entry (REQ-AUTH-002, REQ-AUTH-010), unchanged.

**Rationale:** firmware 1.3.1 matches the required scope exactly (OAS
248-251; api.c:133-176): the 1.2.2 prefix match that let a broader scope
stand in is gone, and the per-KID crypto scope has no wider form. A token
request may instead carry up to 8 values, and the token grants each of
them (OAS 228, 263-268). Without sets every new value costs one login —
600 000 PBKDF2 rounds plus the device's ≥ 500 ms reply padding (OAS
734-739) — and, in mobile mode, one phone push per value (REQ-AUTH-010).
Two 1.3.1 operations cannot work at all with one value per token: X-Wing
and HPKE with `ext_kid` require both `keymgmt:use` values in one bearer
(OAS 7197-7198, 7275-7276, 7376-7377, 7507-7508). The user chose sets both inside the
cache and as a public call (D4, 2026-11-26): one login, or one push, seeds
the cache for every member — which is why a member lookup is served by the
set's entry (the pqc study had proposed exact keys only). The
space-separated public form mirrors the firmware's own sealed form (OAS
1342; `scope_parse` joins the values with single spaces) and keeps the
`const char *scope` parameters of `ehem_ext_request` and
`ehem_ext_confirm_begin`. A duplicate in a set is a grammar error
(REQ-AUTH-013) — an exact, case-sensitive comparison; `kid == ext_kid`
for X-Wing / HPKE is refused by those bindings themselves, compared
ignoring case, before any I/O (REQ-OPS-014, REQ-OPS-015, REQ-OPS-016).

**Acceptance criteria:**
- [x] Unit (tests/unit/test_ejwt.c): a one-value set yields the 1.x claim
      bytes (`"scope":"keymgmt:list"` — the python byte fixture of
      REQ-AUTH-001 unchanged); the set `keymgmt:list keymgmt:gen` yields
      `"scope":["keymgmt:list","keymgmt:gen"]`. — 2026-11-27
      (STEP-M14-160): test_ejwt `test_ejwt_scope_set_claim` — the whole
      decoded payload for `keymgmt:list` (`…,"scope":"keymgmt:list"}`), for
      the set (`…,"scope":["keymgmt:list","keymgmt:gen"]}`) and for a
      three-value set in the caller's order; a set with an empty value (a
      leading, trailing or double space, `" "`) → `EHEM_ERR_ARG`, no token;
      `test_ejwt_matches_python_fixture` byte-identical as before
      (src/ejwt.c through `ehem_json_add_word_list`, src/json.c; test_json
      `test_word_list_builder`). Mutation: the claim always a string → this
      test and five test_auth set tests fail.
- [x] Unit (fake transport, tests/unit/test_auth.c):
      `ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:gen")` performs exactly
      one challenge GET and one token POST; afterwards lookups for
      `keymgmt:list`, for `keymgmt:gen` and for the set
      `keymgmt:gen keymgmt:list` perform no acquisition and send that
      bearer; a lookup for `keymgmt:del` acquires an entry of its own. —
      2026-11-27 (STEP-M14-160): test_auth `test_prefetch_set_one_login` — 2
      requests (GET, then the POST whose eJWT claim is
      `["keymgmt:list","keymgmt:gen"]`), the three lookups return that
      bearer with 0 more requests, a `keymgmt:list` binding
      (`ehem_proto_request_json`) sends it, `keymgmt:del` → 2 more requests
      with the claim `"keymgmt:del"`, and the set entry still serves
      `keymgmt:gen`; acquisitions counted 1 then 2 (the internal seam
      `ehem_auth_test_acquisitions`). Mutation: `cache_find` matching equal
      sets only → this and four more set tests fail.
- [x] Unit: a second `ehem_auth_prefetch` of a covered set, in another
      order, performs zero transport calls; one that adds a value acquires
      the full new set in one exchange. — 2026-11-27 (STEP-M14-160):
      test_auth `test_prefetch_covered_and_extended` — `keymgmt:gen
      keymgmt:list` and `keymgmt:gen` after the set → 0 requests;
      `keymgmt:list keymgmt:gen keymgmt:del` → one GET + one POST whose
      claim is the three-value array; the newest entry then serves
      `keymgmt:del` and `keymgmt:list`.
- [x] Unit: a 401 on a request sent with the set's bearer drops the entry
      for every member; the re-acquisition's eJWT `scope` claim is the
      dropped set's array; a following lookup of the other member performs
      no acquisition. — 2026-11-27 (STEP-M14-160): test_auth
      `test_set_401_reacquires_dropped_set` — prefetch, a `keymgmt:list`
      GET → 401, re-login POST claim `["keymgmt:list","keymgmt:gen"]`, the
      retry on a fresh connection with the new bearer (6 requests); then
      `keymgmt:gen` and `keymgmt:list` → the new bearer, 0 requests
      (`ehem_auth_reacquire`, src/proto_common.c 401 path). The drop for
      every member on its own (when the re-acquisition fails, so no new
      entry replaces the old one): test_auth
      `test_set_401_failed_reacquire_drops_every_member` — retention off:
      the 401's re-acquisition is AUTH_EXPIRED with no request, then
      `keymgmt:gen`, the set and a `keymgmt:gen` binding → AUTH_EXPIRED
      with no request (3 requests in all, the rejected bearer sent once);
      retention on, the re-login's challenge GET → 500 (`EHEM_ERR_DEVICE`):
      a `keymgmt:gen` binding then logs in for itself (claim
      `"keymgmt:gen"`) and sends the new bearer. Mutation: the retry re-
      acquiring the declared value → `test_set_401_reacquires_dropped_set`
      fails; the rejected entry kept (not dropped) → only
      `test_set_401_failed_reacquire_drops_every_member` fails (2026-11-27,
      scratch copy).
- [x] Unit: once the set's entry is inside the skew window, a member
      lookup re-acquires — one acquisition for the looked-up value, the
      Lookup rule's miss (crafted bearer payloads). — 2026-11-27
      (STEP-M14-160): test_auth `test_set_skew_window_member_reacquires` —
      set bearer `exp` now + 120: `keymgmt:gen` at now + 59 → that bearer,
      0 requests; at now + 60 → one GET + one POST with the claim
      `"keymgmt:gen"` (the value alone), the new bearer.
- [x] Unit: NULL `ctx` / `scopes` and a grammar failure → `EHEM_ERR_ARG`;
      no session → `EHEM_ERR_AUTH_EXPIRED`; zero transport calls in each. —
      2026-11-27 (STEP-M14-160): test_auth `test_prefetch_arg_and_no_session`
      — NULL ctx → ARG; NULL, `""`, nine values, a duplicate, two storage
      values (also in a list longer than the 48 quoted characters), an
      invalid member, a leading / trailing / double space →
      ARG, http 0, the whole detail asserted (e.g. `prefetch: invalid scope
      'keymgmt:list keymgmt:gen keymgmt:list' - value 'keymgmt:list'
      appears twice`; the ninth value, the second storage value and the
      invalid member are named the same way, a spacing fault names the
      spacing rule), in passphrase and mobile mode with
      `checkin_on_login` on; after logout and on a never-logged-in context
      → AUTH_EXPIRED; 0 requests throughout; with
      `no_credential_retention` a covered set → OK and an uncovered one →
      AUTH_EXPIRED, no request.
- [x] Unit (mobile, tests/unit/test_mobile.c): after `ehem_login_mobile`,
      `ehem_auth_prefetch` of a three-value set runs exactly one
      confirmation — one broker session, one `ext/request` whose `scope`
      is the JSON array, one `event/new`, the polls, one `ext/token` —
      and calls `confirm_notice` once with the set string; afterwards a
      binding for each member causes no broker leg and no device auth
      request. — 2026-11-27 (STEP-M14-160): test_mobile
      `test_prefetch_set_one_push` — `keymgmt:list keymgmt:search
      system:config`: 6 requests (session, `ext/request` with the body
      `{"epk":…,"scope":["keymgmt:list","keymgmt:search","system:config"]}`,
      `event/new`, `event/check` 202, `event/check` 200, `ext/token`), one
      notice with the set string, one acquisition; then
      `ehem_system_config` and the `keymgmt:list` / `keymgmt:search`
      request paths → one request each with that bearer; the set again in
      another order → nothing sent, no notice. The device and the phone are
      simulated with ext_sim around the fake transport: the device joins the
      `ext/request` array it received and seals `keymgmt:list
      keymgmt:search system:config` for the paired authenticator, the phone
      opens exactly that set from the authreq the SDK relayed on
      `event/new` (the string the notice announced) and answers the
      authreply, and the authreply the SDK forwards on `ext/token` verifies
      and opens to the set on the device. Mutation: `event/new` relaying
      another value than the authreq → this test fails, test_confirm stays
      green (2026-11-27, scratch copy). The real device's seal and the
      array bearer are test_ext_login_live's.
- [x] Unit (tests/unit/test_confirm.c): `ehem_ext_confirm_begin` with a
      two-value `scope` sends the JSON array on `ext/request`, and the
      approval seeds one entry that serves both members. — 2026-11-27
      (STEP-M14-160): test_confirm `test_begin_set_one_push_serves_members`
      — the whole `ext/request` body `{"epk":…,"scope":["keymgmt:list",
      "system:config"]}`, one notice with the set string; after the
      approval `keymgmt:list`, `system:config` and the set in the other
      order return the same cached bearer with 0 requests, `keymgmt:gen`
      is no hit (AUTH_EXPIRED, nothing sent), and `ehem_system_config`
      sends that bearer in one request.
- [x] Docs: `ehem_auth_prefetch` is documented in include/ehem/auth.h and
      has its docs/API-GUIDE.md entry (the docs_coverage gate). —
      2026-11-27 (STEP-M14-160): the prototype's comment after the
      "Scopes" block (validation, the covered no-I/O case, one acquisition
      per mode, no session, the 401 rule); API-GUIDE module-index row,
      "Authentication" and "Scopes" (scope sets) and a "Migrating from
      1.x" row; docs_coverage and export_symbols green (`./dev ci`, both
      compilers; `ehem_auth_prefetch` in
      tests/unit/exports_baseline_2.0.txt).
- [x] Live (virtual HEM, tests/integration/test_auth_live.c):
      `ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:search")` succeeds;
      the cached bearer's `scope` claim is the JSON array of both values;
      `ehem_auth_ensure_token` for each member returns that same bearer;
      `ehem_key_list` and `ehem_key_search` (an `EHEMTEST` pattern) both
      succeed on it. — 2026-11-27 (STEP-M14-160, `v1.3.1-sim`, under the
      hem.lock, alone and in the suite): test_auth_live
      `test_live_prefetch_set` (4/4 functions) — one acquisition (the
      internal counter), the bearer's `scope` claim
      `["keymgmt:list","keymgmt:search"]`, TTL 3599 s, 295 chars; both
      members and the set in the other order return that bearer;
      `ehem_key_list` (2 entries) and `ehem_key_search` (prefix `EHEMTEST`,
      0 matches) succeed with the counter still 1, and a second prefetch of
      the set sends nothing. Also live: test_ext_login_live — a two-value
      `ehem_ext_request` is sealed as `keymgmt:list system:config`, its
      `ext/token` bearer carries the array and serves both scopes
      (REQ-AUTH-007's criterion).
- [ ] Attended (real phone, physical validation STEP-M14-310): in mobile
      mode one `ehem_auth_prefetch` of a two-value set rings the phone
      once; after approval two bindings using the two members run with no
      further push. Recorded with it: whether the Encedo HEM Auth app
      approves the set as requested or lets the user narrow it (the device
      does not compare, OAS 1452-1454) — a narrowing app reopens the
      seed-under-the-requested-set rule.
      — 2026-12-13 (STEP-M14-310): not run (no phone session). The user
      skipped the remaining physical tests on 2026-12-13 ("Skip remaning
      tests"), and STEP-M14-310 closed without them. Open; whether the
      app narrows the set stays unknown.
