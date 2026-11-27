---
id: REQ-AUTH-014
title: Multi-scope bearers — scope sets in the token cache and ehem_auth_prefetch
status: approved
priority: must
revision: 1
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
- [ ] Unit (tests/unit/test_ejwt.c): a one-value set yields the 1.x claim
      bytes (`"scope":"keymgmt:list"` — the python byte fixture of
      REQ-AUTH-001 unchanged); the set `keymgmt:list keymgmt:gen` yields
      `"scope":["keymgmt:list","keymgmt:gen"]`.
- [ ] Unit (fake transport, tests/unit/test_auth.c):
      `ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:gen")` performs exactly
      one challenge GET and one token POST; afterwards lookups for
      `keymgmt:list`, for `keymgmt:gen` and for the set
      `keymgmt:gen keymgmt:list` perform no acquisition and send that
      bearer; a lookup for `keymgmt:del` acquires an entry of its own.
- [ ] Unit: a second `ehem_auth_prefetch` of a covered set, in another
      order, performs zero transport calls; one that adds a value acquires
      the full new set in one exchange.
- [ ] Unit: a 401 on a request sent with the set's bearer drops the entry
      for every member; the re-acquisition's eJWT `scope` claim is the
      dropped set's array; a following lookup of the other member performs
      no acquisition.
- [ ] Unit: once the set's entry is inside the skew window, a member
      lookup re-acquires — one acquisition for the looked-up value, the
      Lookup rule's miss (crafted bearer payloads).
- [ ] Unit: NULL `ctx` / `scopes` and a grammar failure → `EHEM_ERR_ARG`;
      no session → `EHEM_ERR_AUTH_EXPIRED`; zero transport calls in each.
- [ ] Unit (mobile, tests/unit/test_mobile.c): after `ehem_login_mobile`,
      `ehem_auth_prefetch` of a three-value set runs exactly one
      confirmation — one broker session, one `ext/request` whose `scope`
      is the JSON array, one `event/new`, the polls, one `ext/token` —
      and calls `confirm_notice` once with the set string; afterwards a
      binding for each member causes no broker leg and no device auth
      request.
- [ ] Unit (tests/unit/test_confirm.c): `ehem_ext_confirm_begin` with a
      two-value `scope` sends the JSON array on `ext/request`, and the
      approval seeds one entry that serves both members.
- [ ] Docs: `ehem_auth_prefetch` is documented in include/ehem/auth.h and
      has its docs/API-GUIDE.md entry (the docs_coverage gate).
- [ ] Live (virtual HEM, tests/integration/test_auth_live.c):
      `ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:search")` succeeds;
      the cached bearer's `scope` claim is the JSON array of both values;
      `ehem_auth_ensure_token` for each member returns that same bearer;
      `ehem_key_list` and `ehem_key_search` (an `EHEMTEST` pattern) both
      succeed on it.
- [ ] Attended (real phone, physical validation STEP-M14-310): in mobile
      mode one `ehem_auth_prefetch` of a two-value set rings the phone
      once; after approval two bindings using the two members run with no
      further push. Recorded with it: whether the Encedo HEM Auth app
      approves the set as requested or lets the user narrow it (the device
      does not compare, OAS 1452-1454) — a narrowing app reopens the
      seed-under-the-requested-set rule.
