---
id: REQ-AUTH-013
title: Requested-scope grammar validated client-side
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-160 done): implemented → verified — the prefetch entry point and its docs criterion ticked (6463dee); all seven criteria done. Rev 2: 2026-11-27 (STEP-M14-130 done): approved → implemented — the validators and the three entry points refuse with EHEM_ERR_ARG and zero transport calls (eb9e62b); the ehem_auth_prefetch entry point and its docs are carried by STEP-M14-160. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; D8 client-side pre-validation of the scope grammar, D4 scope sets); ARCHITECTURE.md §11 M14 phase 3 (exact-match scopes, `scope` arrays); OAS 1.3.1 263-287, 409-410, 734-739, 812-817, 1342, 1374-1379, 9199-9226, 9983-9985 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.c:78-130 (isvalid_scope), Firmware/src/api_auth.c:223-274 (scope_parse), Firmware/src/api.h:69-71 (SCOPE_MAX 8, SCOPE_MAX_LEN 44), Firmware/src/misc.c:1144-1151 (isvalid_kid) at tag 1.3.1; M14 study auth.json item auth-token-scope-grammar
depends_on: ["REQ-AUTH-001", "REQ-AUTH-003", "REQ-API-004", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Requested-scope grammar validated client-side

Before any network I/O, the SDK SHALL refuse with `EHEM_ERR_ARG`
(`http_status` 0, an `ehem_last_error` detail naming the offending value)
every requested scope that the firmware 1.3.x scope rules reject: a scope
list is 1..8 values separated by single spaces, with no duplicate and at
most one `storage:*` value, and each value is at most 44 characters and
one of the fixed names, `keymgmt:use:<32 hex digits>` or
`storage:disk<0|1>[:ro|:rw]`.

- **Values** (exact and case-sensitive; OAS 9199-9207, `isvalid_scope`
  api.c:78-130): the fourteen fixed names `auth:ext:pair`,
  `system:config`, `system:upgrade`, `system:shutdown`, `logger:get`,
  `logger:del`, `keymgmt:list`, `keymgmt:search`, `keymgmt:get`,
  `keymgmt:del`, `keymgmt:gen`, `keymgmt:upd`, `keymgmt:imp`,
  `keymgmt:derive`; `keymgmt:use:` followed by exactly 32 hex digits of
  either case (OAS 9203; `isvalid_kid` misc.c:1144-1151 — the key need
  not exist, OAS 286; 12 + 32 = 44 characters, the longest valid value);
  `storage:disk0` and `storage:disk1`, each optionally followed by `:ro`
  or `:rw`. Everything else is invalid: `storage:disk2` (valid only in a
  DEBUG firmware build, api.c:114-120 and OAS 287), the x509 scopes (OAS
  410, 9207), another case (`KEYMGMT:LIST`), a value with trailing data or
  over 44 characters.
- **Lists** (OAS 263-268, 9209-9226; `scope_parse` api_auth.c:223-274):
  1..8 values joined by exactly one ASCII space — no leading, trailing or
  double space, the form `ext/request` seals (OAS 1342, 9983-9985) — no
  value twice, at most one value starting with `storage:`. NULL and `""`
  are invalid. The longest valid list is 8 × 44 + 7 = 359 bytes.
- **Where it applies:** every scope that leaves the SDK passes one of four
  entry points, and all four run the same internal validator before any
  transport call — the token chokepoint `ehem_auth_ensure_token` (every
  authenticated binding, passphrase and mobile mode), `ehem_auth_prefetch`
  (REQ-AUTH-014), `ehem_ext_request` (REQ-AUTH-007) and
  `ehem_ext_confirm_begin` (REQ-AUTH-009; no broker leg fires either).
  The wire form of a list — JSON string for one value, JSON array for
  more — is REQ-AUTH-014's.
- **Residual device 400:** a 400 on `POST /api/auth/token` (the scope is
  its only 400 cause after the JWT checks, OAS 812-817) maps to
  `EHEM_ERR_ARG` with `http_status` 400 (REQ-API-013) and a detail that
  names the requested scope — the case of a target whose rules are
  narrower than this list. On `POST /api/auth/ext/request` a 400 maps the
  same way; its detail names the scope beside the `epk`, which the device
  can still refuse after the client checks (not a valid X25519 key, or a
  low-order point — OAS 1374-1376).
- Out of scope here: whether a token's scope grants an endpoint (the
  device's exact-match check; a 403 is REQ-AUTH-003's), and the range of
  the storage bindings' `disk` argument (REQ-SYS-010).

**Rationale:** firmware 1.3.1 made the requested `scope` required and
validated (OAS 263-268, change list 409-410); 1.2.2 copied any string
unchecked. The device detects a refused scope only after the `jti` is
consumed (OAS 812-817), so the challenge is burned; every non-200 login
counts toward the device-wide failure counter that raises the reply delay
of every client to 1.5 s after more than three failures (OAS 734-739); and
the 1.x SDK reported the refusal as `EHEM_ERR_DEVICE` "HTTP 400". The rule
is small and deterministic, so the SDK checks it locally (user decision
D8, 2026-11-26). The SDK's own bindings request valid values only — except
`ehem_storage_unlock` / `ehem_storage_lock`, which accept disk 0..2 today
(src/proto_storage.c:55, :73); with this check a disk-2 request is refused
at the chokepoint even before REQ-SYS-010 narrows the argument. The
≤ 1023-byte free-text rule of `ehem_ext_request` (REQ-AUTH-007 rev 2,
src/proto_ext.c:392-395) is replaced by this grammar.

**Acceptance criteria:**
- [x] Unit (validator, tests/unit/test_auth.c): accepted — each of the
      fourteen fixed names; `keymgmt:use:` + 32 lowercase hex and + 32
      uppercase hex; `storage:disk0`, `storage:disk1`, `storage:disk1:ro`,
      `storage:disk0:rw`. Refused — `keymgmt:use:` + 31 hex, + 33 hex, + 32
      characters with one non-hex; `keymgmt:use:`; `storage:disk2`;
      `storage:disk1:xx`; `storage:disk`; `keymgmt:all`; `KEYMGMT:LIST`; a
      45-character value; NULL; `""`. — 2026-11-27 (STEP-M14-130):
      test_auth `test_scope_value_grammar` — the 14 fixed names (count
      asserted), `keymgmt:use:` + 32 lower / upper / mixed hex (44 chars,
      the longest value), the four storage forms plus `disk0:ro` /
      `disk1:rw` accepted; every listed refusal plus `storage:disk2:rw`,
      `storage:disk1:`, `storage:disk01`, `storage:disk1:RW`,
      `keymgmt:use`, `Keymgmt:list`, three x509-style names, leading /
      trailing data and a two-value string refused (two 45-char values,
      length asserted); validator `ehem_scope_value_is_valid`
      (src/proto_auth.c).
- [x] Unit (lists): eight distinct valid values accepted; nine values, a
      duplicate, two storage values (`storage:disk0 storage:disk1:ro`),
      a leading, a trailing and a double space each refused. —
      2026-11-27 (STEP-M14-130): test_auth `test_scope_list_grammar` —
      eight distinct values (one storage) and the 359-byte longest list
      accepted, one- and two-value lists accepted; nine values, a
      duplicate, `storage:disk0 storage:disk1:ro`, `storage:disk0
      storage:disk0:rw`, a leading, a trailing and a double space, a tab,
      an invalid member, `" "`, `""` and NULL refused
      (`ehem_scope_list_is_valid`, for the sets of STEP-M14-160).
- [x] Unit (fake transport): an invalid scope through each entry point —
      `ehem_auth_ensure_token`, `ehem_auth_prefetch`, `ehem_ext_request`,
      `ehem_ext_confirm_begin` — returns `EHEM_ERR_ARG` with
      `http_status` 0, a detail naming the value, and zero transport
      calls (no challenge GET, no broker leg). — 2026-11-27 (STEP-M14-160,
      the fourth entry point and the list grammar at all four): test_auth
      `test_prefetch_arg_and_no_session` — `ehem_auth_prefetch` with NULL,
      `""`, nine values, a duplicate, two storage values, an invalid
      member and a leading / trailing / double space → ARG, http 0, the
      whole detail naming the scope and, for a list, the offending value
      (the invalid member, the repeated value, the ninth value, the second
      storage value — also past the 48 quoted characters of a long list)
      or, for a spacing fault (an empty value), the spacing rule,
      in passphrase and mobile mode, 0 requests; the three other entry
      points now run the list validator (`ehem_scope_check` →
      `ehem_scope_list_is_valid`'s diagnosis): test_auth
      `test_ensure_token_invalid_scope_no_io`, test_ext
      `test_request_arg_bounds` and test_confirm
      `test_begin_invalid_scope_no_leg` refuse invalid lists (duplicate,
      two storage values, an invalid member, a double space) and no longer
      refuse a valid two-value list — those 'two-value string → ARG'
      asserts flipped to the set tests (`test_set_binding_one_acquisition`,
      `test_request_scope_set_array`,
      `test_begin_set_one_push_serves_members`). Mutation: the chokepoint
      back on the one-value rule → 7 test_auth, 2 test_ext, 1 test_confirm
      and 1 test_mobile tests fail. — 2026-11-27
      (STEP-M14-130, three of the four entry points; not ticked:
      `ehem_auth_prefetch` arrives with STEP-M14-160): test_auth
      `test_ensure_token_invalid_scope_no_io` (8 invalid values, passphrase
      and mobile mode, `checkin_on_login` on — ARG, http 0,
      `invalid scope '<value>'` in the detail, 0 requests; a 299-char
      value cut with `...`), test_ext `test_request_arg_bounds` (a 45-char
      value, `storage:disk2`, `KEYMGMT:LIST`, a two-value string, `""` →
      ARG, http 0, `ext/request: invalid scope '<value>'`, 0 requests),
      test_confirm `test_begin_invalid_scope_no_leg` (5 values → ARG, http
      0, no handle, 0 requests, no push notice). Not evidence for this
      box: `ehem_storage_unlock(ctx, 2, 1)` / `ehem_storage_lock(ctx, 2)`
      → ARG come from the bindings' own 0..1 range check, before any scope
      is built (test_logger_storage `test_storage_errors_and_guards`
      asserts `storage/unlock: disk must be 0..1` / `storage/lock: disk
      must be 0..1`, http 0, 0 requests — REQ-SYS-010's); the validator's
      own `storage:disk2` refusal is `test_scope_value_grammar`'s.
- [x] Unit: a device 400 on `POST /api/auth/token` returns `EHEM_ERR_ARG`
      with `http_status` 400 and a detail naming the requested scope. —
      2026-11-27 (STEP-M14-130): test_auth `test_token_post_400_names_scope`
      (2 requests, ARG / 400, the whole detail `/api/auth/token: HTTP 400
      (device refused the requested scope 'storage:disk1:rw')`, no
      check-in); the ext/request half: test_ext
      `test_request_400_names_scope_and_epk` (ARG / 400, `... scope
      'keymgmt:derive', or the epk - not a valid X25519 key, or a
      low-order point)`, 1 request).
- [x] Unit: the suite uses only valid scopes — the placeholder scopes of
      test_auth.c and test_confirm.c (`"s"`, `"s2"`) and the 1024-byte
      scope case of test_ext.c are replaced by valid values and by
      invalid-value cases. — 2026-11-27 (STEP-M14-130): test_auth
      `test_arg_validation` uses `keymgmt:list`; test_confirm's eight
      `"s"` / `"s2"` begins use `keymgmt:gen` / `keymgmt:del`; test_ext's
      `"s"` requests use `keymgmt:list` and its 1024-byte scope became the
      invalid-value cases above. Before the change the unit suite ran
      with the validator and only those placeholder cases failed (test_ext
      1, test_confirm 4, test_auth 1 — every other binary green, so no
      binding requests an invalid scope). The `"s"` left in test_ejwt.c
      (NULL-argument cases of the eJWT builder) and test_ext_sim.c (a
      scheme-A codec plaintext) is never requested from the SDK.
- [x] Live (virtual HEM, test_auth_live): two raw logins built with the
      internal eJWT builder past the validator — scope `storage:disk2`
      and a nine-value array — are each refused by the device with 400,
      so the client rule matches the target (two failures stay under the
      delay escalation, OAS 736-737); a difference from the OpenAPI goes
      into docs/FW-1.3.1-DIFFERENCES.md — in particular a target that
      accepts `storage:disk2` is a DEBUG build (OAS 287): recorded there,
      that leg is not asserted, and the client keeps the release rule. —
      2026-11-27 (STEP-M14-130, `v1.3.1-sim`, under the hem.lock, twice):
      test_auth_live `test_live_scope_grammar_refusals` 3/3 functions green
      — a raw login with `keymgmt:list` → 200 (proves the raw builder),
      `storage:disk2` → `EHEM_ERR_ARG` / 400 (a release-rules target, not
      DEBUG), nine valid distinct values as an array → `EHEM_ERR_ARG` /
      400; then `ehem_auth_ensure_token(ctx, "storage:disk2")` → ARG,
      http 0. No difference from the OAS; the grammar and the reply
      padding (~500 ms on every token POST, 200 and 400 alike) are
      recorded as rows in docs/FW-1.3.1-DIFFERENCES.md.
- [x] Docs: include/ehem/auth.h states the scope grammar above once
      (values, lists, `EHEM_ERR_ARG` before any I/O) and the scope
      parameters of `ehem_ext_request`, `ehem_ext_confirm_begin` and
      `ehem_auth_prefetch` refer to it; docs/API-GUIDE.md carries the same
      rule. — 2026-11-27 (STEP-M14-160, the remaining parameter): the
      "Scopes" block names `ehem_auth_prefetch()` among the checked entry
      points and says the three scope parameters take one value or a set
      (a refused list's detail names the value, or the spacing rule);
      `ehem_auth_prefetch`'s
      `scopes` and the `scope` of `ehem_ext_request` /
      `ehem_ext_confirm_begin` refer to "Scopes" above; API-GUIDE "Scopes"
      lists prefetch among the checked calls and the three set-taking
      parameters. — 2026-11-27 (STEP-M14-130; not ticked: `ehem_auth_prefetch`
      does not exist before STEP-M14-160): auth.h "Scopes (REQ-AUTH-013)"
      block after `ehem_login_mobile` (exact match, the value grammar,
      disk 0..1, the list grammar, ARG / http 0 before any I/O, the
      residual 400), the `scope` parameters of `ehem_ext_request` and
      `ehem_ext_confirm_begin` refer to it (one value each); API-GUIDE
      "Scopes" carries the same rule; storage.h names disk 2 refused.
