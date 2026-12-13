---
id: REQ-AUTH-003
title: Authenticated request path — bearer injection and auth error mapping
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-160 done): needs-reverify → verified — all eight criteria ticked across STEP-M14-030 and 6463dee (the two-value set retry). Rev 2: 2026-11-26 (M14): MEANING CHANGE — a request may declare a scope SET (REQ-AUTH-014) and the 401 retry drops / re-acquires that set; the RTC-not-set 403 of the /api/auth/* endpoints that check the clock maps to EHEM_ERR_DEVICE "device RTC not set" (user decision D2); a login 409 maps to EHEM_ERR_STATE; verified → needs-reverify until STEP-M14-160 is done
source: ARCHITECTURE.md §5, §6, §7 ("no retries in 1.x beyond token re-acquisition and check-in recovery"); encedo-hem-api-doc (401/403 semantics); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (device status mapping; the auth 403 → EHEM_ERR_DEVICE "device RTC not set"), D4 (scope sets), D11 (any-token endpoints), ARCHITECTURE.md §11 M14 phases 2-3; OAS 1.3.1 204-221, 244-251, 327, 343-349, 643-646, 716-717, 863-864, 934-935, 1068-1075, 1144-1147, 1243-1247, 1312-1313, 1417-1418 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.c:133-251 (scope match, bearer validation) and Firmware/src/api_auth.c:141-166, 276-309, 526-561, 604-609, 1869-1898, 2232-2255 (RTC checks) at tag 1.3.1; M14 study auth.json items rtc-403-recovery, bearer-dispatcher-rules, auth-token-challenge (design question 9), cross.json item auth-403-remaps-unchanged
depends_on: ["REQ-AUTH-001", "REQ-AUTH-002", "REQ-API-003", "REQ-API-013", "REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#11-milestones"]
---

# Authenticated request path — bearer injection and auth error mapping

Protocol bindings SHALL declare the scope a request requires — or, for an
operation that needs several scopes in one token, the scope set
(REQ-AUTH-014) — so that the common request path (proto_common) obtains a
token covering it from the cache (REQ-AUTH-002) and sends it as
`Authorization: Bearer <token>`, with bindings never handling tokens
directly.

**Sanctioned retry:** if an authenticated request returns 401 with a cached
token (the token invalidated server-side — after a reboot or a remote lock
every token dies, OAS 219-221), the SDK drops the cache entry that served
it, for every member of its set, re-acquires once (the dropped entry's
set, REQ-AUTH-014), and retries the request once on a fresh connection (a
401 always closes the connection, OAS 213-214). A 401 on the retry maps to
`EHEM_ERR_AUTH_FAILED`. This is the "token re-acquisition" retry
ARCHITECTURE §7 allows; it composes with (and does not multiply) the
REQ-NET-005 check-in retry.

**Mapping** (the device table is REQ-API-013's; this REQ owns how its auth
rows meet the request path and the auth recoveries):
- 401 → `EHEM_ERR_AUTH_FAILED` after the retry above
  (`EHEM_ERR_AUTH_EXPIRED` is produced client-side per REQ-AUTH-002).
- 403 → `EHEM_ERR_SCOPE_DENIED`; 1.3.1 error bodies are empty (OAS 327),
  so the `ehem_last_error` detail names the declared scope.
- **RTC not set** (REQ-API-013's row for the four RTC endpoints): a 403
  from an `/api/auth/*` endpoint that checks the clock — `GET` /
  `POST /api/auth/token` (only with `trusted_ts` on), `GET` /
  `POST /api/auth/init`, `POST /api/auth/ext/request`,
  `POST /api/auth/ext/token` (OAS 345, 643-646, 716, 863, 934, 1312,
  1417) — means the device RTC is not set, a device-state precondition
  rather than an authorisation failure; it maps to `EHEM_ERR_DEVICE` with
  the detail "device RTC not set" (user decision D2, the rc
  `ehem_device_init` already used). It applies after the one check-in
  recovery where the flow has one (the login challenge, REQ-AUTH-001;
  `ext/request` and `ext/token`, REQ-AUTH-007; none for init,
  REQ-AUTH-011), and also when `no_auto_checkin` suppresses it. The
  pairing trio `ext/init` / `ext/validate` / `ext/mac` has no RTC check:
  its 403 is a scope or role refusal (OAS 1068-1075, 1144-1147,
  1243-1247) and stays `EHEM_ERR_SCOPE_DENIED`.
- **Login 409:** a 409 on the login exchange (the device is not
  initialised, or busy with a software install or the post-init disk
  format — OAS 643-646, 716-717) is `EHEM_ERR_STATE` (REQ-API-013) with the
  detail "device not initialised, or busy (software install / disk format
  after init)".
- Further binding-level remaps live with their bindings (`ext/token`
  401 / 406 → `EHEM_ERR_AUTH_FAILED`, REQ-AUTH-007; `ehem_device_init`,
  REQ-AUTH-011; the raw-ECDH policy 403 hint, REQ-OPS-004).
- **Any-token requests** (user decision D11): the endpoints that accept
  any valid token (OAS 252-257 — `crypto/random`, `hpke/seal` to a
  `pubkey`, `POST system/config/attestation` without `kid`) declare "any
  token" instead of a scope; that rule is specified with those bindings
  (REQ-OPS-010, REQ-OPS-015, REQ-SYS-019).

**Rationale:** one chokepoint for bearer handling keeps the twenty-odd
bindings free of token code (ARCHITECTURE §5). **Revision 2 (2026-11-26,
M14 — firmware 1.3.1):** (1) scope matching became exact with up to 8
values per token (OAS 244-251), and X-Wing / HPKE with `ext_kid` need two
values in ONE token, so a request may declare a set and the retry works
on sets (REQ-AUTH-014); (2) the 1.x SDK mapped the RTC 403 to
`EHEM_ERR_SCOPE_DENIED` on the login and ext paths but to
`EHEM_ERR_DEVICE` in `ehem_device_init`; the user unified it (D2, the auth
study's design question 9). The firmware facts behind it: the auth
handlers check the RTC before 409 and do not audit that 403 (OAS 152-156,
345; api_auth.c:150-156, 302-309, 535-538, 606-608, 1895-1898,
2252-2255), while
the pairing trio checks no clock. D2 phrases the rule as "403 on
/api/auth/*"; the pairing trio is excluded here because its 403 is not an
RTC 403 (recorded as a conflict resolved in the M14 decomposition);
(3) 409 now has its own rc (`EHEM_ERR_STATE`, D2), and the login 409
gained the busy cause (OAS 643-646). The bearer rules of 1.3.1 (a header
is validated whenever present, also on open endpoints; over 2048 chars,
malformed, an `ecdh` header member, no `sub` / `scope` → 401 with the
connection closed — OAS 204-214) need no SDK change: the SDK sends only
device-issued bearers and none on unauthenticated bindings.

**Acceptance criteria:**
- [x] An authenticated binding sends `Authorization: Bearer` with the token
      for its declared scope; unauthenticated bindings (status, version,
      checkin) send no Authorization header (fake-transport unit tests). —
      2026-11-27 (STEP-M14-030): test_auth `test_scoped_request_sends_bearer`
      (the bearer the cache acquired, none on the login exchange),
      `test_unauthenticated_bindings_no_bearer` (status, version and the
      three check-in legs carry no Authorization header on a context that
      holds a cached bearer), `test_unscoped_no_bearer_no_retry`.
- [x] 401-with-cached-token: exactly one re-login and one retry on a fresh
      connection, then `EHEM_ERR_AUTH_FAILED` if still rejected (unit test
      asserting the request sequence; recursion/composition guard with
      REQ-NET-005); when the entry was a set, the re-login's eJWT `scope`
      claim is that set's array and the entry is gone for every member
      (unit test). — 2026-11-27 (STEP-M14-030; ticked per the lead's
      tracing decision of 2026-11-27 — the single-scope half):
      test_auth `test_scoped_401_reacquire_then_failed` (6 requests, the
      retry `fresh_connection`, the new bearer), `..._then_success`,
      `test_auth_and_checkin_compose_once_each` (REQ-NET-005 composition),
      test_status_map `test_device_table_every_status` (401 twice →
      AUTH_FAILED / "HTTP 401 (authentication)"), test_keymgmt
      `test_delete_401_after_retry`. The set clause (the re-login's array
      `scope`, the entry dropped for every member) has no code yet: scope
      sets arrive with STEP-M14-160, which proves it with the two-value
      criterion below. — 2026-11-27 (STEP-M14-160, the set clause):
      test_auth `test_set_401_reacquires_dropped_set` — a 401 on a
      `keymgmt:list` request served by the prefetched `keymgmt:list
      keymgmt:gen` bearer: the re-login's eJWT `scope` is
      `["keymgmt:list","keymgmt:gen"]`, the single retry runs on a fresh
      connection with the new bearer, and both members then return the new
      bearer with no request (`ehem_auth_reacquire`, src/proto_common.c);
      the entry gone for every member — shown where no new entry replaces
      it, the re-acquisition failing — by test_auth
      `test_set_401_failed_reacquire_drops_every_member` (retention off:
      the other member, the set and the other member's binding →
      AUTH_EXPIRED with no request, the rejected bearer sent once; the
      re-login's challenge 500: the other member's binding logs in for
      itself and sends the new bearer; a mutant keeping the rejected entry
      fails only this test); test_mobile
      `test_401_retry_composes_with_mobile` (one new confirmation, 12
      requests) and the single-scope tests above stay green.
- [x] A binding that declares a two-value set obtains one bearer for the
      set in one acquisition and sends it (unit test). — 2026-11-27
      (STEP-M14-160): test_auth `test_set_binding_one_acquisition` — a
      POST through `ehem_proto_request_json` declaring
      `keymgmt:use:<kid A> keymgmt:use:<kid B>` (the internal
      space-separated set form, proto_auth.h): 3 requests — GET, POST with
      the claim `["keymgmt:use:<A>","keymgmt:use:<B>"]`, the call with that
      bearer; each member alone is then a hit; the same call declaring the
      set in the other order reuses the bearer (no acquisition) and its
      403 names the declared set in the detail; one acquisition counted.
- [x] 403 on an ordinary authenticated request → `EHEM_ERR_SCOPE_DENIED`
      with `http_status` 403 and a detail naming the declared scope (unit
      test). — 2026-11-27: test_auth `test_scoped_403_scope_denied`
      ("HTTP 403 (scope, role or device policy; declared scope
      'keymgmt:list')", payload kept, no retry), test_status_map
      `test_device_table_every_status`, test_keymgmt
      `test_delete_403_scope`.
- [x] RTC 403 → `EHEM_ERR_DEVICE`, `http_status` 403, detail
      "device RTC not set": the login challenge GET with `no_auto_checkin`
      set, the challenge GET whose one check-in recovery still meets 403,
      the token POST, `ext/request` and `ext/token` after their recovery,
      and both init legs (unit tests, one per endpoint). — 2026-11-27:
      test_auth `test_rtc_unset_optout`, `test_rtc_unset_recovery_still_403`
      (5 requests, no second check-in), `test_rtc_unset_checkin_fails`,
      `test_token_post_403_rtc`, `test_drift_recovery_budget_composes`
      (recovery spent); test_ext `test_request_rtc_403_recovery` (second
      403), `test_request_403_no_auto_checkin` (ext/request and
      ext/token), `test_token_rtc_403_and_409` (ext/token after its
      recovery); test_init `test_init_device_errors` (challenge and commit
      legs); test_status_map `test_auth_403_rows` (all six method / path
      pairs at the request level).
- [x] 403 from `ext/init`, `ext/validate` and `ext/mac` →
      `EHEM_ERR_SCOPE_DENIED` (unit test). — 2026-11-27: test_ext
      `test_init_missing_field_and_403`, `test_pairing_403_scope_denied`
      (validate and mac; the detail names `auth:ext:pair`, no check-in),
      test_status_map `test_auth_403_rows`.
- [x] 409 on the login challenge → `EHEM_ERR_STATE` with the "not
      initialised, or busy" detail; no check-in leg (unit test). —
      2026-11-27: test_auth `test_challenge_409_state` (1 request, the
      detail "device not initialised, or busy (software install / disk
      format after init)"), test_status_map
      `test_checkin_on_login_409_state_once` (no recovery leg, no loop);
      the token POST's 409 (the statement's "login exchange", OAS
      716-717) gets the same detail: test_auth `test_token_post_409_state`
      (2 requests, no check-in, the whole message asserted).
- [x] The retry never re-sends a non-idempotent request that the device
      already executed: 401 means the request was rejected before
      processing, so the single retry is safe for all bindings (assert doc
      basis in notes; no code criterion). *(1.3.1: an invalid bearer is
      refused by the dispatcher before any handler runs, a missing one by
      the handler before the body is processed — OAS 204-214, 152-153.)*
      — 2026-11-27 (STEP-M14-030, doc basis re-read): OAS 204-214 (a
      present bearer is validated for every GET / POST / DELETE before
      dispatch; invalid → 401, connection closed), OAS 152-153 (the
      typical handler order puts 401 before the body — 409 → 401 → 418 →
      400 → 403); firmware Firmware/src/api_keymgmt.c:226-229 (401 before
      any repository access). The SDK retries only on 401
      (src/proto_common.c), on a fresh connection.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] 401-with-cached-token: exactly one re-login and one retry, then
      `EHEM_ERR_AUTH_FAILED` if still rejected (unit test asserting the
      request sequence; recursion/composition guard with REQ-NET-005).
- [x] 403 maps to `EHEM_ERR_SCOPE_DENIED` with device payload in
      `ehem_last_error` (unit test).
