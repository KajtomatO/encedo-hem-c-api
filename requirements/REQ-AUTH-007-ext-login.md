---
id: REQ-AUTH-007
title: ExtAuth login bindings — request and token (push-confirm bearer issuance)
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-160 done): needs-reverify → verified — all eleven criteria ticked across STEP-M14-150 and 6463dee (the array ext/request body, the live two-value keymgmt:list system:config bearer). Rev 3: 2026-11-26 (M14): MEANING CHANGE — `scope` follows the 1.3.1 rules (REQ-AUTH-013; one value or a set sent as an array, REQ-AUTH-014) instead of ≤ 1023 free bytes; ctx / note out of range are a device 400 (pre-empted with EHEM_ERR_ARG); strict base64 epk; `ctx` bound into the authreq `jti` MAC (mismatch → 401 without consuming the nonce); bearer exp = authreply exp capped at 12 h, 5 min when absent; new 406 causes; the RTC 403 that survives recovery → EHEM_ERR_DEVICE; verified → needs-reverify until STEP-M14-150 / STEP-M14-160 are done
source: user decision 2026-07-22 (M8 decomposition); encedo-hem-api-doc auth/ext-request.md, ext-token.md; encedo_firmware api_auth.c:1289 (alter_requested_scope), :1329 (request), :1588 (token), crypto.c:3177 (grant_ext_jwt_auth_token); hem-api-tester test_6.php; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping, auth 403), D4 (scope sets), D8 / D26 (client-side validation, strict base64), ARCHITECTURE.md §11 M14 phase 3 (`ext/request` `ctx` bound into the reply); OAS 1.3.1 228, 263-268, 360-372, 413-414, 1300-1400, 1404-1500, 9844-9873, 9892-9940, 9975-10004 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_auth.c:1815-1867 (alter_requested_scope), :1869-2230 (ext/request; ctx bound into the jti MAC :2108), :2232-2614 (ext/token; exp :2609-2613), Firmware/src/main.h:148-149 at tag 1.3.1; M14 study auth.json items ext-request-scope-ctx-note-rules, ext-request-rewrite-lifetime-docs, ext-token-ctx-binding, ext-token-exp-scope-errors, ext-b64-strict-args, auth-delay-padding, cross.json item ext-token-406-unchanged; M14 baseline 2026-11-26 (test_ext_login_live fails on the `devid` assertion)
depends_on: ["REQ-AUTH-004", "REQ-AUTH-006", "REQ-AUTH-013", "REQ-SYS-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# ExtAuth login bindings — request and token (push-confirm bearer issuance)

The SDK SHALL provide bindings for the two unauthenticated ExtAuth login
endpoints of firmware 1.3.x — `ehem_ext_request` (emit an `authreq`
every paired authenticator can decrypt, for a scope or scope set that
passes REQ-AUTH-013) and `ehem_ext_token` (exchange a countersigned
`authreply` for a bearer).

- **Access (both):** NO bearer parsed or required (OAS 1309, 1414; a sent
  but invalid `Authorization` header is a dispatcher 401). Preconditions
  in order: RTC set (else **403**), initialised (else 409), not busy (else
  409), `fls_state==0` (else 409) (OAS 1312-1313, 1417-1418). On 403 the
  SDK runs the single check-in-and-retry recovery exactly once per binding
  call — the REQ-AUTH-004 recovery pattern (whose budget is likewise per
  acquisition call, not per context), honoring `no_auto_checkin` and the
  check-in recursion guard; a 403 that remains is `EHEM_ERR_DEVICE`
  "device RTC not set" (REQ-AUTH-003). A 409 is `EHEM_ERR_STATE`
  (REQ-API-013).
- **`ehem_ext_request(ctx, epk_b64, scope, ctx_str, note, &out)`** →
  POST `/api/auth/ext/request` `{"epk", "scope", "ctx"?, "note"?}`;
  200 → `{authreq, epk}` (`ehem_ext_request_info`). Rules (OAS 1312-1335,
  1372-1381, 9844-9873):
  - `epk_b64`: strict standard base64 of 32 bytes (REQ-AUTH-006's rule);
    the device also refuses a non-X25519 or low-order key with 400.
  - `scope`: one value or up to 8 values separated by single spaces,
    validated by REQ-AUTH-013 (replaces the 1.x "≤ 1023 bytes"); sent as
    a JSON string for one value and a JSON array for more
    (REQ-AUTH-014; OAS 1361). The device seals the values joined by single
    spaces (OAS 1342).
  - `ctx_str` 1..64 BYTES and `note` 1..128 BYTES (UTF-8 bytes, not
    characters); out of range is a device 400 on 1.3.1 (it was silently
    dropped on 1.2.2) — the SDK pre-empts it with `EHEM_ERR_ARG`. `ctx` is
    bound into the authreq `jti` MAC (`… || len(ctx) || ctx`, OAS 1318-1323;
    api_auth.c:2108), so the authreply carries exactly the same `ctx`, or
    none when none was requested; `note` is one-way display text.
  - **Scope rewrite** (OAS 1328-1335; api_auth.c:1815-1867): only the
    FIRST `keymgmt:use:<kid>` value of the list is examined; when it names
    an existing key, `#` + base64(`{"t":"<type hex>","l":"<label>"}`) is
    appended to the WHOLE sealed scope (the info JSON is cut to 63
    characters, the label is not JSON-escaped) and the authreq `exp` =
    `iat` + 900; otherwise `iat` + 3600. This is the AUTHREQ lifetime — the
    device does not enforce it at `ext/token` (the `jti` window there is
    24 h) — not the bearer's.
  - `authreq` JWT: HS256 over X25519(EID, epk); claims `iss` = EID, `aud`
    = epk, `iat`, `exp`, `jti` (device nonce, `ctx`-bound), `ctx` / `note`
    when given, and `scope` = an **object** with one entry per paired
    authenticator among the first 8 found (key = base64 pid, value = `"A"`
    + base64(AES-128-CBC ciphertext ‖ 32-byte HMAC trailer) — scheme A,
    REQ-TEST-006). A pairing whose X25519 agreement fails gets no entry but
    still counts toward the 8. Zero paired authenticators still yield 200
    with an empty `scope` object (OAS 9892-9940).
  - **Divergence (tester vs fw):** test_6.php sends an `exp` field in
    the request body; the firmware never reads it (still true on 1.3.1,
    OAS 1328-1335). Recorded here so nobody "restores" that field.
- **`ehem_ext_token(ctx, authreply_jwt, &token)`** → POST `/ext/token`
  `{"authreply"}`; 200 → `{token}`. Rules (OAS 1417-1465, 9975-10004):
  - `authreply`: HS256 with X25519(authenticator private, EID); claims
    `jti` (the authreq's), `pid` (locates the EXTAID key, whose stored
    pubkey equals `iss`), `scope` (scheme-A ciphertext of the approved
    scope: K = HMAC-SHA256(key=X25519, msg=jti), AES key = K[0..15], IV =
    K[16..31], trailer = HMAC(key=K, msg=unpadded scope)), `ctx` (exactly
    the request's), optional `exp`.
  - Check order: 400 (body) → 401 (JWT, HMAC, alg, `exp`, `nbf`) → 401
    (`jti` format; `ctx` not 1..64 bytes) → 406 (`pid`, no pairing, `iss`
    ≠ stored key) → 401 (`jti` MAC with the authreply `ctx`, 24 h, single
    use — consumed from here on) → 406 (agreement) → 406 (scope scheme /
    length / padding / MAC / the 1.3.1 scope rules) → 500 / 200. A `ctx`
    that differs, is missing, added or invalid → 401 WITHOUT consuming the
    `jti`, so the right authreply still redeems (OAS 1426-1438).
  - The issued bearer: `sub` = base64 of the approving authenticator's kid
    (not `U` / `M`); `scope` = the decrypted values with any `#` suffix
    removed — one value → string, more → array, whatever was requested
    (OAS 1446-1448); `exp` = the authreply `exp` capped at now + 12 h;
    absent, non-numeric or exactly −1 → now + 5 min; any other value ≤ 0 →
    401 (OAS 1455-1458; api_auth.c:2609-2613); `ctx` = the requested one;
    plus `org`, `upt`, `v`, `actx` (OAS 1458-1465). On the wire it is
    indistinguishable from a password-login bearer; downstream scope
    enforcement is identical. The device does not compare the approved
    scope with the requested one (OAS 1452-1454).
  - **Mapping:** 401 AND 406 → `EHEM_ERR_AUTH_FAILED` with a distinguishing
    detail — a documented binding override of REQ-API-013's 406 →
    `EHEM_ERR_DEVICE` (here 406 means "reply not acceptable": unknown
    `pid` / `iss`, failed agreement, scheme, ciphertext, or an approved
    scope that breaks the scope rules); the 401 detail names the `ctx`
    mismatch beside signature / expiry / replay. 500 → `EHEM_ERR_DEVICE`
    (1.3.1 no longer answers 200 without a token).
  - **Timing:** every reply after the JSON parse (401, 406, 500, 200) is
    delayed to ≥ 500 ms, ≥ 1500 ms after more than 3 failures, on a
    device-wide counter separate from `auth/token`'s (OAS 1440-1444).
  - **Firmware finding (fw 1.2.2, history):** the documented anti-bruteforce
    delay (`auth_delay_response_remote`, api_auth.c:71) is dead code — it
    early-returns whenever `start_ts < ts`, i.e. on any request taking
    ≥1 ms tick, so no failure delay is actually applied. *(Fixed in 1.3.x —
    see Timing.)*

**Rationale:** this is the only auth path issuing a bearer without the
KDF passphrase (HEM-SDK-2 mobile mode). The bindings are deliberately
low-level and broker-free: REQ-AUTH-009 composes them with the broker
client (REQ-AUTH-008), and REQ-TEST-006's simulated authenticator drives
them device-locally.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** `ext/request` applies
the `auth/token` scope rules to `scope` (OAS 1376-1379; was any string
≤ 1023 bytes) and refuses out-of-range `ctx` / `note` with 400 instead of
dropping them (OAS 1376-1377; api_auth.c:1963-2002); `ctx` became part of
the `jti` MAC (1.3.0, DEV-514 — OAS 413-414); `ext/token` validates the
app-sealed scope (406), caps the bearer lifetime at 12 h with a 5-minute
default (1.2.2: the authreply `exp` verbatim, `0` → now + 8 h — history),
consumes the nonce only after the `pid` / `iss` checks, and pads its
replies (the 1.2.2 dead-code finding is fixed). The 1.x SDK documented
`ctx` / `note` limits as characters and the 15-minute authreq lifetime as
the bearer's; both corrected above. The multi-value `scope` is user
decision D4 (REQ-AUTH-014); the RTC-403 and 409 mapping is D2
(REQ-AUTH-003, REQ-API-013).

**Acceptance criteria:**
- [x] Unit (fake transport, tests/unit/test_ext.c): request / token
      shapes — a one-value `scope` is a JSON string, a two-value scope a
      JSON array; token returned verbatim; no Authorization header and no
      login exchange on the wire. — 2026-11-27 (STEP-M14-160, the array):
      test_ext `test_request_scope_set_array` — whole bodies
      `{"epk":…,"scope":["keymgmt:list","system:config"],"ctx":"my-ctx"}`,
      the eight-value array of `keymgmt:list … storage:disk1:rw` in the
      caller's order, and `{"epk":…,"scope":"system:config"}` for one value;
      3 requests, none with an Authorization header, on a never-logged-in
      context (src/proto_ext.c through `ehem_json_add_word_list`). Mutation:
      the body scope always a string → this test, test_confirm's and
      test_mobile's set tests fail. — 2026-11-27 (STEP-M14-150; not ticked:
      the two-value JSON array arrives with STEP-M14-160):
      `test_request_happy_unauthenticated` (one request, no Authorization,
      `"scope":"system:config"`), `test_request_arg_bounds` and
      `test_strict_b64_epk_pid` (whole one-value bodies
      `{"epk":…,"scope":"keymgmt:list"[,"ctx":…,"note":…]}`),
      `test_token_happy_and_failures` (token verbatim, no Authorization).
- [x] Unit: argument pre-validation → `EHEM_ERR_ARG`, zero transport
      calls: an invalid scope value or list (REQ-AUTH-013 cases), a
      non-canonical or unpadded `epk`, `ctx_str` of 0 or 65 bytes and
      `note` of 0 or 129 bytes (a 64-byte multi-byte UTF-8 `ctx_str` with
      fewer than 64 characters is accepted, a 65-byte one refused). —
      2026-11-27 (STEP-M14-150): test_ext `test_request_arg_bounds` — ctx 0
      / 65 bytes and note 0 / 129 bytes → ARG, http 0, the whole detail
      (`ext/request: ctx must be 1..64 bytes (65 given; the device answers
      400 otherwise)`, the note's `1..128 bytes (129 given; ...)`), 32 ×
      U+00E9 + one byte (65 bytes, 33 characters) refused; invalid scope
      values (STEP-M14-130's: a 45-char value, `storage:disk2`,
      `KEYMGMT:LIST`, `""`) with `ext/request: invalid scope '<value>'`;
      the invalid lists of REQ-AUTH-013 (`test_scope_list_grammar`'s cases
      — nine values, a duplicate, `storage:disk0 storage:disk1:ro`,
      `storage:disk0 storage:disk0:rw`, a leading, a trailing and a double
      space, a tab, an invalid member `storage:disk2` / `KEYMGMT:GEN`,
      `" "`) → ARG, http 0, `ext/request: invalid scope…` — 0 requests in
      all; then a 64-byte ctx with a 128-byte note and the 64-byte ctx of
      32 × U+00E9 (32 characters) are sent byte for byte;
      `test_strict_b64_epk_pid` (the unpadded, non-canonical, URL-safe,
      whitespace epk → ARG, 0 requests). Not cited as list evidence: the
      two-value `keymgmt:list keymgmt:gen` of the same test, valid under
      REQ-AUTH-013 and refused today only by the one-value rule
      (STEP-M14-160 makes it pass). The listed lists are refused today by
      that rule too; a mutant whose `ehem_scope_check` runs the list
      validator `ehem_scope_list_is_valid` (what STEP-M14-160 enables)
      still refuses all eleven — test_ext 17/17 with the two-value value
      case taken out, which alone flips (scratchpad
      step-m14-150/fix2/mut). Also on
      the confirm path: test_confirm `test_begin_ctx_note_bounds_no_leg` —
      ctx 0 / 65 and note 0 / 129 bytes through `ehem_ext_confirm_begin` →
      ARG, http 0, `confirm: ctx|note must be …`, no handle, 0 requests (no
      broker session), no push notice; 64 / 128 bytes reach the device
      body. Mutation (the 1.x proto_ext.c): both test_ext tests fail;
      without the confirm-side check the confirm test fails.
- [x] Unit: 403 RTC → exactly one check-in + retry (second 403 terminal →
      `EHEM_ERR_DEVICE` "device RTC not set"; `no_auto_checkin`
      suppresses the check-in); 409 → `EHEM_ERR_STATE`; `ext/token` 401
      and 406 → `EHEM_ERR_AUTH_FAILED` with distinguishing details (the
      401 detail names the `ctx` mismatch, the 406 detail the scope rules);
      500 → `EHEM_ERR_DEVICE`. — 2026-11-27 (STEP-M14-150; the RTC / 409
      rows from STEP-M14-030 stay green): test_ext
      `test_request_rtc_403_recovery`, `test_request_403_no_auto_checkin`,
      `test_token_rtc_403_and_409`, `test_ext_login_checkin_409_state`;
      `test_token_happy_and_failures` — 401 → AUTH_FAILED / 401 `auth/ext/
      token: reply JWT rejected (401 - bad signature, expired, replayed
      nonce, or the reply's ctx differs from the request's (the reply nonce
      is not consumed then))`, 406 → AUTH_FAILED / 406 `... (406 - unknown
      authenticator, unsupported scheme, scope ciphertext failed to
      authenticate, or the approved scope breaks the scope rules)`, 500 →
      DEVICE / 500 `/api/auth/ext/token: HTTP 500 (the device could not
      issue the token)`, one request each (whole details asserted).
- [x] Live (virtual HEM, test_ext_login_live): pair → request → decrypt
      own scheme-A entry → build authreply → token; the bearer
      AUTHENTICATES a real `GET /api/system/config` (200 with `hostname`
      and `eid` — `devid` is gone on 1.3.1); bearer `sub` = base64(kid),
      `exp` = the authreply's `exp` (below the 12 h cap), `ctx` = the
      requested one — all asserted; a tampered authreply → 401
      `EHEM_ERR_AUTH_FAILED`. — 2026-11-27 (STEP-M14-150, `v1.3.1-sim`,
      under the hem.lock, alone and in the suite): test_ext_login_live
      `test_full_login_roundtrip` 1/1 — the config GET with the minted bearer
      → 200 with `"hostname"` and `"eid"`, no `"devid"`; sub = base64(kid),
      scope `system:config`, exp = the authreply's (`iat` + 3600), ctx
      `ehemtest`; the flipped-signature authreply → AUTH_FAILED / 401.
- [x] Live (same run): `ctx` binding — an authreply with `ctx` "other" →
      401 `EHEM_ERR_AUTH_FAILED`; one without `ctx` → 401; then the correct
      authreply → 200 (the `jti` was not consumed). — 2026-11-27
      (STEP-M14-150, `v1.3.1-sim`): `ctx` "other" → AUTH_FAILED / 401 (the
      detail names the ctx mismatch), no `ctx` → 401, then the right
      authreply → 200; also the same authreply again → 401 (one token per
      authreq) and, on a request without `ctx`, an authreply adding `ctx`
      "added" → 401 before the right one → 200.
- [x] Live (same run): lifetime — an authreply `exp` of now + 2 days gives
      a bearer `exp` ≤ now + 43200 (+ a few seconds of skew); an authreply
      without `exp` gives a bearer `exp` ≈ now + 300. — 2026-11-27
      (STEP-M14-150, `v1.3.1-sim`): authreply `exp` = the authreq `iat` +
      172800 → bearer `exp − iat` = 43200 s (asserted 43199..43200, and
      `exp` within `iat_authreq` + 43200 .. + 60); no `exp` → 300 s
      (asserted 299..300, within + 60 of `iat_authreq` + 300), the bearer
      without `ctx` when none was requested.
- [x] Live (same run): the simulated authenticator seals an invalid scope
      (`bogus`) → 406 → `EHEM_ERR_AUTH_FAILED`. — 2026-11-27
      (STEP-M14-150, `v1.3.1-sim`): AUTH_FAILED / 406, the detail naming
      the scope rules (the correct ctx echoed, so the reply got past the jti
      check).
- [x] Live (same run): `ehem_ext_request` with the scope
      `keymgmt:list system:config` → the decrypted entry is
      `keymgmt:list system:config`; the redeemed bearer's `scope` claim is
      the JSON array of both values. — 2026-11-27 (STEP-M14-160,
      `v1.3.1-sim`, under the hem.lock, alone and in the suite):
      test_ext_login_live `test_full_login_roundtrip` 1/1 — the
      authreq's own entry decrypts to `keymgmt:list system:config`
      (`exp − iat` 3600), the authreply sealing it redeems (200, ~1.8 s
      padded), the bearer's `scope` claim is
      `["keymgmt:list","system:config"]`, and that one bearer answers
      `GET /api/system/config` 200 and `GET /api/keymgmt/list` 200.
- [x] Live (same run): `keymgmt:use:<kid>` rewrite observed — decrypted
      entry = `<scope>#<base64 {"t":…,"l":…}>` (label matched), authreq
      `exp−iat` = 900 s; plain scope = 3600 s. (re-prove on fw 1.3.1,
      virtual HEM) — 2026-11-27 (STEP-M14-150, `v1.3.1-sim`): the
      `keymgmt:use:<pairing kid>` authreq → 900 s, the entry
      `<scope>#<base64>` with `l` = `EHEMTEST-extsim-login` and a `t`; the
      `system:config` authreqs → 3600 s.
- [x] Live probes: both endpoints answer on a NEVER-logged-in context
      with no Authorization header; a zero-pairing authreq is 200 with
      `"scope": {}`. (re-prove on fw 1.3.1, virtual HEM) — 2026-11-27
      (STEP-M14-150, `v1.3.1-sim`): test_ext_login_live runs every request
      and token on a context that never logged in (`anon`); a scratch probe
      (scratchpad step-m14-150/capture/zero_pairing_probe.c, under the
      hem.lock) with 0 EXTAID records on the module → `ext/request` 200 with
      the authreq `scope` claim `{}`, and `ext/token` with a junk reply →
      401 on the same anonymous context.
- [x] Docs (rev 3): the include/ehem/auth.h comments of `ehem_ext_request`
      and `ehem_ext_token` state the scope rule (REQ-AUTH-013: one value
      or a space-separated set), the `ctx_str` / `note` limits in bytes
      with the device 400 pre-empted, the `ctx` binding, the 900 / 3600 s
      as the authreq's lifetime (not the bearer's) and the bearer `exp`
      rule (authreply `exp` capped at 12 h, 5 min when absent); no
      "≤ 1023 bytes", "silently DROP" or "60 to 15 minutes" text remains
      (grep-checked). — 2026-11-27 (STEP-M14-160, the set form): the
      `ehem_ext_request` `scope` is "one value or a set of up to 8 values
      separated by single spaces" under "Scopes", sent as a JSON string /
      array, sealed space-joined so every authenticator is asked once;
      `ehem_ext_token` says the bearer's `scope` is a string for one value,
      an array for more; `ehem_login_mobile`'s "15-minute bearer" line is
      the authreply-`exp` rule now; grep of auth.h: 0 hits for `1023`,
      `silently DROP`, `60 to 15`, `15-minute bearer`, `one scope value`.
      — 2026-11-27 (STEP-M14-150; not ticked: the
      space-separated set form of the scope rule arrives with STEP-M14-160 —
      the comment says one value today): `ehem_ext_request` (strict epk, the
      device's own epk 400, ctx 1..64 / note 1..128 BYTES with the device
      400 pre-empted, the ctx binding, 3600 / 900 s as the AUTHREQ's
      lifetime not enforced at ext/token, the first 8 pairings), and
      `ehem_ext_token` (exp capped at 12 h, 5 min when absent, ≤ 0 → 401;
      the 401 / 406 causes incl. the ctx mismatch without nonce consumption
      and the scope rules; 500 → DEVICE; the padding); the confirm_begin
      comment's "15-minute bearer" is the authreq's lifetime now, and it
      says an out-of-range `ctx_str` / `note` is refused before any leg;
      grep of
      auth.h: 0 hits for `1023`, `silently DROP`, `60 to 15`. The
      `ehem_login_mobile` "15-minute bearer" line (auth.h :92) is
      STEP-M14-160's header item.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport, tests/unit/test_ext.c, 2026-07-23):
      request/token shapes; arg pre-validation (scope length, ctx/note
      bounds, epk length); 403-RTC exactly-one checkin+retry (second
      403 terminal; `no_auto_checkin` suppresses); 401/406 →
      `EHEM_ERR_AUTH_FAILED` with distinguishing detail; token returned
      verbatim; no Authorization header and no login exchange on the
      wire.
- [x] Live (test_ext_login_live, 2026-07-23): pair → request → decrypt
      own scheme-A entry → build authreply → token; the bearer
      AUTHENTICATED a real `GET /api/system/config` (200, devid); bearer
      `sub` = base64(kid), `exp` = the authreply's exp, `ctx` echoed —
      all asserted; a tampered authreply → 401 `EHEM_ERR_AUTH_FAILED`.
- [x] Live probes (2026-07-23): both endpoints answered 200 on a
      NEVER-logged-in context with no Authorization header (bypass
      confirmed despite the missing routing source); zero-pairing
      authreq captured — 200 with `"scope": {}` (curl probe). A REAL
      authreq + opening keys frozen as
      tests/support/fixtures/ext_authreq_fixture.h; the unit suite
      verifies + decrypts it offline. NB the firmware's JWT header key
      order is `{"ecdh","typ","alg"}` (libjwt), differing from the
      login builder's — irrelevant to verification, recorded for
      parser-writers.
