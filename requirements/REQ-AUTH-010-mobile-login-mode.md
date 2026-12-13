---
id: REQ-AUTH-010
title: Mobile login mode — ehem_login_mobile and confirm_timeout_ms option
status: implemented
priority: must
revision: 6   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 5: 2026-11-27 (STEP-M14-160 done): needs-reverify → implemented — the rev-4 docs and the one-push-per-set unit criteria ticked (6463dee); the attended phone run is carried by STEP-M14-310. Rev 4: 2026-11-26 (M14): MEANING CHANGE of the consequences bullet — exact scope matching leaves no broader scope, so the way to fewer pushes is a prefetched scope set (`ehem_auth_prefetch`, REQ-AUTH-014); the bearer lifetime is the authreply `exp` (the phone stamps 15 min; device cap 12 h, 5 min when absent), not the authreq rewrite; `ensure_token` in mobile mode acquires the looked-up value or set; the attended real-phone run is re-proven on firmware 1.3.1 (physical validation, STEP-M14-310); verified → needs-reverify until STEP-M14-160 is done and that attended run is recorded
source: user decision 2026-07-22 (M8 decomposition); start_point REQUIREMENTS-hem.md HEM-SDK-2 (mobile base auth), HEM-AUTH-2 (block until confirmation or confirm_timeout), HEM-CFG-3 (confirm_timeout config key); rev bump 2026-08-06 = STEP-M9-057 confirm_notice hook (user request at gate prep); rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D4 (scope sets, `ehem_auth_prefetch`), ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 244-251, 263-268, 1068-1070, 1328-1335, 1455-1458 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.c:133-176 (exact match) and Firmware/src/api_auth.c:2609-2613 (bearer exp) at tag 1.3.1; M14 study auth.json item mobile-mode-consequences
depends_on: ["REQ-AUTH-001", "REQ-AUTH-002", "REQ-AUTH-009"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Mobile login mode — ehem_login_mobile and confirm_timeout_ms option

The SDK SHALL provide `ehem_login_mobile(ctx)` as a base-authentication
mode: after it, every token acquisition through the session engine runs
the REQ-AUTH-009 blocking confirm flow instead of the passphrase eJWT
flow, bounded by a new `ehem_options.confirm_timeout_ms`.

- **`ehem_login_mobile(ctx)`:** lazy, no network — the exact
  `ehem_login` contract (stores the auth MODE where login stores the
  passphrase); mutually exclusive with a passphrase login on the same
  context (last call wins, prior credential material scrubbed).
  `ehem_logout` clears the mode and the whole token cache as today.
- **`ensure_token(ctx, scope)` in mobile mode:** cache hit → return, as
  today. Miss → REQ-AUTH-009 begin/wait/cancel for exactly the looked-up
  value or set with `confirm_timeout_ms`; the acquired bearer lands in the
  same set-keyed cache (REQ-AUTH-014), so the 401-retry and every existing
  binding work unchanged. `ehem_auth_prefetch` runs the same flow once
  for a whole set. `EHEM_ERR_USER_REJECTED` / `EHEM_ERR_CONFIRM_TIMEOUT`
  surface from whatever call triggered acquisition (HEM-AUTH-2: same
  UX as a pinpad reader).
- **`confirm_timeout_ms`:** append-only `ehem_options` field; 0 → default
  60 000 (HEM-CFG-3's example `confirm_timeout = 60`). Applies per
  acquisition, not per API call.
- **Documented consequences (not smoothed over):**
  - **One push per acquisition.** Firmware 1.3.x matches scopes exactly
    (OAS 244-251; api.c:133-176), so no broader scope stands in for
    another, and the per-KID scope `keymgmt:use:<kid>` has no wider form:
    a `sign` on a fresh KID in mobile mode blocks on the phone. A consumer
    wanting fewer pushes prefetches a scope set — `ehem_auth_prefetch`
    with up to 8 values asks once for all of them (REQ-AUTH-014); the
    start_point "session scope" idea maps to that set, the consumer's
    choice; the SDK stays scope-exact.
  - **Bearer lifetime:** the mobile bearer lives as long as the
    authreply's `exp` — the Encedo phone app stamps `iat` + 900 (15 min;
    REQ-AUTH-008); the device caps it at 12 h and gives 5 min when it is
    absent (OAS 1455-1458; api_auth.c:2609-2613). The authreq's 900 /
    3600 s (`keymgmt:use` key info, REQ-AUTH-007) is the authreq lifetime,
    not the bearer's.
  - The bearer's `sub` is the authenticator kid, not `U` — endpoints
    demanding `sub=="U"` (the pairing trio, REQ-AUTH-006, OAS 1068-1070)
    will 403 under a mobile-acquired token. Pairing management therefore
    requires a passphrase login; recorded in the header docs.
  - `checkin_on_login` (REQ-AUTH-005) applies to the first mobile
    acquisition too — the flow needs the RTC set just like the
    challenge GET (REQ-AUTH-007's 403 recovery is the reactive
    complement).

**Rationale:** HEM-SDK-2 makes mobile a BASE auth mode, not a bolt-on:
encedo-pkcs11's `C_Login(NULL_PTR)` fires pushes on demand per scope.
Routing it through the existing `ensure_token` chokepoint (the
REQ-AUTH-003 design) means zero changes in the twenty-odd existing
bindings and one place where the two auth modes diverge.

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** the rev 3 advice "request
broader scopes" relied on the 1.2.2 prefix match (`strstr(scope,X)==scope`);
1.3.1 matches exactly, so that advice now produces 403s. The firmware's
replacement is a scope array of up to 8 values per token (OAS 263-268),
which the SDK exposes as `ehem_auth_prefetch` (user decision D4). The rev 3
"15-minute bearer (REQ-AUTH-007 rewrite)" conflated the authreq lifetime
with the bearer's; the bearer's lifetime is the authreply `exp`
(REQ-AUTH-007 rev 3). The `confirm_notice` hook below receives the set
string when a set is acquired.

**Acceptance criteria:**
- [x] Unit (tests/unit/test_mobile.c, 2026-07-23, STEP-M8-060): after
      `ehem_login_mobile`, a binding call on a cache miss runs the
      confirm flow and succeeds end-to-end; cache hit performs no
      broker traffic; rejected/timeout surface from the binding call;
      passphrase↔mobile switching scrubs the losing mode's material
      (ASan); `confirm_timeout_ms` default and override honored.
- [x] Unit: pairing-trio call in mobile mode fails fast with the
      documented sub!=U outcome (no push fired for an endpoint that
      cannot accept the resulting token).
- [x] Docs (rev 4): the `ehem_login_mobile` comment in
      include/ehem/auth.h names `ehem_auth_prefetch` as the way to fewer
      pushes, states the bearer-lifetime rule above, and gives no
      "broader scopes" advice (grep-checked). — 2026-11-27 (STEP-M14-160):
      the consequences list says one push per acquisition under exact
      matching (no scope stands in for another, keymgmt:use:<kid> has no
      wider form) and names `ehem_auth_prefetch(ctx, "keymgmt:list
      keymgmt:use:<kid>")` — ONE push for up to 8 values; the bearer lives
      as long as the authreply `exp` (the Encedo app 15 min, device cap
      12 h, 5 min when absent; the 900 s of a keymgmt:use authreq is the
      authreq's); `ehem_login` says the same for logins; grep of
      include/ehem/auth.h: 0 hits for `broader` and `15-minute bearer`.
      API-GUIDE "Authentication" and the "Migrating from 1.x" row "Fewer
      logins and pushes" carry it. The mobile set path itself:
      test_mobile `test_prefetch_set_one_push` (REQ-AUTH-014's criterion;
      one push for the set, the device and phone simulated with ext_sim —
      the phone opens the space-joined set from the relayed authreq).
- [ ] Attended (real phone, fw 1.3.1 — physical validation STEP-M14-310):
      `ehem_login_mobile` + `ehem_system_config` → push approved → config
      data returned; deny → `EHEM_ERR_USER_REJECTED`; unanswered →
      `EHEM_ERR_CONFIRM_TIMEOUT`.
      — 2026-12-13 (STEP-M14-310): not run (no phone session). The user
      skipped the remaining physical tests on 2026-12-13 ("Skip remaning
      tests"), and STEP-M14-310 closed without them. Open.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Live (attended, real phone, STEP-M8-080, 2026-08-05):
      `ehem_login_mobile` + `ehem_system_config` (via `hem-tool ext
      login`) → push approved → config data returned (hostname
      my.ence.do, user Debug HSM); deny → `EHEM_ERR_USER_REJECTED`
      (exit 4); unanswered → timeout (exit 3).

**STEP-M9-057 addition (2026-08-06, user request):** append-only
`ehem_options.confirm_notice(scope, timeout_ms, arg)` +
`confirm_notice_arg` — the confirm engine invokes it once per DELIVERED
push (after the broker accepted the confirmation request, including
after a drift-recovery re-fire; never on a failed begin) with the
REQUESTED scope — on 2.x the requested set string when a set is acquired
(REQ-AUTH-014) — and the effective wait bound. NULL default = off; the
library never prints — consumers own the UI (hem-tool prints its
`mobile:` line from it). Unit: tests/unit/test_confirm.c
test_confirm_notice_hook.
