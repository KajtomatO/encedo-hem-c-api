---
id: REQ-SYS-014
title: Binding for the wipeout write of /api/system/config — device factory reset
status: verified
priority: should
revision: 8   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 7: 2026-12-13 (record only, STEP-M14-310 closed): the physical repeat over http:// recorded as not run — the user skipped the remaining physical tests. Rev 6: 2026-12-02 (STEP-M14-300, record only): the "Attended-only (REQ-TEST-007)" criterion ticked — the RC-gate grep over tests/integration and tests/disruptive finds no call; no meaning change, status kept. Rev 5: 2026-11-29: rationale only — the attended-only note now reads with REQ-TEST-007 rev 3 (a disposable-class live test against a module the run itself created is allowed; hosted and physical modules stay attended); no meaning change, status kept. Rev 4: 2026-11-27 (STEP-M14-250 done): needs-reverify → implemented — the unit criteria ticked (615189a: ehem_system_wipeout(ctx, mode), 200-only success, the refusal kept the session; the device-facts bullet records that the SDK cannot wipe under a remote lock or soft brick — record only); the RC-gate grep is carried by STEP-M14-300, the attended wipe by STEP-M14-310 (or an earlier attended run by the lead under the session grant). Rev 3: 2026-11-26 (M14): MEANING CHANGE — the signature becomes `ehem_system_wipeout(ctx, ehem_wipe_mode mode)` with EHEM_WIPE_CLASSIC = 0 (body `{"wipeout":true}`, unchanged) and EHEM_WIPE_FACTORY (REQ-SYS-022); an unknown mode → EHEM_ERR_ARG without I/O; the 1.3.1 device facts replace the 1.2.2 ones — a refused value is 400 (was 406), the wipe works in any FLS state and over plain HTTP (the path after the 1.3.1 upgrade), a PPA classic wipe keeps the `/tmp` TLS files so HTTPS comes back before the re-initialisation; the statement's two SHALLs become one (same obligations); the fw 1.2.2 records move to History; still ATTENDED-ONLY (REQ-TEST-007); verified → needs-reverify until STEP-M14-250 is done and the attended 1.3.1 run is recorded
source: user decision 2026-10-07 (M10 scope: device wipe); ARCHITECTURE.md §11 (M10); encedo-hem-api-doc system/config.md (`wipeout` field; `false` = 406 no-op sentinel); encedo_firmware api_system.c:1060-1066 (POST config demands scope `system:config` AND token `sub` U or M) and :1089-1099 (200 is sent first, then 2 s delay, `system_full_wipeout()`, bootloader restart); REQ-SYS-004 (the config binding this extends); approved 2026-10-07 (M10 decomposition, user go-ahead); rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D17 (`ehem_system_wipeout(ctx, ehem_wipe_mode {EHEM_WIPE_CLASSIC=0, EHEM_WIPE_FACTORY})` attended-only), D3 (factory wipe in the 2.0.0 scope), D2 (device status mapping, REQ-API-013) and D28 (the virtual HEM may be wiped in the decomposition session only) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3 and phase 8 ("upgraded to 1.3.1, wiped and initialised again"); OAS 1.3.1 289-296 (only keymgmt / crypto / attestation-with-kid need TLS), 300-309 (the wipeout 200 closes the connection), 452-463 (after the 1.3.1 upgrade the old key storage is unreadable: wipe — also in an FLS state — over plain HTTP, then initialise), 540-543 (PPA: a classic wipe keeps `/tmp`), 2155-2168 (`POST /api/system/config`: 409 busy first, no FLS check), 2230-2241 (Mode 2: exact `system:config`, role U or M, check order — `policy` → `wipeout`), 2318-2329 (`wipeout`: `true` / `"factory"`, 200 empty + close, 2 s, what is erased, `/tmp` kept on a classic PPA wipe, no audit event, `false` / another string → 400), 2455-2456 (400), 10547-10558 (`wipeout` member) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:1605-1610 (`policy` → 400 first), :1612-1643 (DEV-438: `true` / `"factory"`; `sub` U or M at :1619-1620; 200 | close, 2 s, `system_full_wipeout()`, the factory disk format on USB_MSC_AVAILABLE, `restart_bootloader`; :1642 400 for anything else — was 406), Firmware/src/httpsd.c:319-326 and :680-686 (HTTPS material from `/tmp` before the initialisation, from the key storage after it) at tag 1.3.1; the M14 system study 2026-11-26 (item config-wipeout; design question 5; SDK src/proto_system.c:770-804, include/ehem/system.h:290-312) and the cross-cutting study (item wipe-over-plain-http)
depends_on: ["REQ-SYS-004", "REQ-AUTH-002", "REQ-TEST-007", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Binding for the wipeout write of /api/system/config — device factory reset

The SDK SHALL provide `ehem_system_wipeout(ctx, mode)` — authenticated
`POST /api/system/config` (scope `system:config`) with the body
`{"wipeout":true}` for `EHEM_WIPE_CLASSIC` — that, on a 200 reply, drops
the context's token cache and retained credential (REQ-AUTH-002 logout
semantics), because nothing the context holds is valid against the
device afterwards.

- **Public surface (2.0 signature change, decision D17):**
  `typedef enum ehem_wipe_mode { EHEM_WIPE_CLASSIC = 0, EHEM_WIPE_FACTORY
  = 1 } ehem_wipe_mode;` and `EHEM_API ehem_rc ehem_system_wipeout(ehem_ctx
  *ctx, ehem_wipe_mode mode);`. `EHEM_WIPE_FACTORY` sends
  `{"wipeout":"factory"}` (REQ-SYS-022); any other `mode` value →
  `EHEM_ERR_ARG` with no network I/O. The change is listed in
  docs/API-GUIDE.md "Migrating from 1.x"; encedo-hem-tool's `wipe-device`
  follows in its own repository.

Device facts (fw 1.3.1, `api_system.c`; OAS 2155-2168, 2230-2241,
2318-2329):
- The configuration endpoint checks busy first (software install or disk
  format → 409 → `EHEM_ERR_STATE`), then the exact scope `system:config`
  and role `U` or `M`; the `wipeout` handler checks `sub` ∈ {`U`, `M`}
  once more (`:1619-1620`). A mobile- or authenticator-acquired bearer
  (`sub` = base64(kid), REQ-AUTH-007) is rejected with 403 →
  `EHEM_ERR_SCOPE_DENIED`; the binding needs a passphrase session.
- **No FLS check** (1.3.1, DEV-519): the handler wipes in any FLS state,
  remote lock included — the way out of a lasting FLS state (OAS
  2163-2168). Through this SDK two FLS states stay out of reach (a
  clarification found at STEP-M14-250, no meaning change): under a remote
  lock (FLS 0x40, check-in action `L`) the device refuses the user
  (passphrase) login with 401 until the next power-up — which also ends the
  lock — and only a master login, which the SDK does not offer, gets a
  token (OAS 710-711, 1918-1922; `api_auth.c:436`); under a remote soft
  brick (0x80) the dispatcher answers every request but the check-in with
  503 (OAS 2167-2168). **Plain HTTP works:** `auth/token` and `POST
  /api/system/config` are not TLS-only (OAS 289-296), and REQ-NET-007 does
  not refuse them — after the upgrade to 1.3.1, whose key storage format
  cannot read the old storage (TLS key included, so no HTTPS), this is the
  way to reset the device (OAS 452-463).
- `{"wipeout":true}`: the device answers **200 with an empty body and
  `Connection: close` before acting**, waits 2 s, erases the configuration
  (with its copy in the RESERVED sector) and the key flash, empties `/x509`
  and `/app` and restarts through the bootloader; on a PPA `/tmp` — the
  TLS files of the device's domain — is **kept** (1.3.1; the 1.2.2 wipe
  emptied it). No audit event. `false` or any other string → 400 (was
  406) → `EHEM_ERR_ARG`; the SDK never sends one. The same wipe runs when
  a check-in carries the remote action `W` (REQ-SYS-003, no HTTP reply).
- **After the wipe** the device is **uninitialised** (`GET /api/auth/init`
  serves a challenge; token endpoints refuse) and its key repository is
  gone with the configuration. A PPA serves HTTPS again from the kept
  `/tmp` files while it is not initialised (httpsd.c:319-326); once it is
  initialised again it loads HTTPS material only from the key storage
  (httpsd.c:680-686), so it is HTTP-only until `ehem_tls_recover`
  (REQ-SYS-013) and a reboot. Re-personalise with `ehem_device_init`
  (REQ-AUTH-011); run `ehem_system_checkin()` first when the clock is
  unset (the RTC was unset after the 1.2.2 restart; the attended 1.3.1 run
  records what it shows).

**Rationale:** M10 makes the SDK able to initialise a wiped device
(REQ-AUTH-011); re-initialisation requires a wipeout first
(`auth/init.md`), and the only alternative is a manual wipe through the
Manager each time. The binding is deliberately plain: no confirmation
logic in the library — that is hem-tool's job (encedo-hem-tool,
REQ-TOOL-022).

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.x knows two wipe
values — `true` and `"factory"`, which also formats the PPA's internal
disk (DEV-438) — and the user brought the factory wipe into 2.0.0 as a
mode argument, attended-only like the classic one (D3, D17, the system
study's design question 5). 1.3.1 also changed the classic wipe in ways
the header promised otherwise: the refused-value sentinel is 400, the wipe
is no longer blocked by an FLS state, and a PPA keeps its `/tmp` TLS
files (OAS 540-543), so "its TLS key and certificate are gone (HTTP only)"
is wrong until the re-initialisation. Phase 8 depends on the plain-HTTP
path: the physical device is upgraded to 1.3.1, cannot read its old key
storage, and is wiped over `http://` before it is initialised again (OAS
452-463); nothing in the SDK blocks that path (the cross-cutting study's
wipe-over-plain-http item), and the attended run proves it.

**Revision 5 (2026-11-29, rationale only):** since REQ-TEST-007 rev 3
(user decision 2026-11-29, STEP-M14-290), "attended-only" above means
attended on hosted and physical modules: the classic wipe may have a live test of
the disposable class (`tests/disposable/`, REQ-TEST-010) against a module
the run itself created; no test under `integration` or `disruptive` calls
it.

**Acceptance criteria:**
- [x] Rev 3 (unit, tests/unit/test_config.c): `EHEM_WIPE_CLASSIC` sends
      exactly `{"wipeout":true}` with scope `system:config` and a bearer;
      200 (empty body) → `EHEM_OK` and the token cache + retained
      credential are dropped (a following authenticated call needs
      `ehem_login` again); `mode` 2 and −1 → `EHEM_ERR_ARG` with zero
      transport calls. — 2026-11-27 (STEP-M14-250): tests/unit/test_config.c
      (37/37) `test_wipeout_200_drops_session` (one POST to
      `/api/system/config`, body exactly `{"wipeout":true}` — length
      asserted — with an Authorization header; a clean success state;
      afterwards `ehem_auth_ensure_token` → AUTH_EXPIRED with no request),
      the scope named in the 403 detail ("declared scope
      'system:config'", `test_wipeout_403`), `test_wipeout_bad_mode`
      (modes 2, −1 and 7 → ARG / `http_status` 0 naming the mode, zero
      requests — no login either; a NULL ctx → ARG; a previous 409 and
      its payload replaced); "on a 200 reply" held to the letter:
      `test_wipeout_other_2xx` (an empty 204 for either mode, a 202 or
      201 with a body → PROTOCOL "unexpected HTTP <n>" with that status
      and the body as the payload, the session and credential kept).
- [x] Rev 3 (unit): 400 → `EHEM_ERR_ARG` with the session intact (the 1.x
      `test_wipeout_406_session_intact` becomes a 400 case); 403 →
      `EHEM_ERR_SCOPE_DENIED`; 409 → `EHEM_ERR_STATE`; 401 follows the
      shared re-acquire + `EHEM_ERR_AUTH_FAILED` rule; on an `http://`
      context the request is sent (no REQ-NET-007 refusal). — 2026-11-27:
      `test_wipeout_400_refused` (ARG / 400, no payload, the cached token
      reused afterwards), `test_wipeout_403`, `test_wipeout_409_state`
      (STATE / 409, session intact), `test_wipeout_401_reacquire` (401 →
      one re-acquisition and one resend of the same body on a fresh
      connection → AUTH_FAILED / 401, 6 requests),
      `test_wipeout_over_http` (an `http://` context: login + the config
      POST sent for both modes, 200 → OK); test_status_map
      `test_http_context_tls_only_paths` (the wipeout POST sent on an
      `http://` context, 9/9).
- [x] Rev 3: include/ehem/system.h documents the new signature, both
      modes, the 1.3.1 consequences (uninitialised; a PPA keeps HTTPS from
      `/tmp` until the re-initialisation, then `ehem_tls_recover`; works in
      FLS and over `http://`; `false` / other values 400) and points at
      `ehem_device_init` (REQ-AUTH-011) and `ehem_tls_recover`
      (REQ-SYS-013); docs/API-GUIDE.md describes the 1.3.1 upgrade
      procedure and lists the signature change in "Migrating from 1.x".
      — 2026-11-27: system.h `ehem_wipe_mode` and the rewritten
      `ehem_system_wipeout` comment (the two bodies, what each erases,
      `/tmp` kept on a classic PPA wipe, HTTPS before / after the
      re-initialisation, `ehem_tls_recover`, `ehem_device_init`,
      `ehem_system_checkin`, FLS and `http://`, 400 / 403 / 409, the
      session drop; `implements: REQ-SYS-014, REQ-SYS-022`); the
      `ehem_tls_recover` comment corrected; API-GUIDE "Upgrading a
      device to firmware 1.3.1" (wipe over `http://`, check-in, init,
      `ehem_tls_recover`), the `ehem_system_wipeout` index row
      rewritten, two "Migrating from 1.x" rows (the signature; 406 → 400
      `EHEM_ERR_ARG` and the 1.3.1 effects).
- [x] Attended-only (REQ-TEST-007): no file under `tests/integration/` or
      `tests/disruptive/` calls `ehem_system_wipeout` (grep at the RC gate
      STEP-M14-300). — 2026-12-02 (STEP-M14-300): `git grep -n
      'ehem_system_wipeout\|EHEM_WIPE_FACTORY\|ehem_device_init'
      tests/integration tests/disruptive` on development 2492a97 (no
      working-tree change under either directory) → no output, exit 1; a
      plain `grep -rn` of the same pattern over both directories (untracked
      files included) and a `git grep` over tests/support (shared by the
      live suites) → no output. The calls live only in tests/disposable/
      (disposable_wipe.h:214 `ehem_system_wipeout(ctx, g_wipe.mode)`,
      test_wipe_classic_disposable.c:36, behind the REQ-TEST-010 guard;
      CTest label `disposable` — `ctest -N -L '^integration$'` and
      `-L '^disruptive$'` list no wipe test) and the unit tests.
- [x] Attended run on 1.3.1 (REQ-TEST-007; physical validation
      STEP-M14-310, or earlier on the virtual HEM in a session where the
      user grants the wipe, as decision D28 did for the decomposition
      session — without such a grant this criterion waits for
      STEP-M14-310): a classic wipe is recorded here — date, device, observed
      sequence (200 → device down → back uninitialised: `GET
      /api/auth/init` returns a challenge; whether HTTPS answers before
      the re-initialisation; the clock state) — on the physical device
      after its 1.3.1 upgrade the wipe runs over `http://` against the
      unreadable key storage. *(2026-11-27, STEP-M14-250: open — attended
      run by the lead (session grant) or STEP-M14-310. No agent run of
      this step had the user's wipe grant (lead decision L14), so the
      virtual HEM was not wiped; the ready-to-run attended sequence
      (preflight → classic wipe → observe incl. the `auth/init` challenge
      and HTTPS over https / http:// → check-in → re-init with the same
      passphrase after STEP-M14-140 → verify) is the step's scratch
      script attended_wipe.sh, handed to the lead.)* *(2026-11-27, lead,
      attended under the user's grant for session 4cbe1fa3: virtual HEM
      `v1.3.1-sim` (PPA rev 2.2). Preflight read-only (personalisation saved
      0600), login, `ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC)` 17:19:35Z →
      `EHEM_OK`; the restart was quicker than one 1-s probe (no down gap
      seen; uptime 1 at the first answer) → back uninitialised, RTC UNSET,
      `format` absent; `GET /api/auth/init` → 403 until the check-in (the
      RTC rule) and served the challenge after it (the init's GET leg);
      HTTPS answered throughout (https and http:// alike — the sim's TLS is
      not on the module); check-in → RTC set; re-init with the same
      passphrase → OK (REQ-AUTH-011's record). The physical repeat over
      `http://` stays STEP-M14-310's attended-runs item.)*
      — 2026-12-13 (STEP-M14-310): the physical repeat over `http://`
      was not run. The user skipped the remaining physical tests on
      2026-12-13 ("Skip remaning tests"), and STEP-M14-310 closed
      without them. The criterion stays ticked on the virtual HEM's
      record above.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): the body is exactly `{"wipeout":true}`,
      scope `system:config`, bearer present; 200 → `EHEM_OK` and the
      token cache + retained credential are dropped (a following
      authenticated call needs `ehem_login` again); 406, 403, 401 map
      per REQ-API-003 with `ehem_last_error` detail. *(STEP-M10-010,
      2026-10-07: tests/unit/test_config.c test_wipeout_200_drops_session
      / _406_session_intact / _403; 401 is the shared path's re-acquire +
      AUTH_FAILED rule, pinned in test_auth.c.)*
- [x] **Attended-only** (REQ-TEST-007): no live CTest exists for this
      binding, not even `disruptive`-gated. Evidence to record here when
      performed: date, device, observed sequence (200 → device down →
      back uninitialised: `GET /api/auth/init` returns a challenge).
      *(2026-10-10, attended by the user through `hem-tool wipe-device`
      (v1.1.0-rc4), dev device my.ence.do, FW v1.2.2, twice: the wipe was
      accepted, the device restarted, and it came back uninitialised —
      the next `init-device` fetched the `GET /api/auth/init` challenge
      (the Linux attempt reached the JWT signing step), and read-only
      `status` showed `inited: no` with a fresh uptime. The device kept
      its trusted HTTPS certificate across these wipes, unlike the
      2026-07-22 one.)*
- [x] The public header documents the consequences (uninitialised,
      HTTP-only, RTC unset, repository gone) and points at
      `ehem_device_init` (REQ-AUTH-011) and `ehem_tls_recover`
      (REQ-SYS-013). *(include/ehem/system.h, STEP-M10-010, 2026-10-07.)*
- [x] Record of the fw 1.2.2 device facts replaced at rev 3: scope
      `system:config` and `sub` ∈ {U, M} (`:1060-1066`); 200 before
      acting (`:1094`), 2 s, `system_full_wipeout()`, bootloader restart;
      `wipeout: false` → 406 (no-op sentinel); "its TLS key and
      certificate are gone (HTTP-only — REQ-SYS-013 territory), the RTC is
      unset after the restart (check-in needed, REQ-SYS-003)".
