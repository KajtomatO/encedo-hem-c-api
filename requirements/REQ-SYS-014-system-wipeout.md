---
id: REQ-SYS-014
title: Binding for the wipeout write of /api/system/config — device factory reset
status: needs-reverify
priority: should
revision: 3   # 2026-11-26 (M14): MEANING CHANGE — the signature becomes `ehem_system_wipeout(ctx, ehem_wipe_mode mode)` with EHEM_WIPE_CLASSIC = 0 (body `{"wipeout":true}`, unchanged) and EHEM_WIPE_FACTORY (REQ-SYS-022); an unknown mode → EHEM_ERR_ARG without I/O; the 1.3.1 device facts replace the 1.2.2 ones — a refused value is 400 (was 406), the wipe works in any FLS state and over plain HTTP (the path after the 1.3.1 upgrade), a PPA classic wipe keeps the `/tmp` TLS files so HTTPS comes back before the re-initialisation; the statement's two SHALLs become one (same obligations); the fw 1.2.2 records move to History; still ATTENDED-ONLY (REQ-TEST-007); verified → needs-reverify until STEP-M14-250 is done and the attended 1.3.1 run is recorded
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
- **No FLS check** (1.3.1, DEV-519): the wipe works in any FLS state,
  remote lock included — the way out of a lasting FLS state (OAS
  2163-2168). **Plain HTTP works:** `auth/token` and `POST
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

**Acceptance criteria:**
- [ ] Rev 3 (unit, tests/unit/test_config.c): `EHEM_WIPE_CLASSIC` sends
      exactly `{"wipeout":true}` with scope `system:config` and a bearer;
      200 (empty body) → `EHEM_OK` and the token cache + retained
      credential are dropped (a following authenticated call needs
      `ehem_login` again); `mode` 2 and −1 → `EHEM_ERR_ARG` with zero
      transport calls.
- [ ] Rev 3 (unit): 400 → `EHEM_ERR_ARG` with the session intact (the 1.x
      `test_wipeout_406_session_intact` becomes a 400 case); 403 →
      `EHEM_ERR_SCOPE_DENIED`; 409 → `EHEM_ERR_STATE`; 401 follows the
      shared re-acquire + `EHEM_ERR_AUTH_FAILED` rule; on an `http://`
      context the request is sent (no REQ-NET-007 refusal).
- [ ] Rev 3: include/ehem/system.h documents the new signature, both
      modes, the 1.3.1 consequences (uninitialised; a PPA keeps HTTPS from
      `/tmp` until the re-initialisation, then `ehem_tls_recover`; works in
      FLS and over `http://`; `false` / other values 400) and points at
      `ehem_device_init` (REQ-AUTH-011) and `ehem_tls_recover`
      (REQ-SYS-013); docs/API-GUIDE.md describes the 1.3.1 upgrade
      procedure and lists the signature change in "Migrating from 1.x".
- [ ] Attended-only (REQ-TEST-007): no file under `tests/integration/` or
      `tests/disruptive/` calls `ehem_system_wipeout` (grep at the RC gate
      STEP-M14-300).
- [ ] Attended run on 1.3.1 (REQ-TEST-007; physical validation
      STEP-M14-310, or earlier on the virtual HEM in a session where the
      user grants the wipe, as decision D28 did for the decomposition
      session — without such a grant this criterion waits for
      STEP-M14-310): a classic wipe is recorded here — date, device, observed
      sequence (200 → device down → back uninitialised: `GET
      /api/auth/init` returns a challenge; whether HTTPS answers before
      the re-initialisation; the clock state) — on the physical device
      after its 1.3.1 upgrade the wipe runs over `http://` against the
      unreadable key storage.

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
