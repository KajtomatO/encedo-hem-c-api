---
id: REQ-SYS-008
title: Binding for /api/system/shutdown — stop network and USB services
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-195 done, lead): record only — the success bullet describes the route-own-2xx reading of STEP-M14-195 (the 1.x PROTOCOL / 200 rule kept as history); status unchanged. Rev 3:2026-11-26 (M14): record only — the firmware 1.3.1 facts (409 also during the post-init disk format, checked before the token; a token is required in every device state; exact `system:config` or `system:shutdown`) and the 2.0 status mapping (REQ-API-013: 409 → EHEM_ERR_STATE) are recorded; the binding and the attended-only test policy are unchanged; no meaning change, status kept
source: ARCHITECTURE.md §11 (M7: system group), §1 (dangerous operations API-complete but test-gated); encedo-hem-api-doc system/shutdown.md; encedo_firmware api_system.c:2230 api_get_system_shutdown (fw v1.2.2); approved 2026-07-17; rev bump 2026-08-06 = attended M9-060 gate run resolves the shutdown criterion; rev 3 2026-11-26 (M14, record only — §6.2 approved by the user: 'I accept all of them'): OAS 1.3.1 3908-3944 (`GET /api/system/shutdown`: 200 + `Connection: close`, `udc_stop()` ~2 s later, power cycle needed 3914-3917; busy 409 first incl. the disk format, a token always required, exact `system:config` or `system:shutdown`, any role 3921-3925) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3457 (`api_get_system_shutdown`) at tag 1.3.1; the M14 system study 2026-11-26 (item shutdown: SDK src/proto_system.c:1051-1079 unchanged, REQ-SYS-008 record-only); REQ-API-013 (user decision D2 of the M14 decomposition)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-SYS-005"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy"]
---

# Binding for /api/system/shutdown — stop network and USB services

The SDK SHALL provide `ehem_system_shutdown(ctx)` over
`GET /api/system/shutdown`, treating the empty-200-then-close response
as success and dropping the context's entire token cache (as
REQ-SYS-005's reboot does).

- **Recovery requires a physical power-cycle** — the firmware sends
  `200 | close`, waits 2 s, calls `udc_stop()` and deletes the
  web-server task; there is no wake-up endpoint. The binding's docs
  carry this warning verbatim.
- Scope: the device accepts `system:shutdown` OR `system:config`; the
  SDK requests the narrower **`system:shutdown`**.
- Success: a 2xx of the shutdown route's own reply, empty or with a
  body (2.0: read through the route's reply status — a PROTOCOL / 200
  from the bearer acquisition, such as a token-less login 200, is not a
  success; STEP-M14-195); a connection drop alone is not. *(SDK 1.x read
  the shared path's PROTOCOL + http_status 200 as success — history.)*
- Errors: 409 (install in progress) → `EHEM_ERR_DEVICE`; 403 →
  `EHEM_ERR_SCOPE_DENIED`. *(fw 1.2.2 / SDK 1.x mapping, history — from
  2.0.0 the device statuses map by REQ-API-013: 409 → `EHEM_ERR_STATE`,
  403 → `EHEM_ERR_SCOPE_DENIED`.)*
- **Test policy (stricter than `disruptive`):** the live leg makes the
  device unreachable until someone physically power-cycles it, so it is
  NEVER exercised by the disruptive suite unattended; verification is
  unit tests plus an optional attended manual demo. The step records
  this under `evidence.notes` per §5.2.

**Rationale:** completes the system group per M7; ships API-complete but
test-gated per the fixed architecture decision (§1) — same rationale as
reboot, with an even stronger gate because recovery is physical.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1; record only):** the
handler checks busy first — a software install **or the post-init disk
format** — and answers 409 before its token check; a valid token is
required in every device state (also uninitialised), with the exact scope
`system:config` or `system:shutdown` and any role (OAS 3921-3925). The
effect is unchanged: 200 with `Connection: close`, audit `SHUTDOWN`, and
~2 s later `udc_stop()` and the end of the serving task — the device is
not powered off and needs a power cycle (OAS 3914-3917). The binding is
unchanged (src/proto_system.c:1051-1079); its 409 becomes
`EHEM_ERR_STATE` with the 2.0 status table. That unit expectation is
proven under REQ-API-013 in STEP-M14-030; the "409/403 mapping" criterion
below stays as proven on 1.x (fw 1.2.2, history), so this REQ stays
record-only. The attended-only test policy holds.

**Acceptance criteria:**
- [x] Unit (fake transport): GET to the right path with the
      `system:shutdown` scope; empty-200 → `EHEM_OK` AND the whole token
      cache invalidated (next authed call re-logins — call-count
      asserted); 409/403 mapping. 2026-11-27 (STEP-M14-195, the empty-2xx
      variant): test_config `test_shutdown_success_is_route_2xx` — a bearer
      cached for exactly `system:shutdown` serves the GET (a mutant
      declaring `system:config` fails it); the route's empty 200 and an
      empty 204 → `EHEM_OK` and the whole cache dropped; a token-less login
      200 or an empty challenge → the login's `EHEM_ERR_PROTOCOL` / 200,
      no GET sent, a cached `keymgmt:list` bearer kept (the 1.x sources
      fail it).
- [x] Export/header gates green; binding documented with the
      physical-recovery warning.
- [x] ~~OPEN~~ **RESOLVED (attended, M9-060 gate, 2026-08-06, user
      decision to run it):** scripted `ehem_system_shutdown()` after a
      passphrase login returned EHEM_OK (the empty-200 accepted-shape),
      and the device went DARK — status probes UNREACHABLE from ~3 s
      after the call. Run as the deliberately-LAST live act of the 1.0
      gate (after the 23/23 sweep and the KEY-008 probe); recovery =
      the user's physical power-cycle, as designed. Never entered the
      disruptive suite — attended-manual policy holds.
