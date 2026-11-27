---
id: REQ-SYS-005
title: Binding for /api/system/reboot (pulled forward from M7 for cert install)
status: verified
priority: should
revision: 3   # 2026-11-27 (STEP-M14-195 done, lead): record only — criterion 1 ticked on STEP-M14-195's unit evidence (the box had stayed open since M7 although the status was verified — a records gap); criteria 2 and 3 are carried to the RC gate STEP-M14-300; status unchanged. Rev 2:2026-11-26 (M14): record only — the firmware 1.3.1 facts (409 also during the post-init disk format, checked before the token; exact scopes; DEV-517 reset-counter fix; a renewed certificate still applies only after a reboot) and the 2.0 status mapping (REQ-API-013: 409 → EHEM_ERR_STATE) are recorded; editorial: the statement's two SHALLs are joined into one sentence and the scope paragraph says "requests" (same obligations), and the "pulled forward" paragraph carries the **Rationale** heading; no meaning change, status kept
source: user decision 2026-07-16 (cert-install needs reboot-to-apply); encedo-hem-api-doc system/reboot.md; encedo-hem-python-api system.py (token invalidation semantics); rev 2 2026-11-26 (M14, record only — §6.2 approved by the user: 'I accept all of them'): the M14 system study 2026-11-26 (item reboot: SDK src/proto_system.c:736-764 unchanged); OAS 1.3.1 216-221 (tokens die with the per-boot session key), 544-547 (DEV-517: API reboots clear the bootloader reset counter), 1949 and 2298-2299 (a renewed / installed certificate is used after a reboot), 3858-3895 (`GET /api/system/reboot`: busy 409 first incl. the disk format 3869-3871, exact `system:config` / `system:upgrade` / `system:shutdown`, any role, no token on an uninitialised device, 200 + `Connection: close`, restart ~2 s, DEV-517 3879-3886) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3398 (`api_get_system_reboot`), Firmware/src/httpsd.c:680-686 (an initialised device loads its TLS certificate from the key storage at start) at tag 1.3.1; REQ-API-013 (decision D2)
depends_on: ["REQ-AUTH-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/system/reboot (pulled forward from M7 for cert install)

The SDK SHALL provide `ehem_system_reboot(ctx)` — authenticated
`GET /api/system/reboot` — that drops the context's token cache after a
successful call, because a reboot invalidates every token the device
issued (credential material retained per REQ-AUTH-002 allows transparent
re-login afterwards).

**Rationale:** Pulled forward from M7 because installing a TLS certificate
(REQ-SYS-004) only takes effect at boot — firmware v1.2.2 loads the TLS
server certificate exclusively from the flash key repo at start
(REQ-SYS-003 root-cause finding). The rest of M7's system group (shutdown,
upgrade, diag, selftest) stays in M7.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1; record only):**
- The reason still holds on 1.3.1: an initialised device loads its TLS
  certificate from the key storage when the HTTPS server starts
  (httpsd.c:680-686), and both a check-in renewal and an installed
  certificate are "used after a reboot" (OAS 1949, 2298-2299).
- 1.3.1 checks busy first — a software install **or the post-init disk
  format** — and answers 409 before its own token check (OAS 3869-3871);
  from 2.0.0 that 409 is `EHEM_ERR_STATE` by REQ-API-013. The 1.x
  reading of the "Errors map" criterion below (409 → `EHEM_ERR_DEVICE`)
  is history (fw 1.2.2, SDK ≤ 1.2.1); the 2.0 unit expectation is proven
  under REQ-API-013 in STEP-M14-030, so this REQ stays record-only.
  Scopes are matched exactly (`system:config`, `system:upgrade` or
  `system:shutdown`, any role); an uninitialised device needs no token
  (OAS 3871-3874).
- DEV-517: every API reboot clears the bootloader reset counter first, so
  quick API reboots in a row no longer leave the device in USB mode (OAS
  544-547, 3879-3886) — relevant to the per-test reboot of REQ-TEST-005.
- The 200 carries `Connection: close`; the restart follows ~2 s later and
  every issued token dies with the per-boot session key (OAS 216-221,
  3876-3877). The binding is unchanged (src/proto_system.c:736-764).

**Scope:** the device accepts `system:upgrade`, `system:config`, or
`system:shutdown` for reboot; the SDK requests `system:config` so
cert-install works with a single scope acquisition.

**Acceptance criteria:**
- [x] Sends authenticated GET with scope `system:config`; drops the token
      cache on success (fake-transport unit test: a subsequent
      authenticated call re-acquires). — 2026-11-27 (STEP-M14-195, a
      chore: evidence appended; ticked by the lead at the done commit —
      a records gap since the M7 status `verified` with no box ticked):
      test_config `test_reboot_empty_200_drops_cache` (GET
      `/api/system/reboot` with a bearer; the next `system:config`
      acquisition logs in again — 5 requests) and
      `test_reboot_success_is_route_2xx` (a bearer cached for exactly
      `system:config` serves the GET, no second login — a mutant declaring
      `system:upgrade` fails it; after the route's empty 200 or 204 the next
      acquisition logs in again; a token-less login 200 or an empty
      challenge → the login's `EHEM_ERR_PROTOCOL` / 200, no GET sent, a
      cached `keymgmt:list` bearer kept); `test_reboot_403` keeps the cache
      on a refusal.
- [ ] Errors map per REQ-API-003 (unit test).
- [ ] Live testing is disruptive-gated (CTest label `disruptive` +
      `EHEM_ALLOW_DISRUPTIVE=1`, never in the default run or CI —
      ARCHITECTURE §9) — a reboot interrupts the device for all users.
