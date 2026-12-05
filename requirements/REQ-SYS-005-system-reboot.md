---
id: REQ-SYS-005
title: Binding for /api/system/reboot (pulled forward from M7 for cert install)
status: verified
priority: should
revision: 6   # 2026-12-05 (STEP-M14-300 done): needs-reverify → verified — criterion 3 ticked: test_reboot_live (label disruptive, EHEM_ALLOW_DISRUPTIVE=1 only) green in both live legs of the user's dispatch 47449524044 and of the v2.0.0-rc1 tag run 47450597333 — every criterion ticked; test_config.c's reboot cases green on every unit leg. Rev 5: 2026-12-03 (§6.1, STEP-M14-300 RC gate; the user's decision of 2026-12-03 on REQ-SYS-005, "New disruptive reboot test (Recommended)": "Add tests/disruptive/test_reboot_live.c: log in, reboot, wait for the new instance (uptime fallback, as the defrag test does), then an authenticated call through re-login. It runs under the disruptive gate, so in CI only in the live job on its own module; the 'never in CI' part is reworded to that rule. Proven on a local module, then by your CI dispatch."): MEANING CHANGE of criterion 3 — it now names the live reboot test tests/disruptive/test_reboot_live.c (new, `verifies: REQ-SYS-005`): disruptive-gated (label `disruptive` + `EHEM_ALLOW_DISRUPTIVE=1`), never in the default run, in CI only in the live job of REQ-BUILD-012 against the module that job started (REQ-BUILD-002 rev 2, ARCHITECTURE §9 as of 2026-11-29), never against a shared module (was: "never in the default run or CI — ARCHITECTURE §9", which §9 contradicts since 2026-11-29; and no CTest tested ehem_system_reboot since hem-tool's cert-install test moved to encedo-hem-tool at M13 — its only live call was REQ-TEST-005's opt-in EHEM_TEST_REBOOT_EACH hook, tests/support/integration_env.h:598, which CI never sets). The box stays open until the live runs (a local module, then the lead's CI dispatch); statement, rationale and criteria 1-2 unchanged; verified → needs-reverify (§6.2 step 5, approved by the user). Rev 4: 2026-12-02 (STEP-M14-300, record only): criterion 2 ticked on new reboot-route unit cases (test_config: the 2.0 error rows, the 401 rule, transport failures, a busy login) and criterion 1 re-checked; criterion 3 left open — the one live reboot path is REQ-TEST-005's EHEM_TEST_REBOOT_EACH hook, not the disruptive label + EHEM_ALLOW_DISRUPTIVE, and the disruptive label runs in CI's live job since REQ-BUILD-002 rev 2 / REQ-BUILD-012 — reported to the RC gate for a decision; no meaning change, status kept. Rev 3: 2026-11-27 (STEP-M14-195 done, lead): record only — criterion 1 ticked on STEP-M14-195's unit evidence (the box had stayed open since M7 although the status was verified — a records gap); criteria 2 and 3 are carried to the RC gate STEP-M14-300; status unchanged. Rev 2:2026-11-26 (M14): record only — the firmware 1.3.1 facts (409 also during the post-init disk format, checked before the token; exact scopes; DEV-517 reset-counter fix; a renewed certificate still applies only after a reboot) and the 2.0 status mapping (REQ-API-013: 409 → EHEM_ERR_STATE) are recorded; editorial: the statement's two SHALLs are joined into one sentence and the scope paragraph says "requests" (same obligations), and the "pulled forward" paragraph carries the **Rationale** heading; no meaning change, status kept
source: user decision 2026-07-16 (cert-install needs reboot-to-apply); encedo-hem-api-doc system/reboot.md; encedo-hem-python-api system.py (token invalidation semantics); rev 2 2026-11-26 (M14, record only — §6.2 approved by the user: 'I accept all of them'): the M14 system study 2026-11-26 (item reboot: SDK src/proto_system.c:736-764 unchanged); OAS 1.3.1 216-221 (tokens die with the per-boot session key), 544-547 (DEV-517: API reboots clear the bootloader reset counter), 1949 and 2298-2299 (a renewed / installed certificate is used after a reboot), 3858-3895 (`GET /api/system/reboot`: busy 409 first incl. the disk format 3869-3871, exact `system:config` / `system:upgrade` / `system:shutdown`, any role, no token on an uninitialised device, 200 + `Connection: close`, restart ~2 s, DEV-517 3879-3886) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3398 (`api_get_system_reboot`), Firmware/src/httpsd.c:680-686 (an initialised device loads its TLS certificate from the key storage at start) at tag 1.3.1; REQ-API-013 (decision D2); rev 5 2026-12-03 (§6.1, STEP-M14-300 RC gate, approved by the user): the user's decision of 2026-12-03 on REQ-SYS-005 — "New disruptive reboot test (Recommended)": "Add tests/disruptive/test_reboot_live.c: log in, reboot, wait for the new instance (uptime fallback, as the defrag test does), then an authenticated call through re-login. It runs under the disruptive gate, so in CI only in the live job on its own module; the 'never in CI' part is reworded to that rule. Proven on a local module, then by your CI dispatch."; REQ-BUILD-002 rev 2 / REQ-BUILD-012 and ARCHITECTURE.md §9 (decision record of 2026-11-29: the disruptive label runs in CI only in the live job, against the job's own module); hem-playground f475f49 server/sim/index.mjs:184 (a reboot swaps in the new boot inside the reboot request — no down gap) and server/sim/device.mjs:73 (no clock after a power-up)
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
- [x] Errors map per REQ-API-003 (unit test). — 2026-12-02
      (STEP-M14-300): the reboot route under the 2.0 device table
      (REQ-API-013), fake transport, tests/unit/test_config.c:
      `test_reboot_error_rows` (:896 — 409 and 503 → `EHEM_ERR_STATE`, 403
      → `EHEM_ERR_SCOPE_DENIED` naming the declared `system:config`, 404 →
      `EHEM_ERR_NOT_FOUND`, 500 / 502 → `EHEM_ERR_DEVICE`; each with
      http_status the status, no payload, the row's message class, the GET
      sent once with a bearer and the token cache kept),
      `test_reboot_401_reacquire` (:920 — one re-login and one
      fresh-connection resend; a second 401 → `EHEM_ERR_AUTH_FAILED` / 401;
      a 2xx to the resend → OK and the cache dropped),
      `test_reboot_transport_and_busy_login` (:971 — `EHEM_ERR_UNREACHABLE`
      and `EHEM_ERR_NETWORK` pass through with http_status 0, the
      transport's detail in the message and the cache kept; a busy device's
      409 to the login challenge → `EHEM_ERR_STATE` / 409, the reboot never
      sent), with `test_reboot_403` (:743). test_config 44/44 in gcc, clang
      18, gcc Release and gcc ASan + UBSan scratch builds; `ctest -L unit`
      54/54 (gcc). Three mutants of `ehem_system_reboot` each fail a new
      case: the cache dropped on a failure (`test_reboot_error_rows`,
      `test_reboot_transport_and_busy_login`), a 409 read as success
      (`test_reboot_error_rows` only), `EHEM_ERR_NETWORK` read as success
      (`test_reboot_transport_and_busy_login` only).
- [x] Live testing is disruptive-gated: the live reboot test
      `tests/disruptive/test_reboot_live.c` carries the CTest label
      `disruptive` and runs only with `EHEM_ALLOW_DISRUPTIVE=1`, never in
      the default run; in CI it runs only in the live job of REQ-BUILD-012,
      against the module that job started (REQ-BUILD-002 rev 2,
      ARCHITECTURE §9 as of 2026-11-29) — a reboot interrupts the device
      for all its users, so never against a shared module.
      — 2026-12-05 (STEP-M14-300): tests/disruptive/CMakeLists.txt gives
      test_reboot_live the label `disruptive` (SKIP_RETURN_CODE 77,
      RUN_SERIAL); its main() calls ehem_require_disruptive() first and
      exits 77 without `EHEM_ALLOW_DISRUPTIVE=1` with no connection made
      (the offline stub run, step evidence); ci.yml runs the `disruptive`
      label only in the `live` job, against the hem-playground module the
      job started on 127.0.0.1 (the ten unit legs run `-L unit`; the
      offline `ci_workflow` check, Passed on every unit leg of run
      47445687566). Live, green, not skipped: the user's dispatch
      47449524044 on dfb48a7 (test_reboot_live Passed 2.67 s at policy
      0x7, 2.73 s at 0x0; disruptive 5/5 each) and the `v2.0.0-rc1` tag
      run 47450597333 on 3d4d281 (2.76 s at 0x0, 2.82 s at 0x7; 5/5
      each); before them the local replay of the job (2.1 s) and the
      hosted virtual HEM (5.4 s, one reboot of the shared module under the
      session's disruptive grant, user present).
