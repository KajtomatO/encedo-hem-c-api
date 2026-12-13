---
id: REQ-SYS-017
title: Binding for /api/system/defrag/start
status: verified
priority: should
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-250 done): approved → implemented — 6 of 7 criteria ticked (615189a: ehem_system_defrag_start — the disruptive live run reclaimed the virtual module, 2141 deleted records → 0, keys kept); the physical criterion is carried by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — `ehem_system_defrag_start(ctx, bool *started, report **out)`: 202 → started, token cache dropped; 200 → not started; 409 with the report → EHEM_ERR_STATE; live test under the `disruptive` label; decision D2 — device status mapping, REQ-API-013; decision D20 — the disruptive label runs explicitly at the gates on the virtual HEM; decision D28 — disruptive tests on the virtual HEM are allowed in the decomposition session and reported); ARCHITECTURE.md §11 M14 phase 4 ("`defrag/check` / `start`"); OAS 1.3.1 216-221 (every bearer dies with the per-boot session key at a reboot), 300-309 (the `defrag/start` 202 closes the connection), 340-341 (202 = `defrag/start` accepted, reboot follows), 357 (503 for unallocatable reclaim buffers), 397 (new route), 544-547 (DEV-517: API reboots, `defrag/start` included, clear the bootloader reset counter), 4016-4116 (`GET /api/system/defrag/start`: REQUEST entry, audit, 202 + `Connection: close`, restart ~2 s, the reclaim at boot keeps KIDs / labels / key material 4022-4032, broken ranges removed and their keys lost for good 4034-4041, service mode 4046-4048, GET like reboot 4050-4051, check order — FLS 409 first, then the `defrag/check` access, then 409 for `invalid` > 0, 200 nothing to reclaim, 500, 202 — 4055-4059, which replies carry the report and the repeated 202 4061-4063, 200 4068, 202 4074, 409 with or without the report 4099-4108, 500 4111, 503 4114) and 11169-11216 (`SystemOpsDefragReport`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3341-3396 (`api_get_system_defrag_start`: FLS → 409; `__defrag_access`; −101 → 503, −100 → 409; `invalid` → 409 with the report; nothing to reclaim → 200 with the report; REQUEST not written → 500; audit `STORAGE_DEFRAG`, 202 | close with the report, 2 s, `restart_bootloader`) at tag 1.3.1; the M14 system study 2026-11-26 (item defrag-start; design question 14) and the cross-cutting study (item empty-2xx-helper: the 1.x empty-2xx idiom accepts only status 200, an internal any-2xx variant is needed); baseline run 2026-11-26 on the virtual HEM, finding N8
depends_on: ["REQ-SYS-016", "REQ-SYS-005", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/system/defrag/start

The SDK SHALL provide `ehem_system_defrag_start(ctx, &started, &out)`
over `GET /api/system/defrag/start` (scope `system:config`), reporting in
`started` whether the device accepted a key-storage reclaim (HTTP 202)
and dropping the context's token cache when it did.

- **Public surface:** `EHEM_API ehem_rc ehem_system_defrag_start(ehem_ctx
  *ctx, bool *started, ehem_defrag_report **out);` — `started` is
  required, `out` may be NULL; the report type and its free function are
  REQ-SYS-016's. On every return other than `EHEM_OK`, `*started` is
  false and `*out` NULL.
- **Outcomes** (OAS 4055-4063; api_system.c:3341-3396):
  - **202** — reclaim requested: `EHEM_OK`, `*started` true, `*out` the
    report taken before the request (NULL when the device sent none —
    it omits the body when the report cannot be allocated). The device
    closes the connection and restarts through the bootloader ~2 s
    later; the reclaim runs at boot, the device is away for some seconds,
    and every issued token dies with the reboot — so the SDK drops the
    context's token cache exactly as `ehem_system_reboot` does
    (REQ-SYS-005: the retained credential allows a transparent re-login).
    A repeated call while a request is pending answers 202 again.
  - **200** — nothing to reclaim (no duplicates and no feasible plan;
    nothing written): `EHEM_OK`, `*started` false, `*out` the report (NULL
    for an empty body); the token cache is kept.
  - **409 with the report** — records fail the record check (`invalid` >
    0), the reclaim is refused: `EHEM_ERR_STATE`, http_status 409, the
    report JSON kept in `ehem_last_error()->device_payload`, detail
    "reclaim refused: <invalid> records fail the record check".
  - **409 without a body** — an FLS state (checked first, before the
    token), software install or disk format busy, device not
    initialised, key storage not ready: `EHEM_ERR_STATE`.
  - 403 → `EHEM_ERR_SCOPE_DENIED`; 401 → the auth path; 503 →
    `EHEM_ERR_STATE` with the reclaim-RAM detail of REQ-SYS-016; 500 (the
    check failed, or the request entry could not be written) →
    `EHEM_ERR_DEVICE`.
- **Empty 2xx:** a 202 or 200 with an empty body is a success. The 1.x
  shared path reports an empty 2xx as `EHEM_ERR_PROTOCOL` and the
  bindings re-check for status 200 only; this binding uses an internal
  variant that accepts any 2xx with an empty body and returns the status
  (the cross-cutting study's empty-2xx-helper item; internal, no public
  surface).
- **Pre-validation:** NULL `ctx` or `started` → `EHEM_ERR_ARG` with no
  network I/O.
- **DISRUPTIVE** (header): a 202 reboots the device for every user and
  rewrites the whole key storage at boot; keys inside broken key-chain
  ranges are lost for good, every other record keeps its KID, label and
  key material (OAS 4022-4041). A reclaim that cannot finish safely locks
  the key storage (`defrag:"service"` in `ehem_system_status`,
  REQ-SYS-001; recovered only by Encedo, OAS 4046-4048). Callers run
  `ehem_system_defrag_check` (REQ-SYS-016) first.
- **Test policy** (decision D17): the live test carries the
  `disruptive` label (CTest label `disruptive` + `EHEM_ALLOW_DISRUPTIVE=1`,
  ARCHITECTURE §9) — never `integration`; it is not attended-only.

**Rationale:** a reclaim is the only way to give the space of deleted
keys back and the only repair of a broken key chain (DEV-437, DEV-521;
OAS 397, 4016-4116). The user bound it in 2.0.0 with the outcome split
above (D17, the study's design question 14): 202 and 200 are both normal
answers and differ only in whether a reboot follows, which `started`
reports; a refused reclaim is a device state the caller must act on
(records that fail their check), hence `EHEM_ERR_STATE` with the report
kept. The token-cache drop follows the reboot binding: after the restart
every bearer is invalid (OAS 216-221). The virtual HEM's deleted-record
counter grows by about fifty per suite run (baseline finding N8), so a
long-lived test module will eventually reach the 8-KB threshold at which
a reclaim is feasible (OAS 4069). The disruptive label (not
attended-only) reflects that the operation keeps the device's identity
and keys — it is the documented maintenance path, unlike a wipe.

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-250): 202 with the OAS report
      (OAS 4074-4091) → `EHEM_OK`, `started` true, the report parsed, and
      the token cache dropped (the next authenticated call re-acquires —
      request count asserted); 202 with an empty body → `EHEM_OK`,
      `started` true, `*out` NULL; the request is
      `GET /api/system/defrag/start` with scope `system:config`.
      — 2026-11-27 (STEP-M14-250): tests/unit/test_defrag.c (16/16)
      `test_start_202_report_drops_cache` (every OAS member, one GET of
      the exact route with a bearer and no body, a clean success state;
      the next `ehem_auth_ensure_token("system:config")` runs a fresh
      auth/token GET + POST: 3 → 5 requests),
      `test_start_202_empty_and_out_null` (202 empty → started, `*out`
      NULL; `out` NULL with a report; a 202 whose body is not a readable
      report → still `EHEM_OK` / started / `*out` NULL; the cache dropped
      each time); the scope named in the 403 detail
      (`test_start_refusals`).
- [x] Unit: 200 with a report (`reclaimable` false) → `EHEM_OK`, `started`
      false, the report parsed, the token cache kept (no re-acquire on the
      next call); 200 empty → `EHEM_OK`, `started` false, `*out` NULL.
      — 2026-11-27: `test_start_200_not_started` (report parsed, no new
      request on the next ensure-token; 200 empty → `*out` NULL; `out`
      NULL accepted; one login for all three calls);
      `test_start_unreadable_200_and_other_2xx` (a 200 whose report is
      unreadable → PROTOCOL / 200; 201 / 204 → PROTOCOL "unexpected
      HTTP"; the cache kept).
- [x] Unit: 409 with a report (`invalid` 2) → `EHEM_ERR_STATE`,
      http_status 409, the report JSON in `device_payload`, the detail
      naming 2 records, `started` false, `*out` NULL; 409 empty →
      `EHEM_ERR_STATE`; 503 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`;
      403 → `EHEM_ERR_SCOPE_DENIED`; NULL `ctx` / `started` →
      `EHEM_ERR_ARG` with zero transport calls; `out` NULL accepted.
      — 2026-11-27: `test_start_409_report` (STATE / 409, the payload
      byte-identical to the report, "reclaim refused: 2 records fail the
      record check" with the route, the cache kept),
      `test_start_refusals` (409 empty and 409 with a non-report body →
      the table's STATE detail and payload; 503 → STATE with the
      reclaim-RAM detail; 500 → DEVICE; 403 → SCOPE_DENIED naming
      `system:config`; `started` false and `*out` NULL on every row),
      `test_start_null_args` (NULL ctx / started → ARG, `*started` /
      `*out` reset, zero requests); `out` NULL in
      `test_start_200_not_started` and `test_start_202_empty_and_out_null`;
      the details only for the route's own reply:
      `test_auth_layer_failure_keeps_detail` (a 503 of the login
      challenge keeps the shared soft-brick detail — this row fails when
      the origin check is removed — and a challenge 409 carrying a report
      with `invalid` 2 is not read as a refused reclaim, an outcome guard
      only: the auth layer keeps no payload for it; one request each, the
      route never contacted).
- [x] Unit: the internal empty-2xx variant accepts 200 and 202 with an
      empty body (tests/unit/test_status_map.c or the binding's suite);
      the plain shared path still reports an empty 200 as
      `EHEM_ERR_PROTOCOL` where no binding opts in. — 2026-11-27:
      `test_any_2xx_variant` (`ehem_proto_request_raw`: empty 200 / 202 →
      PROTOCOL "empty response body" with the status;
      `ehem_proto_request_any_2xx`: empty 200 / 202 → OK, body NULL, the
      status returned; a 202 body handed back with its status; the path's
      own 409 → STATE, body NULL, status 409; a 503 of the login
      challenge → STATE, status 0 — the request never answered).
- [x] include/ehem/system.h marks the call DISRUPTIVE and documents the
      outcomes, the cache drop, the 409 report and the broken-range key
      loss; docs/API-GUIDE.md lists it (docs_coverage gate). —
      2026-11-27: the `ehem_system_defrag_start` comment (DISRUPTIVE: the
      reboot for every user, the rewrite at boot, keys in broken ranges
      LOST, the `defrag` "service" lock; the 202 / 200 / 409-with-report
      / 409 / 503 / 500 / 403 / 401 outcomes, the cache drop, `*started`
      / `*out` on failure); the API-GUIDE `<ehem/system.h>` row, the
      status table (the `ehem_system_defrag_start` row: 202 / 200 with
      or without a body, another 2xx or an unreadable 200 report →
      `EHEM_ERR_PROTOCOL`; the 503 / 409 details, the route's own reply
      only) and the "Migrating from 1.x" row; docs_coverage Passed on
      every leg.
- [x] Live (disruptive, on the virtual HEM —
      tests/disruptive/test_defrag_start_live.c, run explicitly with
      `EHEM_ALLOW_DISRUPTIVE=1` as the gates run the disruptive label on
      the virtual HEM, decision D20; the run is reported):
      `ehem_system_defrag_check`, then `ehem_system_defrag_start` →
      `EHEM_OK`; with `reclaimable` false the call answers `started` false;
      with `reclaimable` true it answers `started` true, the test waits for
      the module to answer `ehem_system_status` again, and then an
      `EHEMTEST` key created before the call still lists with the same KID
      and label and `ehem_system_defrag_check` reports fewer deleted
      records; cleanup per REQ-TEST-003. The outcome is recorded here and
      in docs/FW-1.3.1-DIFFERENCES.md (a 404 = the virtual HEM does not
      route it, logged and left open for the physical validation).
      — 2026-11-27 (STEP-M14-250; first run 12:56Z, `v1.3.1-sim`, under
      the hem.lock): OUTCOME **started**. Check before `keys` 3 (the
      `EHEMTEST` AES256 key + the two system records), `deleted` 2141,
      `reclaimable` true → `ehem_system_defrag_start` `EHEM_OK`, `started`
      true, the report returned (equal counters, `reclaimable` = `started`
      asserted) → the module answered from a new instance at the first
      probe (~1 s, uptime 1; no `defrag` / `keystore` in status) → check
      after `used` 524, `keys` 3, `deleted` 0, `reclaimable` false → the
      `EHEMTEST` key listed with the same KID and label; the teardown
      deleted it (pass 1/1). Repeated once at 13:54Z after the review
      fixes (the source it exercises had changed): OUTCOME **started**
      again — `deleted` 233 → 0, `used` 137340 → 524, the new instance at
      the first probe (~1 s), the key kept (pass 1/1); a 404 would now
      exit 77 (CTest "Skipped"), not pass. The row in
      docs/FW-1.3.1-DIFFERENCES.md.
- [x] Physical validation (STEP-M14-310): the disruptive defrag test on
      the physical device after its 1.3.1 upgrade.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA on fw 1.3.1: disruptive
      test_defrag_start_live passed. The check before showed 642 deleted
      records and reclaimable=true. defrag/start returned EHEM_OK with
      started=true. The module came back after about 19 s (status: fls_state
      0, defrag absent). The check after showed deleted=0, invalid=0,
      reclaimable=false, and the EHEMTEST key listed with the same KID and
      label.
