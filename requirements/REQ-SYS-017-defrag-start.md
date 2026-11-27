---
id: REQ-SYS-017
title: Binding for /api/system/defrag/start
status: approved
priority: should
revision: 1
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
- [ ] Unit (fake transport, STEP-M14-250): 202 with the OAS report
      (OAS 4074-4091) → `EHEM_OK`, `started` true, the report parsed, and
      the token cache dropped (the next authenticated call re-acquires —
      request count asserted); 202 with an empty body → `EHEM_OK`,
      `started` true, `*out` NULL; the request is
      `GET /api/system/defrag/start` with scope `system:config`.
- [ ] Unit: 200 with a report (`reclaimable` false) → `EHEM_OK`, `started`
      false, the report parsed, the token cache kept (no re-acquire on the
      next call); 200 empty → `EHEM_OK`, `started` false, `*out` NULL.
- [ ] Unit: 409 with a report (`invalid` 2) → `EHEM_ERR_STATE`,
      http_status 409, the report JSON in `device_payload`, the detail
      naming 2 records, `started` false, `*out` NULL; 409 empty →
      `EHEM_ERR_STATE`; 503 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`;
      403 → `EHEM_ERR_SCOPE_DENIED`; NULL `ctx` / `started` →
      `EHEM_ERR_ARG` with zero transport calls; `out` NULL accepted.
- [ ] Unit: the internal empty-2xx variant accepts 200 and 202 with an
      empty body (tests/unit/test_status_map.c or the binding's suite);
      the plain shared path still reports an empty 200 as
      `EHEM_ERR_PROTOCOL` where no binding opts in.
- [ ] include/ehem/system.h marks the call DISRUPTIVE and documents the
      outcomes, the cache drop, the 409 report and the broken-range key
      loss; docs/API-GUIDE.md lists it (docs_coverage gate).
- [ ] Live (disruptive, on the virtual HEM —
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
- [ ] Physical validation (STEP-M14-310): the disruptive defrag test on
      the physical device after its 1.3.1 upgrade.
