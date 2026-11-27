---
id: REQ-SYS-016
title: Binding for /api/system/defrag/check
status: approved
priority: should
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — `ehem_system_defrag_check` returning a typed report; decision D2 — device status mapping, REQ-API-013); ARCHITECTURE.md §11 M14 phase 4 ("`defrag/check` / `start`"); OAS 1.3.1 340-341 and 357 (2xx task codes; 503 also for `defrag/check` / `start` when the reclaim buffers cannot be allocated), 397 (new route), 524-530 (DEV-521: broken key-chain ranges reported by `defrag/check`, removed only by `defrag/start`), 3946-4014 (`GET /api/system/defrag/check`: dry run, nothing written 3952-3955, broken ranges 3957-3966, builds / no FLS check 3968, check order 3970-3973, ~144 KB of heap and the key-storage lock 3975-3976, example 3987-3998, 409 4006-4007, 503 4013-4014), 11169-11216 (`SystemOpsDefragReport`: members and order, required list 11172) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3254-3278 (`__defrag_access`: 409 busy → 409 not initialised → 401 → 403 exact `system:config`), :3280-3304 (`__defrag_report_json`: the eleven members), :3307-3335 (`api_get_system_defrag_check`: −101 → 503, −100 → 409, other errors → 500) at tag 1.3.1; the M14 system study 2026-11-26 (item defrag-check) and the cross-cutting study (item empty-2xx-helper); baseline run 2026-11-26 on the virtual HEM, finding N8 (the deleted-record counter is high and rising — 316 at the selftest, 368 by a later rerun, about 50 per suite run — with freeslots 510; repeated suite runs may eventually need a reclaim)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/system/defrag/check

The SDK SHALL provide `ehem_system_defrag_check(ctx, &out)` over
`GET /api/system/defrag/check` (scope `system:config`), returning the
device's key-storage reclaim report as a typed, caller-owned
`ehem_defrag_report`.

- **Public surface:**
  ```c
  typedef struct ehem_defrag_report {
      int64_t used;             /* bytes of the key log in use (broken ranges included) */
      int64_t keys;             /* live key records outside broken ranges */
      int64_t deleted;          /* deleted records (holes) */
      int64_t deleted_size;     /* bytes held by them */
      int64_t invalid;          /* live records failing the record check (CRC) */
      int64_t duplicates;       /* KIDs stored more than once */
      bool    reclaimable;      /* ehem_system_defrag_start would request a reclaim */
      int64_t reclaimable_size; /* bytes the plan frees */
      int64_t broken;           /* broken key-chain ranges (1.3.1) */
      int64_t broken_size;      /* bytes in them (lost) */
      char   *reserved;         /* "idle" | "ours" | "erased" | "foreign", or NULL */
  } ehem_defrag_report;
  EHEM_API ehem_rc ehem_system_defrag_check(ehem_ctx *ctx, ehem_defrag_report **out);
  EHEM_API void ehem_defrag_report_free(ehem_defrag_report *report); /* NULL: no-op */
  ```
  The struct is library-allocated (it may grow in 2.x minors, REQ-API-012).
- **Parse** (tolerant, ARCHITECTURE §6): `keys`, `deleted`, `invalid` and
  `reclaimable` are required — the members a reclaim decision rests on —
  and their absence or a wrong JSON type is `EHEM_ERR_PROTOCOL`; every
  other number is −1 when absent (`broken` / `broken_size` exist only
  since 1.3.1, DEV-521), `reserved` NULL when absent; an unknown
  `reserved` string is passed through; unknown members are ignored. The
  OAS lists all eleven as required (OAS 11172); the minimal set follows
  the system study's design question 2.
- **What it is:** a dry run of the reclaim plan — nothing is written and
  nothing is audit-logged; the device walks the whole key log while it
  holds the key-storage lock (key operations wait) and needs about 144 KB
  of free heap for it (OAS 3952-3955, 3975-3976). It is safe on a shared
  module. No FLS check (it only reads); plain HTTP allowed.
- **Access and statuses** (REQ-API-013; OAS 3970-3973, 4000-4014): exact
  scope `system:config`, any role; 409 (software install or disk format
  busy, device not initialised, key storage not ready) → `EHEM_ERR_STATE`;
  403 → `EHEM_ERR_SCOPE_DENIED`; 401 → the auth path; 503 →
  `EHEM_ERR_STATE` (the table's row) with the detail "device has not
  enough free RAM for the reclaim check now (retry later), or it is
  remotely locked" — the binding adds the reclaim-buffer cause (OAS 357,
  4013-4014) without changing the rc; 500 → `EHEM_ERR_DEVICE`; a 200
  without a JSON object → `EHEM_ERR_PROTOCOL`.
- **Pre-validation:** NULL `ctx` or `out` → `EHEM_ERR_ARG` with no
  network I/O.
- **Docs:** the header and docs/API-GUIDE.md explain the report
  (`reclaimable` requires no invalid records and either duplicates or a
  feasible plan of at least 8 KB, any gain with broken ranges — OAS
  11198-11204), the lock it holds, and that `keystore:"broken"` in
  `ehem_system_status` (REQ-SYS-001) points here.

**Rationale:** the key storage is an append-only log: deleted keys leave
holes until a reclaim runs, and 1.3.0 added the reclaim with a dry-run
report (DEV-437; OAS 397, 3946-4014); 1.3.1 also reports broken chain
ranges that only a reclaim removes (DEV-521). The user brought both
defrag routes into 2.0.0 (D17). The report is the only way to see whether
a reclaim would run and what it would free before requesting it
(REQ-SYS-017), and the baseline run showed why a test fleet needs it:
the virtual HEM's deleted-record counter grows by about fifty per suite
run (finding N8). Firmware facts: access `__defrag_access`
(api_system.c:3254-3278), the report members in this order
(`__defrag_report_json`, :3280-3304), and the 503 / 409 / 500 split of
the check (:3307-3335).

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-250): the OAS example (OAS
      3987-3998) parses into every member (`reserved` "idle"); the request
      is `GET /api/system/defrag/check` with scope `system:config`;
      `ehem_defrag_report_free(NULL)` is a no-op; ASan / LSan clean.
- [ ] Unit: a report without `broken` / `broken_size` / `reserved`
      parses with −1 / −1 / NULL; a report missing `keys`, `deleted`,
      `invalid` or `reclaimable` (or with `reclaimable` not a boolean) →
      `EHEM_ERR_PROTOCOL` naming the member.
- [ ] Unit: 409 → `EHEM_ERR_STATE`; 403 → `EHEM_ERR_SCOPE_DENIED`; 503 →
      `EHEM_ERR_STATE` with the reclaim-RAM detail; 500 →
      `EHEM_ERR_DEVICE`; NULL `ctx` / `out` → `EHEM_ERR_ARG` with zero
      transport calls.
- [ ] include/ehem/system.h and docs/API-GUIDE.md document the struct,
      the function, the free function and the report semantics
      (docs_coverage gate).
- [ ] Live on the virtual HEM (`integration` label — read-only;
      tests/integration/test_defrag_live.c): `ehem_system_defrag_check` →
      `EHEM_OK`, `keys` ≥ 0, `invalid` 0, `reserved` one of the four
      literals; the report is printed and recorded in
      docs/FW-1.3.1-DIFFERENCES.md. If the virtual HEM does not route
      the endpoint (404), that difference is logged and this criterion
      stays open until the physical validation.
- [ ] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade.
