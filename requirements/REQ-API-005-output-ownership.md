---
id: REQ-API-005
title: Library-allocated outputs freed by matching free functions
status: verified
priority: must
revision: 2   # 2026-12-02 (STEP-M14-300, record only): the three acceptance criteria ticked with current evidence (the records sweep found at STEP-M14-195 — set verified in M1 without ticking); no meaning change, status kept. Rev 1: (no revision comment)
source: ARCHITECTURE.md §4 (Memory)
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions"]
---

# Library-allocated outputs freed by matching free functions

Every output structure the library allocates SHALL have a matching
`ehem_*_free()` function that releases it completely.

**Rationale:** A single, uniform ownership rule ("library allocates, caller
frees via the matching function") avoids allocator-mismatch bugs across
DLL boundaries on Windows and keeps every binding's contract identical.
Conventions that ride along: byte buffers are `(uint8_t *ptr, size_t len)`
pairs; strings are NUL-terminated UTF-8. Zeroization of secret material is
specified with the auth requirements (M2), not here.

**Acceptance criteria:**
- [x] Each M1 output struct (system status, system version, error detail if
      allocated) has a documented `ehem_*_free()`. — 2026-12-02
      (STEP-M14-300): `ehem_system_status_free`
      (include/ehem/system.h:200-201) and `ehem_system_version_free`
      (system.h:212-213), each named by its
      getter's comment (system.h:189-198, 203-210); the error detail is
      context-owned and never allocated for the caller (ehem.h:331-338),
      so it has none. Beyond M1, a scan of every public `T **` output in
      include/ehem/*.h finds a release function for each type (39
      `ehem_*_free`, plus `ehem_ctx_destroy` and `ehem_ext_confirm_cancel`).
- [x] Free functions accept NULL as a no-op. — 2026-12-02 (STEP-M14-300):
      test_system `test_free_null_safe` (test_system.c:876-881); all 41
      public release functions (39 `ehem_*_free`, `ehem_ctx_destroy`,
      `ehem_ext_confirm_cancel`) are documented NULL-safe in their headers
      and each is called with NULL in a unit test (a grep for
      `<name>(NULL)` over tests/unit/*.c finds every one). Passed in a gcc
      and in an ASan scratch build.
- [x] Unit suite runs leak-clean under ASan/LSan for every
      allocate-then-free pair. — 2026-12-02 (STEP-M14-300): the unit suite
      54/54 in a gcc `EHEM_SANITIZE=ON` scratch build (ASan/UBSan;
      LeakSanitizer active on this host — a deliberate 77-byte leak is
      reported) with no sanitizer report.
