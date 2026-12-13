---
id: REQ-API-006
title: Shared library exports only ehem_-prefixed symbols
status: verified
priority: must
revision: 3   # 2026-12-02 (STEP-M14-300, record only): the cJSON criterion ticked with current evidence (the records sweep found at STEP-M14-195; its M1 "open" note kept as history); no meaning change, status kept. Rev 2: (no revision comment)
source: ARCHITECTURE.md §4 (ABI/versioning); §1 (artifact name and prefix, user decision 2026-07-15)
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#1-decisions-fixed"]
---

# Shared library exports only ehem_-prefixed symbols

Shared-library builds SHALL export only symbols carrying the `ehem_`
prefix.

**Rationale:** A PKCS#11 module embedding this SDK gets loaded into
arbitrary host processes; leaking internal or vendored symbols (cJSON)
invites collisions. Visibility is hidden by default on GCC/Clang;
MinGW/Windows uses an export macro. The `ehem_` prefix is fixed to avoid
clashing with the `hem_*` seam inside encedo-pkcs11.

**Acceptance criteria:**
- [x] Linux: `nm -D --defined-only` on the shared library lists only
      `ehem_*` symbols (scripted check in the unit suite or CI). *(export_symbols test)*
- [x] Windows (MinGW): the DLL export table lists only `ehem_*` symbols.
      *(via linker `.def`; CI windows-mingw green)*
- [x] Vendored cJSON symbols are not exported. *(open: cJSON not vendored
      until STEP-M1-030; the existing export_symbols check already fails on
      ANY non-`ehem_` symbol, so it will cover this the moment cJSON lands)*
      — 2026-12-02 (STEP-M14-300): closed — cJSON 1.7.18 is vendored
      (src/vendor/cjson); export_symbols passed in a gcc scratch build;
      `nm -D --defined-only libencedo-hem.so.2.0.0`: 133 symbols, none
      without the `ehem_` prefix, none matching `cJSON`; the library's 80
      `cJSON_*` functions are local (`t` in `nm --defined-only`).
- [x] `ehem_version()` is exported and returns the runtime version string.
