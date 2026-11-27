---
id: STEP-M14-020
title: "Version line 2.0.0 before the first ABI break — project(VERSION 2.0.0), SONAME 2, a working tests/unit/exports_baseline_2.0.txt for the export gate, package-lib.sh derives the SONAME, ehem.h states the 2.x promise, the API-GUIDE migration section opened"
milestone: M14
implements: ["REQ-API-012", "REQ-BUILD-010"]
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-010"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the tree builds as encedo-hem 2.0.0 — `ehem_version()` "2.0.0",
`libencedo-hem.so.2` (SONAME 2), `encedo-hem.pc` and the CMake package at
2.0.0 — before any M14 commit breaks the ABI, so no development build carries
SONAME 1 with a changed ABI (D22). The export gate checks a working
`tests/unit/exports_baseline_2.0.txt`, the release packaging derives the
SONAME instead of hard-coding `.so.1`, `include/ehem/ehem.h` states the 2.x
ABI promise, and `docs/API-GUIDE.md` has the "Migrating from 1.x" section
that every later breaking step appends to (D1). No API change in this step.

**Notes:**

*Build* — `CMakeLists.txt:12` `VERSION 1.2.1` → `2.0.0`. `SOVERSION
${PROJECT_VERSION_MAJOR}` (CMakeLists.txt:403) yields `libencedo-hem.so.2` /
`.so.2.0.0` with no further edit; `EHEM_VERSION_STRING` (:381-382) feeds
`ehem_version()` and the User-Agent `encedo-hem/2.0.0`;
`cmake/encedo-hem.pc.in` Version follows `@PROJECT_VERSION@`; the package
version file keeps `COMPATIBILITY SameMajorVersion` (:512-515), so a
`find_package(encedo-hem 1.x)` stops matching — intended. The Windows DLL
name stays `libencedo-hem.dll` (D22; MinGW DLL names carry no SOVERSION).

*Export gate* — `tests/unit/exports_baseline_2.0.txt`: the names the shared
library exports at this commit, sorted, one per line (110 today: the 101 of
the 1.0 list + `ehem_build_info_get`, `ehem_device_init`,
`ehem_ext_qr_payload`, `ehem_init_info_free`, `ehem_init_params_init`,
`ehem_master_secret_from_mnemonic`, `ehem_mnemonic_free`,
`ehem_mnemonic_generate`, `ehem_system_wipeout`), generated from the built
library with the gate's own listing, not by hand. It is a WORKING list until
STEP-M14-300 freezes it (D22): a later M14 step that adds an export appends
the name; a removal or rename deletes the line in the same commit and adds a
"Migrating from 1.x" row. `git rm tests/unit/exports_baseline_1.0.txt` (git
keeps it). `tests/unit/CMakeLists.txt:131` points at the 2.0 file;
`tests/unit/check_exports.cmake` header and messages are generalised
(REQ-API-008 → REQ-API-012, "1.0-frozen" → "2.0 baseline", "frozen 1.0
symbols" → "2.0 baseline symbols") and its tag becomes `verifies:
REQ-API-006, REQ-API-012` — no live tag names the superseded REQ-API-008
afterwards. The gate checks names only; struct, constant and signature
breaks are the migration notes' job (cross study).

*ehem.h* — the comment at :44-64 "THE 1.x ABI PROMISE (REQ-API-008, frozen at
1.0.0)" becomes "THE 2.x ABI PROMISE (REQ-API-012)" with REQ-API-012's rules
for the 2.x line (symbols never removed or re-signed within 2.x; ehem_options
— and every other caller-allocated input struct with `abi_size` and an
`*_init()` (`ehem_init_params`, later `ehem_hpke_params`,
`ehem_attest_params`) — append-only under abi_size; ehem_rc append-only;
library-allocated outputs may grow; ehem_build_info keeps its size for all
of 2.x — REQ-API-011's record carried by REQ-API-012; every other
caller-allocated public struct without `abi_size`, and every public macro
that sizes a member of a public struct, keeps its size and layout for all of
2.x — L11) plus one line: 2.x targets HEM firmware 1.3.x
only, 1.2.2 devices stay on encedo-hem ≤ 1.2.1 (D1). The other "1.x" texts
(:241, :278 the REQ-API-008 note, :314, :338) follow. `implements:
REQ-API-012` at the promise.

*Release scripts (REQ-BUILD-010)* — `scripts/release/package-lib.sh:380`
greps the literal `libencedo-hem.so.1 =>`: derive the SONAME once (from the
built library's DT_SONAME, or `libencedo-hem.so.<major>` from the version)
and use it in every check; `git grep -n 'so\.1\b' scripts` is empty after.
The tag rule for `v2.0.0-rc1` (project VERSION must equal the tag's base) is
met from here; the 2.0.0 asset names (`.so.2`) are proven by the release run
at STEP-M14-300.

*Docs* — `docs/API-GUIDE.md`: open the section "Migrating from 1.x" with its
first rows (version 2.0.0; SONAME 2 / `libencedo-hem.so.2`; supported
firmware 1.3.x only, 1.2.2 → stay on 1.2.1; the 2.x ABI promise), and
"Conventions" repeats the 2.x promise (REQ-API-012; may land with
STEP-M14-270 if the section is rewritten there). The heading "(1.2)" (:1)
and the rest of the 2.0 docs sweep are STEP-M14-270's.

*Tests* — `tests/unit/test_version.c` needs no change (it asserts
`ehem_version() == EHEM_VERSION_STRING` and semver); the `ehem_options`
backward-compat cases of `tests/unit/test_context.c` (older `abi_size` →
defaults, 0 refused) re-run under the 2.0 version and their tag gains
`verifies: REQ-API-012`; the consumer gates
(`consumer_interface`, `subdir_consumer`) and `check_consumer.cmake`'s
package mode resolve the new SONAME on their own — check their output.

*Difference log* — no device behaviour is involved: no entry (say so in the
evidence notes).

*Cross-repo* — encedo-hem-tool pins `find_package(encedo-hem <pin> EXACT)`;
its pin bump to 2.x is its own work after 2.0.0 (ARCHITECTURE §11 phase 8).

*Size:* S.

**Definition of done**
- [ ] `project(VERSION 2.0.0)`; a fresh build produces
      `libencedo-hem.so.2.0.0` with SONAME `libencedo-hem.so.2`
      (`readelf -d`), `ehem_version()` returns "2.0.0", `encedo-hem.pc`
      says Version 2.0.0, and the package version file rejects a 1.x
      request; a MinGW cross build still names `libencedo-hem.dll`.
- [ ] `tests/unit/exports_baseline_2.0.txt` holds the exported names of this
      commit; `exports_baseline_1.0.txt` is removed; `export_symbols` green;
      a scratch copy with one name added that the library lacks makes the
      gate fail with the REQ-API-012 message.
- [ ] No `implements:` / `verifies:` tag names REQ-API-008
      (`git grep -n 'REQ-API-008' -- src include tests scripts cmake
      CMakeLists.txt` shows history notes only).
- [ ] `include/ehem/ehem.h` states the 2.x promise; no "1.x" ABI wording is
      left in `include/ehem/*.h`.
- [ ] `package-lib.sh` derives the SONAME (`grep -rn 'libencedo-hem\.so\.1'
      scripts/release/` finds no assert); a local Release dry run of
      `scripts/release/package.sh` on both variants against the pinned
      prefixes (`package.sh deps linux <scratch dist>` and `package.sh
      deps-openssl linux <scratch dist> static`, docs/RELEASING.md) passes
      every assert — the -shared package smoke and its consumer gates
      resolve `libencedo-hem.so.2` from the package; `shellcheck
      scripts/release/*.sh` clean. (The DLL name: the MinGW cross build
      above; the Windows -shared package itself is proven by the release run
      at STEP-M14-300.)
- [ ] `docs/API-GUIDE.md` "Migrating from 1.x" exists with the version,
      SONAME and firmware rows; "Conventions" states the 2.x promise (or the
      evidence notes defer it to STEP-M14-270).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer).
- [ ] `implements: REQ-API-012` (ehem.h, check_exports.cmake) and
      `implements: REQ-BUILD-010` (package-lib.sh) tags; the REQ-API-012 /
      REQ-BUILD-010 criteria this step meets ticked with evidence (the frozen
      baseline and the release assets stay open for STEP-M14-300); TRACE
      regenerated.
