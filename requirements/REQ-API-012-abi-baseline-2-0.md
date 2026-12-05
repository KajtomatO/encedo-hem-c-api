---
id: REQ-API-012
title: 2.0 ABI baseline and versioning (supersedes REQ-API-008)
status: verified
priority: must
revision: 5   # 2026-12-05 (STEP-M14-300 done): implemented → verified — criterion 4 ticked (export_symbols Passed on the 8 shared-library legs of the RC push run 47445687566 and in both -shared release builds); every criterion ticked; check_exports.cmake (verifies) green in the v2.0.0-rc1 tag run 47450597333 and its release run 47450597009. Rev 4: 2026-12-05 (STEP-M14-300, record only): criterion 4 ticked — export_symbols Passed on all 8 ci.yml legs that build the shared library in the RC push's run 47445687566 (dfb48a7) and in both -shared release builds of run 47445770646; the commit recorded; no meaning change, status kept until the step closes. Rev 3: 2026-12-02 (STEP-M14-300, record only): the local RC-gate evidence (export list regenerated and equal to the baseline and the headers' EHEM_API set, the gate's wording frozen, the negative check) added to criterion 4, which stays unticked until export_symbols is green on every ci.yml leg of the RC push and the commit is recorded; the STEP-M14-300 re-check of the header diff added to criterion 5; no meaning change, status kept. Rev 2: 2026-11-27 (STEP-M14-020 done): approved → implemented — criteria 1-3 and 6 ticked (842b990); a clarification found at STEP-M14-020 is added to the growth bullet — a struct the caller indexes as an array element (ehem_key_entry) keeps its size for all of 2.x — under the 2026-11-26 approval, flagged to the user; the frozen baseline (criterion 4) and the migration notes (5) are carried by STEP-M14-270 / STEP-M14-300. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decisions D1 — the SDK targets firmware 1.3.x only, version 2.0.0, the 1.0 freeze ends and 2.0.0 re-freezes, every removal/rename listed in docs/API-GUIDE.md "Migrating from 1.x" — and D22 — the version line at STEP-M14-020 before the first ABI break, SONAME 2, package-lib.sh derives the SONAME, a working tests/unit/exports_baseline_2.0.txt frozen at the RC gate STEP-M14-300, exports_baseline_1.0.txt deleted, the Windows DLL name unchanged, ehem.h states the 2.x promise); ARCHITECTURE.md §11 M14 decisions ("The version is 2.0.0 … the 1.0 ABI freeze of REQ-API-008 ends here") and phase 7 (release candidate); ARCHITECTURE.md §4 (ABI/versioning); REQ-API-008 (the 1.0 freeze this replaces); the M14 cross-cutting study 2026-11-26 (items version-2-0-0-soname and exports-baseline-2-0: CMakeLists.txt:12, :403, :512-515, scripts/release/package-lib.sh:380, tests/unit/check_exports.cmake:129-151, include/ehem/ehem.h:45-64)
depends_on: ["REQ-API-003", "REQ-API-006"]
supersedes: "REQ-API-008"
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# 2.0 ABI baseline and versioning

Release 2.0.0 SHALL re-freeze the public ABI for the whole 2.x line: shared
library SONAME 2, the exported-symbol baseline
`tests/unit/exports_baseline_2.0.txt` enforced by the export gate from the
release-candidate gate on, and the 1.x growth disciplines carried into 2.x.

- **Version line (STEP-M14-020, before the first ABI-breaking commit of
  M14, so no build ever carries SONAME 1 with a broken ABI):**
  `project(VERSION 2.0.0)` in CMakeLists.txt; `ehem_version()` and the
  `User-Agent` read `2.0.0` (both from `EHEM_VERSION_STRING`);
  `SOVERSION ${PROJECT_VERSION_MAJOR}` yields `libencedo-hem.so.2` /
  `.so.2.0.0`; the CMake package version file keeps
  `COMPATIBILITY SameMajorVersion`, so a `find_package(encedo-hem 1.x)`
  request does not match a 2.x package; `encedo-hem.pc` carries `2.0.0`.
  The MinGW DLL keeps the name `libencedo-hem.dll` (no side-by-side install
  on Windows; the version travels with the package). Packaging derives the
  SONAME from the project major instead of naming `.so.1`
  (`scripts/release/package-lib.sh:380` today) — the release side of this
  is REQ-BUILD-010.
- **Export baseline:** STEP-M14-020 points the export gate at a *working*
  `tests/unit/exports_baseline_2.0.txt` (the tree's exports at that point)
  and deletes `tests/unit/exports_baseline_1.0.txt` (git history keeps it).
  Until the RC gate every step that removes or renames an exported symbol
  edits the working list in the same commit. The RC gate (STEP-M14-300)
  freezes the list to every symbol the 2.0.0 candidate exports; from then
  on the list only grows (additions are 2.x minors) and a missing baseline
  symbol fails the gate. The gate text names this REQ and speaks of "the
  frozen baseline" instead of "1.0-frozen".
- **The 2.x ABI promise** (stated at `ehem_version()` in `ehem.h` as the
  1.x promise was, and in docs/API-GUIDE.md "Conventions"), within 2.x:
  - exported symbols are never removed and never change signature;
    additions are minor versions;
  - `ehem_options` keeps `abi_size` as its first field, stamped by
    `ehem_options_init()`, grows append-only, zero = default for every
    scalar; every other caller-allocated input struct that carries
    `abi_size` and an `*_init()` function (`ehem_init_params`; the new
    `ehem_hpke_params` and `ehem_attest_params`) follows the same rule;
  - `ehem_rc` is append-only and never renumbered — the 1.x values keep
    their numbers in 2.0.0, which appends `EHEM_ERR_STATE` and
    `EHEM_ERR_VERIFY_FAILED` (REQ-API-003);
  - library-allocated output structs can grow in minors (callers never
    size them; each is released by its own `ehem_*_free()`) — except a
    struct the caller indexes as an array element (`ehem_key_entry` in
    `ehem_key_page.entries`, and any later one of the same shape), which
    keeps its size for the whole 2.x line; a caller-allocated output
    (`ehem_build_info`, `ehem_key_type_info`) is fixed by the bullets
    below;
  - `ehem_build_info` keeps its 1.x layout in 2.0.0 and that size for the
    whole 2.x line; a new fact takes a `reserved` slot (REQ-API-011);
  - every other caller-allocated public struct without `abi_size` (for
    example `ehem_key_create_params`, `ehem_key_import_params`, and the
    2.0 additions `ehem_derive_args`, `ehem_key_search_params`,
    `ehem_key_derive_params`, `ehem_otp_params`) keeps its size and layout
    for the whole 2.x line, and so does every public macro that sizes a
    member of a public struct; changing either is a major version.
- **Migration notes:** docs/API-GUIDE.md gains a section "Migrating from
  1.x" that lists every removal, rename, signature change and changed
  outcome between 1.2.1 and 2.0.0. At least the items decided on
  2026-11-26:
  - *removed fields:* `ehem_config_info.devid`;
    `ehem_key_type_info.sig_der`; `ehem_ciphertext.has_iv` / `has_tag`;
  - *renamed fields:* `ehem_key_type_info.sig_max_len` → `sig_len` (exact
    length per family); `ehem_attestation_info.csr_pem` → `csr_b64`
    (base64 DER);
  - *changed member shapes:* `ehem_ciphertext` iv / tag as
    `iv[EHEM_CIPHER_IV_MAX]` + `iv_len`, `tag[16]` + `tag_len`;
    `ehem_logger_key_info` nonce as `nonce[EHEM_LOGGER_NONCE_MAX]` +
    `nonce_len`;
  - *removed or replaced macros:* `EHEM_CIPHER_IV_LEN` (→
    `EHEM_CIPHER_IV_MAX`, `EHEM_CIPHER_GCM_IV_LEN`,
    `EHEM_CIPHER_CBC_IV_LEN`, `EHEM_CIPHER_CHACHA_NONCE_LEN`);
    `EHEM_CIPHER_HKDF_CTX_MAX` (64; → the shared `EHEM_HKDF_CTX_MAX` /
    `EHEM_HKDF_SALT_MAX`, 128 each, REQ-OPS-006); the three
    `EHEM_CIPHER_ALG_AES*_ECB` literals; every public limit macro whose
    value changes (for example `EHEM_CIPHER_AAD_MAX` 16 → 256);
  - *changed signatures:* `ehem_random` (kid removed), `ehem_sign`
    (`flags`), `ehem_mldsa_sign` / `ehem_mldsa_verify` (`mode`),
    `ehem_encrypt` / `ehem_decrypt` / `ehem_wrap` / `ehem_unwrap`
    (`const ehem_derive_args *`), `ehem_key_update`, `ehem_key_search` /
    `ehem_key_search_all` (params struct), `ehem_key_list` /
    `ehem_key_list_all` (`flags`), `ehem_key_create` / `ehem_key_derive` (stored record out, derive
    params struct), `ehem_logger_list` (offset, limit),
    `ehem_system_wipeout` (mode);
  - *changed outcomes without a signature change:* device 400 / 413 /
    418 → `EHEM_ERR_ARG` (was `EHEM_ERR_DEVICE`); 409 / 503 →
    `EHEM_ERR_STATE` (was `EHEM_ERR_DEVICE`); the RTC-not-set 403 of the
    login and `ext/request` / `ext/token` paths → `EHEM_ERR_DEVICE` (was
    `EHEM_ERR_SCOPE_DENIED`; REQ-API-013, REQ-AUTH-003); a key get / delete / update 406 →
    `EHEM_ERR_DEVICE` (was `EHEM_ERR_NOT_FOUND`); a search 404 →
    `EHEM_ERR_NOT_FOUND` (was an empty page); a failed verification →
    `EHEM_ERR_VERIFY_FAILED` (was `EHEM_ERR_DEVICE`); ECDSA signatures in
    and out are raw `r || s`, not DER; `ehem_checkin_info.cert_updated`
    true only for `newcrt == "OK"`; `ehem_ecdh` refuses the HKDF-* algs
    (→ `ehem_ecdh_hkdf`);
  - *platform:* firmware 1.3.x only (devices on 1.2.2 stay on SDK ≤
    1.2.1); SONAME 2; `find_package(encedo-hem 2 …)`.
  Later M14 steps that change the public surface add their items to the
  section in the same commit.

**Rationale:** 1.3.1 changes public structs, limits, encodings and
outcomes (ARCHITECTURE.md §11 M14), so the 1.0 freeze of REQ-API-008 ends
with a major version (user decision 2026-11-26, D1). The consumers —
encedo-pkcs11 and encedo-hem-tool (which pins
`find_package(encedo-hem <pin> EXACT)` and maps `EHEM_ERR_ARG` to a usage
exit code) — need the same promise again for 2.x, and a list of what
moved, because the name-only export gate (check_exports.cmake compares
names, not signatures, struct layouts or constant values) catches none of
the real 2.0 breaks: removed fields, a resized array inside a public
struct, changed limits, changed outcomes. Bumping the version at the first
breaking commit instead of at the docs step keeps every intermediate
development build honest about its ABI (study item version-2-0-0-soname,
recommendation Q8). The Windows DLL name stays because Windows consumers
ship the DLL beside their executable (Q9).

**Acceptance criteria:**
- [x] Version line (STEP-M14-020): `project(VERSION 2.0.0)`;
      `test_version` passes (`ehem_version()` equals the project version);
      the shared library builds as `libencedo-hem.so.2.0.0` with SONAME
      `libencedo-hem.so.2` (`readelf -d`); the package version file reports
      2.0.0 and a consumer asking for 1.2 does not find it; MinGW cross
      build still names `libencedo-hem.dll`.
      *(2026-11-27, STEP-M14-020: CMakeLists.txt `VERSION 2.0.0`;
      test_version green on `./dev ci` gcc/clang, `--openssl` gcc/clang and
      asan; a fresh build links `libencedo-hem.so.2.0.0`, `readelf -d` →
      `SONAME [libencedo-hem.so.2]`; the installed `encedo-hem.pc` reads
      `Version: 2.0.0` and the version file `PACKAGE_VERSION "2.0.0"`; a
      probe project's `find_package(encedo-hem 1.2)`, `1.2.1 EXACT` and `1`
      find nothing, `2` and `2.0.0 EXACT` find 2.0.0, and the probe (NEEDED
      `libencedo-hem.so.2`) prints `ehem_version()=2.0.0`; the MinGW cross
      build (cmake/toolchain-mingw-w64.cmake against the MSYS2 UCRT64 curl
      and wolfSSL packages) links `libencedo-hem.dll`, export-table name
      `libencedo-hem.dll`.)*
- [x] Export gate (STEP-M14-020): `tests/unit/exports_baseline_1.0.txt`
      deleted; the gate reads `tests/unit/exports_baseline_2.0.txt`; its
      messages name REQ-API-012; negative test recorded (a fabricated
      baseline symbol → the gate exits 1).
      *(2026-11-27, STEP-M14-020: the working list = 110 names generated
      from the built library with the gate's own listing (the 101 of 1.0 +
      the nine post-1.0 additions — seven from 1.1.0, ehem_build_info_get
      and ehem_ext_qr_payload from 1.2.0; equal to the headers' EHEM_API
      set and to the MinGW DLL's exports); tests/unit/CMakeLists.txt
      passes the 2.0 file; check_exports.cmake (`verifies: REQ-API-006,
      REQ-API-012`) prints `ABI baseline OK — all 110 2.0 baseline symbols
      present` and on a removal `ABI BREAK: 2.0 baseline symbol(s) missing
      …` naming REQ-API-012; a scratch baseline plus
      `ehem_fabricated_symbol` → exit 1 with that message.)*
- [x] `include/ehem/ehem.h` at `ehem_version()` states the 2.x promise
      above (no "1.x" promise text left in the public headers), and
      docs/API-GUIDE.md "Conventions" repeats it (STEP-M14-020; the guide
      text can land with STEP-M14-270).
      *(2026-11-27, STEP-M14-020: "THE 2.x ABI PROMISE (REQ-API-012; shared
      library SONAME libencedo-hem.so.2)" with every rule above — symbols;
      ehem_options and every abi_size + `*_init()` input struct
      (`ehem_init_params` today); ehem_rc append-only; growable
      library-allocated outputs (the `**out` structs each `ehem_*_free()`
      releases, and the context-owned ehem_error; the array element
      ehem_key_entry keeps its size); ehem_build_info fixed for 2.x; every
      other caller-allocated struct without abi_size — input, or output
      such as ehem_key_type_info, named there — and every member-sizing
      macro fixed for 2.x — plus "2.x targets HEM firmware 1.3.x only";
      `implements: REQ-API-012` there; the other 1.x texts of ehem.h say
      2.x; `grep -n '1\.x' include/ehem/*.h` → the section name "Migrating
      from 1.x" only. docs/API-GUIDE.md "Conventions" → "Options and the
      ABI" repeats the promise; "Migrating from 1.x" opened with the
      version, SONAME, firmware and promise rows.)*
- [x] RC gate (STEP-M14-300): the working list equals the exports of the
      2.0.0 candidate (every `EHEM_API` symbol in the headers, the
      `export_symbols` CTest green on every ci.yml leg) and is frozen;
      the commit is recorded.
      — 2026-12-02 (STEP-M14-300, local, on 2492a97 plus the step's
      uncommitted edits; left unticked: the ci.yml legs of the RC push and
      the commit are still to come): a scratch build (Ninja, gcc, the
      `./dev` defaults) listed with the gate's own listing
      (check_exports.cmake without a baseline, its `nm -D --defined-only`
      parse): 133 names, all `ehem_`, identical to
      tests/unit/exports_baseline_2.0.txt (diff empty; the file needed no
      change); the `EHEM_API` set of include/ehem/*.h, scripted two ways
      (the comment-stripped source text, and the preprocessor's
      `visibility("default")` declarations under EHEM_BUILDING_SHARED), is
      the same 133 (headers minus list and list minus headers both empty;
      no `EHEM_API` on a non-function); an OpenSSL shared-only scratch
      library exports the same 133. Against `v1.2.1` (its headers' 110
      `EHEM_API` names) nothing is removed and 23 names are new, each with
      a "Module index" row in docs/API-GUIDE.md. Frozen: the comment and
      messages of check_exports.cmake say "frozen 2.0 baseline" (no
      "working list" left there or in the export_symbols wiring of
      tests/unit/CMakeLists.txt); `export_symbols` Passed with `ABI
      baseline OK — all 133 frozen 2.0 baseline symbols present`
      (docs_coverage "all 320 public symbols indexed", ascii_strings and
      the whole unit label, 54/54, green in the same build). Negative
      check: the library relinked with `ehem_kdf` made local (a version
      script; 132 exports) → the gate exits 1 with "ABI BREAK: frozen 2.0
      baseline symbol(s) missing from the shared library: ehem_kdf … The
      frozen 2.0 baseline (tests/unit/exports_baseline_2.0.txt) only grows
      within 2.x: removing or renaming a baseline symbol requires a MAJOR
      version bump (REQ-API-012)."; the library's view through an `nm`
      wrapper that drops `ehem_xwing_decaps` → exit 1, the same message
      (the wrapper dropping nothing → OK). Still open: `export_symbols`
      green on every ci.yml leg of the RC push, and the commit.
      — 2026-12-05 (STEP-M14-300, CI half): the RC commit is dfb48a7
      (development; tests/unit/exports_baseline_2.0.txt unchanged since
      the local check above). Its push run, ci.yml 47445687566 (2026-12-04
      23:18–23:21Z, all ten legs green): `export_symbols` Passed on every
      leg that builds the shared library — Linux gcc, clang, gcc OpenSSL,
      clang OpenSSL, gcc shared-only (test #51 of 54) and Windows MinGW,
      MinGW OpenSSL, MinGW shared-only (#50 of 53); the two static-only
      legs build no shared library, so the gate is not registered there
      (53 and 52 tests, all green). The release dispatch 47445770646 on the
      same commit: `export_symbols` Passed in both -shared builds (Linux
      wolfSSL 5.7.2 #51 of 54, Windows #50 of 53).
- [x] Migration notes (STEP-M14-270, re-checked at STEP-M14-300):
      docs/API-GUIDE.md "Migrating from 1.x" names every exported symbol
      removed or changed in signature and every public struct member,
      macro and enum value removed, renamed or resized between the
      `v1.2.1` headers and the 2.0.0 candidate headers — checked by a
      scripted diff of the two header sets (recorded in the step
      evidence) — plus the changed outcomes listed above.
      — 2026-11-28 (STEP-M14-270, on the tree after the last code step; the
      re-run on the RC candidate is STEP-M14-300's): the header-diff script
      (scratchpad step-m14-270/header_diff.py — `git show v1.2.1:include/ehem/<h>`
      vs the working tree; EHEM_API prototypes, typedef'd structs incl. the
      split `struct ehem_key_details` form, enums with their numbers,
      `#define EHEM_*`) reads 110 → 133 functions, 38 → 51 structs, 5 → 9
      enums, 58 → 129 macros and lists 83 items that must be named: 17
      changed prototypes, 6 removed / 2 resized struct members, 41 members
      added to 1.2.1 structs, 7 layout moves and 1 member reorder
      (`ehem_version_info`: `fwk` / `fws` before the bootloader group), 3
      enum values appended, 5 removed macros and 1 changed value
      (`EHEM_CIPHER_AAD_MAX` 16 → 256); no function removed, no enum value
      removed or renumbered. Before the sweep 4 were missing from the
      section (`EHEM_CIPHER_ALG_AES192_ECB` / `_AES256_ECB` named only by
      suffix, `ehem_key_create_params.return_pubkey`'s size change, the
      `ehem_version_info` reorder) — the rows were completed; the re-run
      names 83 / 83 (missing 0). The changed outcomes (device 400 / 413 /
      418 → ARG, 409 / 503 → STATE, the RTC 403 → DEVICE, the key get /
      delete / update 406 → DEVICE, the search 404 → NOT_FOUND,
      VERIFY_FAILED, raw `r || s`, the full-length raw ECDH and its rule,
      `ehem_ecdh` refusing HKDF algs, `cert_updated`) and the platform rows
      (firmware 1.3.x only, SONAME 2, `find_package(encedo-hem 2 …)`) each
      have a row (90 rows in all). The removed 1.x names (`devid`,
      `sig_der`, `has_iv`, `has_tag`, `sig_max_len`, `csr_pem`,
      `EHEM_CIPHER_IV_LEN`, `EHEM_CIPHER_HKDF_CTX_MAX`, the three ECB
      macros, `map_406_not_found`) appear only inside the section
      (removed_names.py: 0 lines outside; the config index row that named
      `devid` reworded).
      — 2026-12-02 (STEP-M14-300, the re-check on the RC tree, 2492a97 plus
      the step's uncommitted edits): the same header_diff.py
      (byte-identical copy) re-run: 110 → 133 functions, 38 → 51 structs,
      5 → 9 enums, 58 → 129 macros; 83 / 83 must-list items named (missing
      0), output identical to STEP-M14-270's final run. Stricter: each of
      the 83 has ONE row of the section holding all its tokens (the struct
      and the member together), the 17 changed prototypes' rows read
      against the prototypes (each names the new or replaced arguments),
      and all 116 added names (23 functions, 13 structs, 4 enums, 76
      macros) have a "Module index" row; removed_names.py: 12 names, 0
      lines outside the section; no other typedef changed (only the split
      `ehem_key_details` form, which the script reads). No row was missing.
- [x] Unit: the backward-compat direction of `ehem_options` still holds in
      2.0 (an options block whose `abi_size` predates the newest field gets
      defaults; `abi_size` 0 is refused — tests/unit/test_context.c, as
      under REQ-API-008).
      *(2026-11-27, STEP-M14-020: test_options_request_pace (an `abi_size`
      of `offsetof(ehem_options, request_pace_ms)` → the 0 default) and
      test_options_uninitialized_rejected (`abi_size` 0 → EHEM_ERR_ARG),
      both tagged `verifies: REQ-API-012`, green under 2.0.0 on `./dev ci`
      gcc/clang, `--openssl` gcc/clang, asan and the Release dry run.)*
