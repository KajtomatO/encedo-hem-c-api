---
id: STEP-M14-020
title: "Version line 2.0.0 before the first ABI break — project(VERSION 2.0.0), SONAME 2, a working tests/unit/exports_baseline_2.0.txt for the export gate, package-lib.sh derives the SONAME, ehem.h states the 2.x promise, the API-GUIDE migration section opened"
milestone: M14
implements: ["REQ-API-012", "REQ-BUILD-010"]
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-010"]
evidence:
  commits: ["cce194b", "842b990"]   # start; the implementation (version line, SONAME 2, export baseline 2.0, package-lib.sh SONAME, the 2.x promise); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, version line on a fresh scratch build (scratchpad step-m14-020/build-gen, gcc Debug, system wolfSSL 5.6.6): `[22/23] Linking C shared library libencedo-hem.so.2.0.0`, `[23/23] Creating library symlink libencedo-hem.so.2 libencedo-hem.so`; `readelf -d` -> `(SONAME) Library soname: [libencedo-hem.so.2]`. Installed to a scratch prefix (inst/): `encedo-hem.pc` `Version: 2.0.0`, `encedo-hem-config-version.cmake` `set(PACKAGE_VERSION \"2.0.0\")`. Probe project (vprobe/, CMAKE_PREFIX_PATH = that prefix, find_package(encedo-hem <req> CONFIG QUIET); vprobe.log): `1.2` -> encedo-hem_FOUND=0, `1.2.1 EXACT` -> 0, `1` -> 0, `2` -> 1 (version 2.0.0), `2.0.0 EXACT` -> 1; the probe binary NEEDs `libencedo-hem.so.2` and prints `ehem_version()=2.0.0`. test_version green on every leg below (ehem_version() == EHEM_VERSION_STRING = PROJECT_VERSION 2.0.0)."
    - "2026-11-27, MinGW cross build of the shared SDK (scratchpad step-m14-020/build-mingw; cmake/toolchain-mingw-w64.cmake + the MSYS2 UCRT64 curl 8.23.0-3 and wolfssl 5.9.4-1 packages from repo.msys2.org, sha256 checked against ucrt64.db, extracted to msys2-root/ as the find root; pkgconf --define-prefix; CURL_NO_CURL_CMAKE=ON so no package CMake code runs; EHEM_BUILD_STATIC=OFF, Release, no tests): configure + build clean, no warning, `[22/22] Linking C shared library libencedo-hem.dll` -> libencedo-hem.dll + libencedo-hem.dll.a + libencedo-hem.def; `objdump -p` export table `Name ... libencedo-hem.dll`, imports libcurl-4.dll, libwolfssl-46.dll, KERNEL32.dll, msvcrt.dll (the host cross-compiler is msvcrt-based). check_exports.cmake on that DLL (its .def) with the 2.0 baseline: `ABI baseline OK — all 110 2.0 baseline symbols present`, exit 0; the DLL's export list equals exports_baseline_2.0.txt line for line."
    - "2026-11-27, export gate: tests/unit/exports_baseline_2.0.txt generated from the built library with the gate's own listing (check_exports.cmake without a baseline on build-gen/libencedo-hem.so.2.0.0, the `exported:` list split and `LC_ALL=C sort`ed): 110 names = the 101 of the 1.0 list + ehem_build_info_get, ehem_device_init, ehem_ext_qr_payload, ehem_init_info_free, ehem_init_params_init, ehem_master_secret_from_mnemonic, ehem_mnemonic_free, ehem_mnemonic_generate, ehem_system_wipeout (comm against the 1.0 list: nothing removed); identical to the EHEM_API declarations of the headers (the study's xcut/exports_now.txt). Positive run with the 2.0 file: `ABI baseline OK — all 110 2.0 baseline symbols present`, exit 0. Negative: a scratch copy plus `ehem_fabricated_symbol` (baseline_negative.txt) -> exit 1, `ABI BREAK: 2.0 baseline symbol(s) missing from the shared library: ehem_fabricated_symbol ... Removing or renaming a baseline symbol within 2.x requires a MAJOR version bump (REQ-API-012). Until the 2.0.0 freeze, a deliberate M14 removal deletes the name from the working baseline and adds a row to docs/API-GUIDE.md 'Migrating from 1.x'.` (negative.log)."
    - "2026-11-27, verification matrix on the final tree: `./dev ci` — gcc 39/39, clang 39/39; `./dev ci --openssl` — gcc 39/39, clang 39/39; `./dev test asan` 39/39; the gates green on every leg — export_symbols (`-DEHEM_EXPORTS_BASELINE=.../exports_baseline_2.0.txt`, `all 110 2.0 baseline symbols present`), public_headers_dep_free, docs_coverage (re-run on all five build dirs after the last guide edit), ascii_strings, tests_backend_free, consumer_interface (`-DEHEM_VERSION=2.0.0`; consumer_cmake_shared / consumer_pc_shared NEED `libencedo-hem.so.2`, readelf), subdir_consumer (`OK (encedo-hem 2.0.0; …)`); test_version and test_context green on every leg; no compiler warning in any log (scratchpad step-m14-020/ci.log, ci_openssl.log, asan.log, consumers-verbose.log). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/ehem.c, src/context.c, tests/unit/test_context.c, tests/unit/test_version.c (cmocka.h from step010/mingw-inc) and a TU including all seven public headers. Re-run after the review fixes (comment-only ehem.h promise wording, API-GUIDE ownership/promise text, REQ evidence): `./dev ci` gcc 39/39, clang 39/39; `./dev ci --openssl` gcc 39/39, clang 39/39; `./dev test asan` 39/39; every gate above Passed on each leg, docs_coverage included; no compiler warning (scratchpad step-m14-020/fix/ci.log, ci_openssl.log, asan.log); MinGW -fsyntax-only clean again for the all-headers TU, src/ehem.c, src/keytype.c, src/context.c, tests/unit/test_keytype.c, tests/unit/test_context.c and examples/sign.c."
    - "2026-11-27, local Release dry run against the pinned prefixes (docs/RELEASING.md; deps/ stamp `wolfssl-5.7.2-shared+curl-8.10.1-static+r2` — r3 only dropped the Windows delay-load library, the Linux prefix is the same; deps-openssl/ stamp `openssl-3.5.9-static+curl-8.10.1-static+r2`; build dirs and dist in the scratchpad: package-dynamic.log, package-static.log, dist/). `package.sh deps linux <dist>`: unit suite 39/39 on the Release build (export_symbols, consumer_interface, subdir_consumer inside), the classifier (wolfSSL 5.7.2: expired -> tls_expired=1, not-yet-valid -> 0), package-lib.sh shared: `libencedo-hem.so.2.0.0:` NEEDED libwolfssl.so.42 + libc.so.6, `SONAME [libencedo-hem.so.2]`, RUNPATH `$ORIGIN` — the derived-SONAME asserts passed (file = libencedo-hem.so.2.0.0, DT_SONAME = libencedo-hem.so.<major 2>, lib/libencedo-hem.so.2 link shipped); the package-mode consumer gate OK and, under `env -u LD_LIBRARY_PATH ldd`, both consumer_cmake_shared and consumer_pc_shared resolve `libencedo-hem.so.2 => <unpacked package>/lib/libencedo-hem.so.2` and `libwolfssl.so.42 => <unpacked package>/lib/libwolfssl.so.42` (not the host's system libwolfssl.so.42); `library package smoke OK`. `package.sh deps-openssl linux <dist> static`: unit suite 38/38 (no shared library, so no export gate), classifier (OpenSSL 3.5.9) both leaves right, `archives: ./libcrypto.a ./libcurl.a ./libencedo-hem.a ./libssl.a — no wolfSSL symbol`, consumer_cmake_static + consumer_pc_static OK with the `pkg-config --static closure`, `library package smoke OK`. Both exit 0; `sha256sum -c SHA256SUMS` OK for the 4 Linux archives (labels `2.0.0+g<sha>`); the -shared listing holds lib/libencedo-hem.so.2.0.0, .so.2 -> .so.2.0.0, .so -> .so.2; both packages' encedo-hem.pc read `Version: 2.0.0` and their version files `set(PACKAGE_VERSION \"2.0.0\")`; no file under bin/. `shellcheck scripts/release/*.sh` (0.9.0) clean; `git grep -n 'so\\.1\\b' scripts` and `grep -rn 'libencedo-hem\\.so\\.1' scripts/release/` empty."
    - "2026-11-27, tags: `git grep -n 'REQ-API-008' -- src include tests scripts cmake CMakeLists.txt` -> scripts/trace/trace_cfg.py:31, :46, :58 only (the generator's history texts: REQ-API-008 → REQ-API-012); `implements: REQ-API-012` at the promise in include/ehem/ehem.h and at the SOVERSION in CMakeLists.txt (the trace's code root; include/ is not scanned); `verifies: REQ-API-006, REQ-API-012` in tests/unit/check_exports.cmake; `verifies: REQ-API-012` at test_context.c's old-abi_size case (test_options_request_pace) and abi_size-0 case (test_options_uninitialized_rejected); package-lib.sh keeps `implements: REQ-BUILD-010`. `python3 -I scripts/trace/trace_gen.py` (summary only, TRACE.md not written): no broken anchors, no orphan tags; REQ-API-012 left the 'unimplemented approved' list; no tag names REQ-API-008 any more."
  notes: "Version: CMakeLists.txt `project(VERSION 2.0.0)`; SOVERSION ${PROJECT_VERSION_MAJOR} unchanged — it yields libencedo-hem.so.2 / .so.2.0.0 — with a comment and `implements: REQ-API-012` there (the MinGW DLL keeps the name libencedo-hem.dll, D22); EHEM_VERSION_STRING, encedo-hem.pc.in and the SameMajorVersion version file needed no edit. Export gate: tests/unit/exports_baseline_2.0.txt (110 names, a WORKING list until STEP-M14-300 freezes it) replaces exports_baseline_1.0.txt, which is deleted from the working tree with plain rm — the lead stages the deletion (`git rm`) and the new file (`git add`); tests/unit/CMakeLists.txt points at the 2.0 file; check_exports.cmake's header, comment and messages name REQ-API-012 and 'the 2.0 baseline' (the working-list rule and 'names only' are stated in the header; the failure message says how a deliberate M14 removal is handled). ehem.h: 'THE 2.x ABI PROMISE (REQ-API-012; shared library SONAME libencedo-hem.so.2)' with REQ-API-012's rules (symbols, ehem_options + every abi_size/*_init input struct — ehem_init_params today, ehem_hpke_params / ehem_attest_params named by their steps when they land — rc append-only, growable library outputs — the **out structs each ehem_*_free() releases and the context-owned ehem_error, while the array element ehem_key_entry keeps its size — ehem_build_info fixed for 2.x, every other caller-allocated struct without abi_size, input or output (ehem_key_type_info, which ehem_key_type_parse() memsets whole, is named: the second caller-allocated output besides ehem_build_info), and every member-sizing public macro fixed for 2.x, L11) plus the firmware line (1.3.x only; 1.2.2 devices stay on ≤ 1.2.1, D1) and a pointer to the migration section; the other 1.x texts (context threading, ehem_error.tls_expired's REQ-API-008 note, global init, ehem_build_info) now say 2.x / REQ-API-012; the remaining '1.1' / '1.2' markers are when-added history. package-lib.sh (REQ-BUILD-010): MAJOR from the project version; on the Linux -shared branch the SONAME is read from the built library's DT_SONAME and must equal libencedo-hem.so.$MAJOR, the real file must be libencedo-hem.so.$VERSION and the SONAME link must ship; the consumer ldd check uses the derived name. docs/API-GUIDE.md: a 'Migrating from 1.x' section (between Conventions and the Module index; linked from the intro) with the first rows — version (incl. find_package / SameMajorVersion), shared library (SONAME 2, the DLL name unchanged, relink), supported firmware (1.3.x only; 1.2.2 stays on 1.2.1), ABI promise; 'Options and the ABI' in Conventions states the 2.x promise (REQ-API-012) and that ehem_init_params follows the abi_size rule; 'Memory and ownership' and 'Context and threading' say 2.x; 'Memory and ownership' scopes library allocation to the **out outputs and names both caller-allocated outputs (ehem_build_info, ehem_key_type_info). The title '(1.2)', RELEASING.md's version rule, README and ARCHITECTURE §4 stay for STEP-M14-270 as the Notes say. Difference log: no device behaviour is involved, no live run — no entry in docs/FW-1.3.1-DIFFERENCES.md. Cross-repo: encedo-hem-tool's find_package pin bump to 2.x is its own work after 2.0.0. Open for STEP-M14-300: the frozen baseline and the 2.0.0 release assets (incl. the Windows -shared package built by the release run)."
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
- [x] `project(VERSION 2.0.0)`; a fresh build produces
      `libencedo-hem.so.2.0.0` with SONAME `libencedo-hem.so.2`
      (`readelf -d`), `ehem_version()` returns "2.0.0", `encedo-hem.pc`
      says Version 2.0.0, and the package version file rejects a 1.x
      request; a MinGW cross build still names `libencedo-hem.dll`.
      *(2026-11-27: scratch build-gen — `libencedo-hem.so.2.0.0`, SONAME
      `libencedo-hem.so.2`; installed `.pc` `Version: 2.0.0`; find_package
      `1.2` / `1.2.1 EXACT` / `1` not found, `2` / `2.0.0 EXACT` found; the
      probe prints `ehem_version()=2.0.0`; the MinGW cross build against the
      MSYS2 UCRT64 curl + wolfSSL packages links `libencedo-hem.dll` (+
      `.dll.a`, `.def`), export-table name `libencedo-hem.dll`.)*
- [x] `tests/unit/exports_baseline_2.0.txt` holds the exported names of this
      commit; `exports_baseline_1.0.txt` is removed; `export_symbols` green;
      a scratch copy with one name added that the library lacks makes the
      gate fail with the REQ-API-012 message.
      *(2026-11-27: 110 names from the gate's own listing of the built
      library, equal to the headers' EHEM_API set and to the cross-built
      DLL's exports; the 1.0 file deleted in the working tree — the lead
      stages `git rm` + `git add`; export_symbols green on all four ci legs
      and in the release dry run; `ehem_fabricated_symbol` → exit 1 with the
      REQ-API-012 message.)*
- [x] No `implements:` / `verifies:` tag names REQ-API-008
      (`git grep -n 'REQ-API-008' -- src include tests scripts cmake
      CMakeLists.txt` shows history notes only).
      *(2026-11-27: only scripts/trace/trace_cfg.py:31, :46, :58 — the
      generator's supersession texts.)*
- [x] `include/ehem/ehem.h` states the 2.x promise; no "1.x" ABI wording is
      left in `include/ehem/*.h`.
      *(2026-11-27: `grep -n '1\.x' include/ehem/*.h` → only the section
      name "Migrating from 1.x" in the promise's pointer; the threading,
      tls_expired, global-init and build-info texts say 2.x / REQ-API-012.)*
- [x] `package-lib.sh` derives the SONAME (`grep -rn 'libencedo-hem\.so\.1'
      scripts/release/` finds no assert); a local Release dry run of
      `scripts/release/package.sh` on both variants against the pinned
      prefixes (`package.sh deps linux <scratch dist>` and `package.sh
      deps-openssl linux <scratch dist> static`, docs/RELEASING.md) passes
      every assert — the -shared package smoke and its consumer gates
      resolve `libencedo-hem.so.2` from the package; `shellcheck
      scripts/release/*.sh` clean. (The DLL name: the MinGW cross build
      above; the Windows -shared package itself is proven by the release run
      at STEP-M14-300.)
      *(2026-11-27: both runs exit 0 with every assert, the derived-SONAME
      checks included; both -shared consumers resolve `libencedo-hem.so.2`
      and `libwolfssl.so.42` from the unpacked package under `env -u
      LD_LIBRARY_PATH ldd`; shellcheck 0.9.0 clean; both greps empty.)*
- [x] `docs/API-GUIDE.md` "Migrating from 1.x" exists with the version,
      SONAME and firmware rows; "Conventions" states the 2.x promise (or the
      evidence notes defer it to STEP-M14-270).
      *(2026-11-27: the section with the version, shared-library (SONAME),
      firmware and ABI-promise rows; "Options and the ABI" states the 2.x
      promise — not deferred.)*
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer).
      *(2026-11-27: 39/39 on each of the five runs, every gate green, no
      compiler warning.)*
- [x] `implements: REQ-API-012` (ehem.h, check_exports.cmake) and
      `implements: REQ-BUILD-010` (package-lib.sh) tags; the REQ-API-012 /
      REQ-BUILD-010 criteria this step meets ticked with evidence (the frozen
      baseline and the release assets stay open for STEP-M14-300); TRACE
      regenerated.
      *(2026-11-27, not ticked — the TRACE regeneration is the lead's. Done
      here: `implements: REQ-API-012` in ehem.h and at the SOVERSION in
      CMakeLists.txt; check_exports.cmake carries `verifies: REQ-API-006,
      REQ-API-012` (a test file: §4.2 tags tests with verifies, as the Notes
      say), test_context.c `verifies: REQ-API-012` at the two compat cases;
      package-lib.sh keeps `implements: REQ-BUILD-010`; REQ-API-012 criteria
      1, 2, 3 and 6 and REQ-BUILD-010's rev-5 version-line criterion ticked.)*
