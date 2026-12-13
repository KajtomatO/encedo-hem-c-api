---
id: REQ-BUILD-010
title: Release matrix without hem-tool — the SDK library packages per OS (OpenSSL static as the plain assets, wolfSSL shared as -shared), the wolfSSL companion and source, SHA256SUMS; 8 assets
status: implemented
priority: must
revision: 8   # 2026-12-05 (STEP-M14-300, record only): the rev-5 tag-path criterion ticked — v2.0.0-rc1, release run 47450597009, pre-release 469867834 with the 8 assets, checked from the public assets (checksums, listings, version files, SONAME, the package-mode consumer gate, the status example); no meaning change, status kept (the main-push criterion is STEP-M14-320's). Rev 7: 2026-12-05 (STEP-M14-300, record only): the rev-5 release-dispatch criterion ticked — release run 47445770646, workflow_dispatch on development at dfb48a7, both platforms green, 7 archives + 2 SHA256SUMS as artifacts labelled 2.0.0+gdfb48a7; no meaning change, status kept (the tag-path and main-push criteria stay open). Rev 6: 2026-11-27 (STEP-M14-020 done): needs-reverify → implemented — the rev-5 version-line criterion ticked (842b990: SONAME libencedo-hem.so.2, the -shared and static dry runs green); the RC tag path and the final release criteria are carried by STEP-M14-300 / STEP-M14-320. Rev 5: 2026-11-26 (M14): criteria / record change for 2.0.0 — the -shared package carries `libencedo-hem.so.<major>` (`.so.2` from 2.0.0) and package-lib.sh derives the SONAME instead of naming `.so.1`; `project(VERSION 2.0.0)` lands at STEP-M14-020, before any `v2.0.0-rc<N>` tag (the tag rule fails a mismatch); the 1.2.1 patch-version paragraph becomes history; the run-specific 1.2.1 criteria (3, 5, 6) move to History with their records and new 2.0.0 criteria open; typo `encodo-hem` fixed in the asset table; needs-reverify until STEP-M14-300 (and the 2.0.0 release). Rev 4 = 2026-11-03 (1.2.1 released): criterion 6 ticked — the push to main (bed5ad2, run 41693604426: artifacts, no release) and the user's annotated v1.2.1 (run 41693666399 → release 433081161, 8 assets); implemented → verified — proven by the workflow runs end to end, no `verifies:` test by nature (record only, set by hand as REQ-BUILD-009 rev 12 was). Rev 3 = 2026-11-03 (STEP-M13-060, the M13 gate): criterion 5 ticked — `v1.2.1-rc2` (release run 41689764961 → pre-release 433053084, 8 assets, checksums re-verified in the publishing job); the first candidate `v1.2.1-rc1` failed in package-lib.sh (the examples linked against the shared SDK without -rpath-link; fixed 58da33b, package-lib.sh builds no example). Status stays implemented until criterion 6 (the release). Record only. Rev 2 = 2026-11-03 (STEP-M13-020 done): criteria 1–4 ticked (the local Release dry run on both backends; release run 41670085883 on development); approved → implemented — proven by the workflow run, no `verifies:` test by nature (as REQ-BUILD-005/009 were); the tag-path criteria 5–6 wait for STEP-M13-060 and the release. Record only, no meaning change. Rev 1 = 2026-10-28 (M13 decomposition): drafted with the hem-tool split plan of 2026-10-27 and approved with it (the plan's §6.2 table: supersedes REQ-BUILD-005 and REQ-BUILD-009, whose hem-tool halves are encedo-hem-tool's REQ-PKG-003)
source: user decisions 2026-10-27 (the hem-tool split — clean split: SDK releases carry no hem-tool from 1.2.1 on; the one-file hem-tool is released from encedo-hem-tool, built against this repository's published static package); REQ-BUILD-009 rev 12 (the library-package half of the 1.2.0 matrix — carried over unchanged: names, contents, link asserts, consumer gates); REQ-BUILD-005 rev 6 (the workflow's triggers, the annotated-tag rule and release text); ARCHITECTURE.md §1 (wolfSSL is never statically bundled into a published package), §11 M13 part B; user decision 2026-10-14 (the wolfSSL library package is shared-only); rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D1 (version 2.0.0) and D22 (the version line at STEP-M14-020, SONAME 2, package-lib.sh derives the SONAME, the Windows DLL name unchanged) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 7 (`v2.0.0-rc1` through the release workflow) and phase 8; REQ-API-012 (the 2.0 ABI baseline); the M14 cross-cutting study 2026-11-26 (item version-2-0-0-soname: CMakeLists.txt:12, :403; scripts/release/package-lib.sh:380 greps `libencedo-hem.so.1 =>`, which would fail the -shared smoke at `v2.0.0-rc1`)
depends_on: ["REQ-BUILD-001", "REQ-BUILD-002", "REQ-BUILD-006", "REQ-BUILD-007", "REQ-BUILD-008", "REQ-NET-005", "REQ-API-010", "REQ-API-012"]
supersedes: ["REQ-BUILD-005", "REQ-BUILD-009"]
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#12-risks--open-questions"]
---

# Release matrix without hem-tool

`release.yml` SHALL, on every push to `main`, on every annotated
`v<version>[-rc<N>]` tag and on dispatch, build and publish the SDK's
**library packages only** — per OS (Linux x86_64 on the `ubuntu-22.04`
glibc floor; Windows x86_64, MSYS2 UCRT64), against the pinned dependency
prefixes of REQ-BUILD-009 (OpenSSL 3.5 LTS static + libcurl; wolfSSL 5.7.2
shared + libcurl):

| Asset | Contents |
|---|---|
| `encedo-hem-<label>-<os>-x86_64.{tar.gz,zip}` | the plain package: `libencedo-hem.a` built on the OpenSSL backend, the public headers, the static OpenSSL and libcurl archives it needs, the CMake package config (`encedo-hem::encedo-hem-static`, version file = the project version), `encedo-hem.pc`, `README.txt`, `LICENSES/` — REQ-BUILD-009's static library package, unchanged |
| `encedo-hem-<label>-<os>-x86_64-shared.{tar.gz,zip}` | the wolfSSL package: `libencedo-hem.so.<major>` — `.so.2` from 2.0.0, `.so.1` up to 1.2.1 — / `libencedo-hem.dll` (+ import library; the DLL name carries no version) linked against the companion wolfSSL, headers, CMake config, `.pc`, `README.txt`, `LICENSES/` — REQ-BUILD-009's shared library package, unchanged (it needs the companion asset) |
| `wolfssl-5.7.2-<os>-x86_64.{tar.gz,zip}` | the companion shared wolfSSL (REQ-BUILD-005's asset, unchanged) |
| `wolfssl-5.7.2-stable-src.tar.gz` | the wolfSSL source (licensing; unchanged) |
| `SHA256SUMS` | one file over every archive above |

Eight assets per release; **no `hem-tool` file in any asset** — hem-tool is
released from [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool)
(`c-v<version>` tags), built against the plain package of this release.

- **Per build, before packaging:** the unit suite (`ctest -L unit`) on the
  Release build of each backend against the pinned prefixes; the link
  asserts of REQ-BUILD-009 for both library packages (the plain package's
  archives carry no wolfSSL symbol or string and no shared crypto/curl
  dependency; the `-shared` library imports the companion wolfSSL and no
  libcurl / crypto of its own); the consumer gates in package mode
  (`find_package` + `pkg-config`, shared and static, REQ-BUILD-008); the
  REQ-NET-005 classifier check driven by **`tls-probe`**
  (`tests/release/tls_probe.c`: public API only, built when
  `BUILD_TESTING`, not a CTest) — the expired leaf → `tls_expired=1`, the
  not-yet-valid leaf → `tls_expired=0` with the date text — under both
  backends.
- **Tag rule and release text** as REQ-BUILD-005: the tag must match
  `project(VERSION)` (`v<version>` or `v<version>-rc<N>`, annotated) or the
  job fails before building; `<label>` = the tag minus `v`, or
  `<version>+g<sha>` on a branch run; the release text = the annotated
  tag's message followed by the checksums; `-rc` tags publish a
  pre-release; a push to `main` or a dispatch yields the archives as
  workflow artifacts only.
- `scripts/release/package.sh <prefix> <os> dist [static]` is the SDK-only
  orchestrator (configure + build Release with tests, the unit suite, the
  classifier check, then `package-wolfssl.sh` for the dynamic flavour and
  `package-lib.sh`, `write_sums`); `package-static.sh` — the one-file
  hem-tool build — is deleted.
- Each package's `README.txt` names the SDK, OpenSSL/wolfSSL and libcurl
  versions and points at encedo-hem-tool for the command-line client.
- *(History, SDK 1.2.1:)* 1.2.1 was a **patch** version (user decision
  2026-10-28): CMake options and targets left with the tool, no change
  under `include/` — the next SDK version after 1.2.0 was 1.2.1.
- **2.0.0 (rev 5, user decisions 2026-11-26):** a **major** version —
  firmware 1.3.x only, the 2.0 ABI (REQ-API-012).
  `project(VERSION 2.0.0)` lands at STEP-M14-020, long before the first
  candidate, so `v2.0.0-rc<N>` and `v2.0.0` pass the tag rule; the shared
  library's SONAME follows the project major (`libencedo-hem.so.2`), and
  `package-lib.sh` derives the name it asserts from the project version
  (no hard-coded `.so.1`); the package version files read 2.0.0 and
  match only 2.x requests (`SameMajorVersion`). Assets, contents and
  asserts are otherwise unchanged — still eight.

**Rationale:** the user's decisions of 2026-10-27 — the tool is a separate
deliverable with its own version and repository; a clean split keeps the
SDK release to what the SDK is. The library half of the 1.2.0 matrix is
carried over verbatim so that encedo-hem-tool, which pins and downloads the
plain package, sees no change in what it consumes.

**Revision 5 (2026-11-26, M14 — SDK 2.0.0):** nothing about the release
matrix changes except what a major version changes by itself: the shared
library is `libencedo-hem.so.2` from 2.0.0 (SOVERSION follows
`PROJECT_VERSION_MAJOR`, CMakeLists.txt:403), and the one place that
spelled `.so.1` — the -shared package smoke in
`scripts/release/package-lib.sh:380` — would fail the first 2.0
candidate. The version moves at STEP-M14-020, before the first ABI break,
so every development build and every candidate already carries 2.0.0
(D22). The 1.2.1 run records stay below as history; 2.0.0 proves the
workflow again at the RC gate (STEP-M14-300) and the release.

**Acceptance criteria:**
- [x] `package-static.sh` deleted; `package.sh` builds, tests, checks and
      packages the libraries only; `grep -rn hem-tool scripts/release
      .github/workflows/release.yml` → none but the pointer texts
      (STEP-M13-020).
      *(2026-11-03, cfec1ae: package.sh orchestrates both variants — the
      prefix stamp check, a Release configure with the tests, `ctest -L
      unit`, the classifier on Linux, then package-wolfssl.sh + package-lib.sh
      shared, or package-lib.sh static, then SHA256SUMS; the grep yields 19
      lines, every one a README paragraph or a header comment pointing at
      encedo-hem-tool or naming the pre-M13 driver.)*
- [x] `tls-probe` exists and `check-expired-classifier.sh` drives it:
      expired leaf → `tls_expired=1`; not-yet-valid leaf → `tls_expired=0`
      and the date text; green locally on both backends (STEP-M13-020).
      *(2026-11-03: the dev builds (Ubuntu's libcurl 8.5.0 on OpenSSL
      3.0.13: "certificate has expired" → 1, "certificate is not yet valid"
      → 0) and the Release builds against the pinned prefixes — libcurl
      8.10.1 on wolfSSL 5.7.2: "server verification failed: certificate has
      expired." → 1, "… certificate not valid yet." → 0; libcurl 8.10.1 on
      OpenSSL 3.5.9: both leaves right as well.)*
- [x] Each package's `README.txt` names the versions and points at
      encedo-hem-tool (STEP-M13-020).
      *(2026-11-03: both packages' README.txt carry "hem-tool, the
      command-line client, is a separate download since SDK 1.2.1:
      https://github.com/KajtomatO/encedo-hem-tool/releases …" and name the
      SDK label, libcurl and OpenSSL/wolfSSL versions; the wolfSSL asset's
      README names the -shared SDK as what loads it. Checked in the local
      dry run's archives.)*
- [x] Rev 5, version line (STEP-M14-020): `project(VERSION 2.0.0)`;
      `package-lib.sh` derives the SONAME from the project version
      (`grep -rn 'libencedo-hem\.so\.1' scripts/release/` finds no assert);
      a local Release dry run of `package.sh` on both backends passes
      every assert, with the -shared
      package carrying `libencedo-hem.so.2` and its consumer gates resolving
      it; the Windows -shared package still names `libencedo-hem.dll`.
      *(2026-11-27, STEP-M14-020: `project(VERSION 2.0.0)`; package-lib.sh
      takes the major from the project version and, on the Linux -shared
      branch, reads DT_SONAME from the built library, requires
      `libencedo-hem.so.<major>` (and the file `libencedo-hem.so.<version>`
      with the SONAME link shipped) and checks the consumers against the
      derived name; the grep and `git grep -n 'so\.1\b' scripts` are
      empty; `shellcheck scripts/release/*.sh` clean. Dry run against the
      pinned prefixes (deps/, deps-openssl/): `package.sh deps linux <dist>`
      — unit 39/39, the classifier, the -shared package with
      `libencedo-hem.so.2.0.0` (SONAME `libencedo-hem.so.2`, NEEDED
      libwolfssl.so.42 + libc, RUNPATH `$ORIGIN`), consumer_cmake_shared and
      consumer_pc_shared resolving `libencedo-hem.so.2` and
      `libwolfssl.so.42` from the unpacked package under `env -u
      LD_LIBRARY_PATH ldd`; `package.sh deps-openssl linux <dist> static` —
      unit 38/38, the classifier, no wolfSSL symbol, both static consumers
      with the `pkg-config --static` closure; both exit 0, SHA256SUMS
      verified, both version files and `.pc` at 2.0.0. Windows: the MinGW
      cross build of the SDK names the DLL `libencedo-hem.dll` and
      package-lib.sh's Windows branch (unchanged) packages and asserts
      `bin/libencedo-hem.dll`; the Windows -shared package itself is first
      built by the release run at STEP-M14-300 (the criterion below).)*
- [x] Rev 5 (STEP-M14-300): a release dispatch on `development` before the
      first candidate yields the 8 assets as artifacts labelled
      `2.0.0+g<sha>` — every assert, the unit suites, the consumer gates and
      the classifier checks green on both platforms (run id).
      *(Release run 47445770646 — workflow_dispatch on `development` at
      dfb48a7 (the RC commit; its non-Markdown tree is acd7494's plus
      53ce6b1's `dev` fix), 2026-12-04 23:19–23:29Z: Linux x86_64 3:29
      (prefixes 0:43 + 1:31; package steps 0:22 and 0:24), Windows x86_64
      (MinGW UCRT64) 10:09 (prefixes 1:24 + 5:49; package steps 0:35 and
      0:41); every step green, the publishing job skipped (no tag). Both
      dynamic builds report `crypto wolfSSL 5.7.2 (dynamic), transport
      libcurl 8.10.1 (static)`, both static builds OpenSSL 3.5.9; unit
      suites 54/54 + 53/53 (Linux) and 53/53 + 52/52 (Windows), each with
      consumer_interface, test_sign / test_verify / test_crypto and, in
      the -shared builds, export_symbols Passed; the classifier `classifier
      OK` twice per Linux variant (expired recognised; not-yet-valid refused
      by TLS, not classified as expired). Artifacts release-linux-x86_64
      (29,639,997 B) and release-windows-x86_64 (6,061,470 B), downloaded
      read-only: 7 archives — encedo-hem-2.0.0+gdfb48a7-{linux-x86_64,
      linux-x86_64-shared}.tar.gz, encedo-hem-2.0.0+gdfb48a7-{windows-x86_64,
      windows-x86_64-shared}.zip, wolfssl-5.7.2-{linux-x86_64.tar.gz,
      windows-x86_64.zip}, wolfssl-5.7.2-stable-src.tar.gz — plus each
      platform's SHA256SUMS (the publishing job merges them into the 8th
      asset); `sha256sum -c SHA256SUMS --ignore-missing` OK for all 7; the
      four SDK archives hold LICENSES/, README.txt, include/, lib/ (and
      bin/libencedo-hem.dll alone in the Windows -shared zip) — no program;
      every `encedo-hem-config-version.cmake` and `encedo-hem.pc` reads
      2.0.0; the Linux -shared package holds libencedo-hem.so,
      .so.2 and .so.2.0.0 with SONAME `libencedo-hem.so.2` (readelf),
      NEEDED libwolfssl.so.42 + libc.so.6.)*
- [x] Rev 5, tag path (STEP-M14-300): the user's annotated `v2.0.0-rc1`
      publishes the pre-release with the 8 assets, the text = annotation +
      checksums, `SHA256SUMS` re-verified in the publishing job (run id,
      release id); from the public assets: checksums OK, libraries-only
      listings, version files 2.0.0, the -shared Linux package holds
      `libencedo-hem.so.2`, the consumer gate in package mode passes
      against both Linux packages.
      *(2026-12-05 — `v2.0.0-rc1`, an annotated tag on 3d4d281 (the user,
      2026-12-04 23:56Z; non-Markdown tree = dfb48a7, the dispatch's):
      release run 47450597009 — Linux x86_64 2:50, Windows x86_64 (MinGW
      UCRT64) 8:06, the publishing job 0:16 → pre-release 469867834
      (published 2026-12-05 00:04:26Z), 8 assets:
      encedo-hem-2.0.0-rc1-{linux-x86_64,linux-x86_64-shared}.tar.gz,
      encedo-hem-2.0.0-rc1-{windows-x86_64,windows-x86_64-shared}.zip,
      wolfssl-5.7.2-{linux-x86_64.tar.gz,windows-x86_64.zip},
      wolfssl-5.7.2-stable-src.tar.gz, SHA256SUMS; the text = the tag's
      one-line annotation + the 7-line checksum block. From the public
      assets on the dev host: `sha256sum -c SHA256SUMS` OK for all 7
      archives; every SDK listing holds LICENSES/, README.txt, include/,
      lib/ (and bin/libencedo-hem.dll alone in the Windows -shared zip) —
      no program; all eight version files (`encedo-hem-config-version.cmake`,
      `encedo-hem.pc`) read 2.0.0; the Linux -shared package holds
      libencedo-hem.so → .so.2 → .so.2.0.0, SONAME `libencedo-hem.so.2`,
      NEEDED libwolfssl.so.42 + libc.so.6; tests/consumer/check_consumer.cmake
      in package mode (package-lib.sh's flags, PKG_CONFIG_LIBDIR = the
      package only, no LD_LIBRARY_PATH) passed against the plain Linux
      package (consumer_cmake_static, consumer_pc_static with the
      `pkg-config --static` closure; neither links a dynamic SDK, curl or
      crypto library) and against the -shared one with the companion
      libwolfssl.so.42 beside it (both consumers resolve libencedo-hem.so.2
      and libwolfssl.so.42 from the package); examples/status.c built with
      `pkg-config --static` against the plain package (ldd: libc only) ran
      against the hosted virtual HEM, exit 0.)*
- [ ] Rev 5: push to `main` (the 2.0.0 release, after STEP-M14-310):
      artifacts, no release; then the user's `v2.0.0` → the release with 8
      assets (run ids, release id; recorded after the release, at the M14
      gate STEP-M14-320).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] A release dispatch on `development` yields the 8 assets as artifacts
      (run id); every assert, the unit suites, the consumer gates and the
      two classifier checks green on both platforms; no `hem-tool` file in
      any archive's listing (STEP-M13-020).
      *(Release run 41670085883 — workflow_dispatch on `development` at
      ef63648, 2026-11-03: Linux x86_64 3:17 (both prefixes cold, 0:38 +
      1:41; the package steps 0:13 and 0:18, each with the unit suite and
      the classifier), Windows x86_64 (MinGW UCRT64) 14:31 (prefixes 2:02 +
      8:50; package steps 0:34 and 0:36); every step green, the publishing
      job skipped (no tag); artifacts release-linux-x86_64 (29,445,226 B —
      the 4 Linux archives + SHA256SUMS; the local dry run's set is 29.6 MB)
      and release-windows-x86_64 (5,878,383 B — the 3 Windows zips +
      SHA256SUMS). The absence of any program in the packages, the link
      facts and the consumer gates are package-lib.sh's own asserts inside
      those green steps; the uploaded artifacts' file lists were not
      downloaded here (the API wants a token) — the public rc1 assets get
      the independent listing at the gate (STEP-M13-060).)*
- [x] Tag path: the user's annotated `v1.2.1-rc1` publishes the pre-release
      with the 8 assets, the text = annotation + checksums, `SHA256SUMS`
      re-verified in the publishing job (run id, release id; STEP-M13-060).
      *(2026-11-03 — the candidate that passed is `v1.2.1-rc2` (58da33b):
      release run 41689764961 — Linux x86_64 3:30 (both prefixes cold, 0:37 +
      1:37; the package steps 0:14 and 0:18 with the unit suites, both
      classifier checks and the consumer gates), Windows x86_64 (MinGW
      UCRT64) 8:22 (prefixes 1:08 + 4:57; 0:21 and 0:24), the publishing job
      0:22 with `sha256sum -c` over the assembled set → pre-release 433053084,
      8 assets: encedo-hem-1.2.1-rc2-{linux-x86_64,linux-x86_64-shared}.tar.gz,
      encedo-hem-1.2.1-rc2-{windows-x86_64,windows-x86_64-shared}.zip,
      wolfssl-5.7.2-{linux-x86_64.tar.gz,windows-x86_64.zip},
      wolfssl-5.7.2-stable-src.tar.gz, SHA256SUMS; the text = the tag's
      annotation + the checksum block (13 lines). Verified from the public
      assets on the dev host: `sha256sum -c SHA256SUMS` OK for all 7
      archives; every listing holds libraries, headers, CMake config, `.pc`,
      README.txt and LICENSES/ only — no program anywhere (the Windows -shared
      bin/ holds libencedo-hem.dll alone); the four packages' version files
      read 1.2.1 and both READMEs point at encedo-hem-tool;
      tests/consumer/check_consumer.cmake in package mode passed against the
      unpacked plain Linux package (consumer_cmake_static, consumer_pc_static
      with the full `pkg-config --static` closure) and against the -shared one
      with the companion library beside it (both consumers resolve
      libencedo-hem.so.1 and libwolfssl.so.42 from the package); examples/
      status.c built with `pkg-config --static` against the published plain
      package (no dynamic curl/ssl/crypto/encedo dependency) ran against the
      dev device under system trust, exit 0. The first candidate, `v1.2.1-rc1`
      on 557efd8 (run 41685599368), failed in the Linux job's -shared package
      step: package-lib.sh's library tree had started building examples/
      (EHEM_BUILD_EXAMPLES, STEP-M13-040) against the shared SDK without
      -rpath-link to the prefix — the dev host's system libwolfssl.so.42 had
      masked it; fixed in 58da33b (the library package builds no example);
      nothing was published under rc1 and its tag was deleted.)*
- [x] Push to `main` (the 1.2.1 release): artifacts, no release; then the
      user's `v1.2.1` → the release with 8 assets (run ids, release id;
      recorded after the release as REQ-BUILD-009 rev 12 did).
      *(2026-11-03: the merge of pull request #10, `development` → `main`
      (bed5ad2), ran CI 41693604382 (10/10) and release run 41693604426 —
      Linux 3:15, Windows 11:50, both prefixes cold — with the two artifacts
      and the publishing job skipped (no tag). The user's annotated `v1.2.1`
      on bed5ad2: CI 41693666571 (10/10) and release run 41693666399 — Linux
      3:23 (prefixes 0:37 + 1:40; package steps 0:14 and 0:17), Windows
      13:24 (1:53 + 8:11; 0:32 and 0:34), the publishing job 0:33 with the
      checksums re-verified → release 433081161, 8 assets
      (encedo-hem-1.2.1-{linux-x86_64,linux-x86_64-shared}.tar.gz,
      encedo-hem-1.2.1-{windows-x86_64,windows-x86_64-shared}.zip, the two
      wolfSSL companions, the wolfSSL source, SHA256SUMS), the release text =
      the drafted notes + the checksum block (59 lines). Smoke-checked from
      the public assets on the dev host: both Linux packages' checksums OK,
      libraries-only listings (no program), encedo-hem.pc Version 1.2.1, the
      README pointer to encedo-hem-tool. The rc2 pre-release and tag are the
      user's to delete.)*
