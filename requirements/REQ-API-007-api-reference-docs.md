---
id: REQ-API-007
title: API reference documentation for the public surface of each release
status: verified
priority: must
revision: 8   # 2026-12-05 (STEP-M14-300 done): implemented → verified — every criterion ticked (the every-leg example build at this step, 2026-12-02); check_docs_coverage.cmake (verifies) green on every unit leg of the v2.0.0-rc1 tag run 47450597333; examples/status.c built against the published rc1 plain package ran against the virtual HEM. Rev 7: 2026-12-02 (STEP-M14-300, record only): the last 2.0.0 criterion ticked — examples/status.c and examples/sign.c compiled and linked on all 10 ci.yml unit legs of the push run 46442880276 (the virtual-HEM run recorded 2026-11-28, the guide re-read against both sources); no meaning change, status kept. Rev 6: 2026-11-27 (STEP-M14-270 done): needs-reverify → implemented — 5 of 6 criteria ticked (f771f21: docs_coverage green with every M14 symbol indexed and no removed 1.x name outside 'Migrating from 1.x'; the Conventions rewritten; README on the 2.0 surface; the examples built in ./dev ci and ./dev ci --openssl, gcc + clang, and run on the virtual HEM — status under system trust, sign with a temporary EHEMTEST key deleted afterwards). Open: the every-ci.yml-leg build of the examples, carried by STEP-M14-300 (D27: with the CI run of the push). Rev 5: 2026-11-26 (M14): meaning change — the obligation holds at every release, not "at the 1.0 release"; 2.0.0 is the first release it binds again (the 2.0 surface: new symbols, the 2.0 conventions, the examples on the 2.0 API); the 1.0-content criteria move to History; needs-reverify until STEP-M14-270. Rev 4 = 2026-11-03 (STEP-M13-040 done): the M13 criterion ticked — examples/ compiled on all 10 ci.yml legs (run 41681675157), explained in the guide beside the encedo-hem-tool pointer, docs_coverage green, both examples run attended against the dev device; needs-reverify → verified (record only, no meaning change). Rev 3 = 2026-10-28 (M13 decomposition, §6.2 approved with the hem-tool split plan 2026-10-27): meaning change — "hem-tool remains the runnable examples" becomes `examples/` (two programs compiled in CI) plus a pointer to encedo-hem-tool; needs-reverify until STEP-M13-040 ticks the new criterion. Rev 2 = format decided (user decision 2026-08-06)
source: user decision 2026-08-06 (M9 scope reshape, ARCHITECTURE.md §11 "API reference docs"); rev 2 = format decided (user decision 2026-08-06): headers stay the per-symbol reference + hand-written docs/ guide + scripted completeness gate; rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): the reference covers the surface of each release — for 2.0.0 the new and changed symbols, the 2.0 conventions and the examples (ARCHITECTURE.md §11 M14 phase 5 "API-GUIDE, README"; the M14 cross-cutting study 2026-11-26, REQ-API-007 review: "generalise it to each release or to the 2.0 surface")
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# API reference documentation for the public surface of each release

The SDK SHALL ship, with every release, API reference documentation
covering every public symbol (functions, structs, enums, macros) declared
in that release's `include/ehem/*.h`.

- **Format (DECIDED — user decision 2026-08-06, rev 2): headers are
  the per-symbol reference** + a hand-written `docs/` guide: an
  overview (conventions, error model, auth modes, memory/ownership
  rules), a per-header module index (symbol → one line), and worked
  examples — no duplication of per-symbol contracts, which stay in the
  headers. (Rejected: a Doxygen retrofit — churn across every public
  header right before the ABI freeze plus a new toolchain dependency;
  a fully hand-written per-symbol reference — duplicates the headers
  and drifts.)
- Whatever the shape, a completeness check is part of the deliverable:
  every `EHEM_API` symbol and public type is reachable from the docs
  (script-checkable, in the spirit of the export/header gates).
- The README points at the reference; `examples/` holds the runnable
  examples — `status.c` (status under system trust, error detail) and
  `sign.c` (passphrase login, key lookup, a signature), compiled in CI
  (`EHEM_BUILD_EXAMPLES`) and explained in the guide — with a pointer to
  [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool), the
  full-featured client. *(Until the SDK's 1.2.1 hem-tool, then in this
  repository, was the runnable example — ARCHITECTURE §8 "living
  documentation"; rev 3.)*
- *(Rev 5, 2026-11-26:)* the guide describes the release it ships with:
  for 2.0.0 that is the 1.3.x API (firmware 1.3.x only), the 2.0 error
  model and device status table (REQ-API-003, REQ-API-013), the request
  pre-checks (REQ-NET-007), scope sets and `ehem_auth_prefetch`, the
  secret-buffer rule (REQ-API-014) and the 2.x ABI promise with the
  "Migrating from 1.x" section (REQ-API-012 owns its content).

**Rationale:** 1.0 means third parties (first among them
encedo-pkcs11) build against this SDK without reading its source; the
contract must be findable without grepping headers. The user named API
reference docs a 1.0 deliverable (2026-08-06).

**Revision 5 (2026-11-26, M14 — firmware 1.3.1):** the statement said "at
the 1.0 release", which 2.0.0 no longer meets by itself: M14 adds and
changes dozens of public symbols (new bindings such as `ehem_kdf`,
`ehem_hpke_seal`, `ehem_system_check_firmware`, `ehem_auth_prefetch`;
changed signatures and structs listed by REQ-API-012), and the 1.x
guide's conventions (error model, status mapping, 1.2.2 limits) stop being
true. The obligation is now per release; the `docs_coverage` gate keeps
proving the symbol half on every build, and the content criteria below
are re-proven for 2.0.0 (STEP-M14-270).

**Acceptance criteria:**
- [x] Format decided by the user and recorded here (rev 2,
      2026-08-06): headers-as-reference + docs/ guide + scripted
      completeness gate.
- [x] Every `EHEM_API` function and every public struct/enum/macro in
      `include/ehem/*.h` is indexed in docs/API-GUIDE.md; the
      completeness check (tests/unit/check_docs_coverage.cmake, CTest
      `docs_coverage`, runs in `./dev test`/`./dev ci`) passes and
      fails on a missing symbol (negative-tested: empty docs → exit 1,
      2026-08-06).
- [x] 2.0.0 (STEP-M14-270): `docs_coverage` green on the release-candidate
      tree — every symbol added or changed in M14 indexed, no removed one
      left in the index (grep of the 1.x names REQ-API-012 lists).
      — 2026-11-28 (STEP-M14-270, on the tree after every M14 code step; the
      RC gate STEP-M14-300 re-runs it on the candidate): `docs_coverage`
      Passed on `./dev ci` gcc / clang and `./dev ci --openssl` gcc / clang
      (51 / 51 unit tests each leg) and `./dev test asan`; the 116 names the
      header diff v1.2.1 → tree lists as added (functions, macros, structs,
      enums, enum values) are all in the guide's "Module index" (scratchpad
      step-m14-270/new_in_index.out); the REQ-API-012 removed names
      (`devid`, `sig_der`, `has_iv`, `has_tag`, `sig_max_len`, `csr_pem`,
      `EHEM_CIPHER_IV_LEN`, `EHEM_CIPHER_HKDF_CTX_MAX`, the three
      `EHEM_CIPHER_ALG_AES*_ECB`, `map_406_not_found`): 0 lines outside
      "Migrating from 1.x" (removed_names.py; the `ehem_system_config` index
      row that named `devid` reworded).
- [x] 2.0.0: docs/API-GUIDE.md "Conventions" rewritten for 2.0 — the
      error model with `EHEM_ERR_STATE` / `EHEM_ERR_VERIFY_FAILED` and the
      "HTTP mapping" table (REQ-API-013), the request pre-checks
      (REQ-NET-007), the scope model with scope sets, the any-token rule
      and `ehem_auth_prefetch`, the secret-buffer rule (REQ-API-014), TLS
      trust modes, the automatic recoveries as 1.3.1 behaves, and the 2.x
      ABI promise; the guide's title no longer says 1.2; its worked
      examples follow the 2.0 signatures (the 1.x sign / verify snippet's
      argument order and its `sig->len` — the field is `sig_len` — are
      fixed with the new `flags` argument).
      — 2026-11-28 (STEP-M14-270): the title reads "(2.0)"; the intro names
      firmware 1.3.x and the three companion documents (COVERAGE against the
      OAS, KNOWN-ISSUES current / history, the difference log); "Error model"
      (the two 2.0 values, the device table of REQ-API-013, the cloud rule,
      the binding remaps, the verify contract, the request pre-checks of
      REQ-NET-007, the ML-DSA lock), "Memory and ownership" (REQ-API-014),
      "Options and the ABI" (the 2.x promise, REQ-API-012; the review fix
      of 2026-11-28 added `ehem_hpke_params` to its two lists of the
      `abi_size` input structs, as in ehem.h), "Authentication"
      and "Scopes" (exact match, scope sets, `ehem_auth_prefetch`, the
      any-token rule, the grammar), "TLS trust" (+ TLS 1.3 only),
      "Automatic recoveries" (the newcrt-aware certificate recovery of
      REQ-NET-005; the RTC text re-worded to the 1.2.2 measurement and the
      1.3.x login clock rule) and "Firmware compatibility" (now opening
      with "Supported firmware") re-read against the headers — written by
      the code steps, completed here; both worked examples (the
      getting-started program with `ehem_system_check_firmware` and the
      `flags` / `sig_len` sign / verify snippet) compiled from the guide's
      text in a scratch file with gcc and clang `-std=c99 -Wall -Wextra
      -Wpedantic -Werror` and MinGW `-fsyntax-only` (scratchpad
      step-m14-270/guide_examples.c).
- [x] 2.0.0: README updated to the 2.0 surface — Status, firmware 1.3.x
      only (1.2.2 devices stay on SDK ≤ 1.2.1), the docs section with the
      migration pointer, the virtual HEM / physical device note.
      — 2026-11-28 (STEP-M14-270): the Status block (2.0.0 in development,
      no rc yet — STEP-M14-300 / -320 set the rc and release lines; the ABI
      break and SONAME 2; the new APIs; COVERAGE against the OAS 1.3.1, 56 of
      89 paths bound; the virtual HEM during development, the physical
      validation before the release; the earlier releases in one
      paragraph), a new "Supported firmware" section (2.x → 1.3.x, 1.0.0 …
      1.2.1 → 1.2.2, the upgrade warning) with the "Migrating from 1.x"
      pointer, the Documentation list (the 2.0 guide, COVERAGE against the
      OAS, KNOWN-ISSUES current / history, the difference log), the test
      labels (a 1.3.x target; the disruptive reasons of 1.3.x), the
      `hem.env` virtual / physical selection with placeholders, the
      examples line, `find_package(encedo-hem 2 …)` and the Layout.
- [x] 2.0.0: `examples/status.c` and `examples/sign.c` build against the
      2.0 API on every ci.yml leg (`EHEM_BUILD_EXAMPLES`) and run on the
      virtual HEM — `status` under system trust, `sign` with a temporary
      `EHEMTEST` key deleted afterwards (re-prove on fw 1.3.1, virtual
      HEM); the guide's "Examples and hem-tool" matches them.
      — 2026-11-28 (STEP-M14-270), partly: `examples/sign.c` gains the 2.x
      connect step (`ehem_system_check_firmware` before the login; its header
      comment and the guide's / README's example text say so). Both build in
      `./dev ci` gcc / clang and `./dev ci --openssl` gcc / clang
      (`ehem-example-status`, `ehem-example-sign`, linked to
      `libencedo-hem.so.2`) and pass MinGW `-fsyntax-only`. Run on the
      hosted virtual HEM (`v1.3.1-sim`, the VIRTUAL_* values of hem.env
      mapped in a subshell, the physical device's variables unset, under the
      session's hem.lock, 01:44:21-01:44:36Z): `status <url>` under system
      trust (default options) exit 0 with the device's fields (fls_state 0,
      the two storage entries); a temporary `EHEMTEST-270-sign` ED25519 key
      (scratch public-API helper) → `sign EHEMTEST-270-sign "hello from
      STEP-M14-270"` exit 0, type `ATT,PKEY,ExDSA,ED25519`, alg `Ed25519`, a
      64-byte signature; `sign` with an unknown label → exit 1 "no key
      labelled …" as documented; the key deleted; a read-only list before and
      after: 0 `EHEMTEST` keys (scratchpad step-m14-270/live_examples.log).
      Open: the every-ci.yml-leg build proof — with the CI run of the push
      (D27), at the latest STEP-M14-300.
      — 2026-12-02 (STEP-M14-300): no ci.yml leg sets `EHEM_BUILD_EXAMPLES`
      (the six Linux and four Windows matrix legs pass only
      `EHEM_BUILD_STATIC` / `EHEM_BUILD_SHARED` / `EHEM_CRYPTO_BACKEND`) and
      it defaults ON in a top-level build (CMakeLists.txt:89-94). The
      user's push run 46442880276 (development af696e0, success; HEAD
      2492a97 only moves the step file, and examples/ is unchanged since
      f771f21): every one of the 10 unit legs compiled and linked both
      programs, no compiler diagnostic names either file, the unit suite
      green — Linux gcc (job 141932359983: `[51/226] Building C object
      examples/CMakeFiles/ehem-example-status.dir/status.c.o`, `[52/226]
      … ehem-example-sign.dir/sign.c.o`, `[141/226] Linking C executable
      examples/status`, `[142/226] … examples/sign`; 54/54), clang
      (141932359886; links 139 / 140; 54/54), gcc shared-only
      (141932359757; 137 / 140; 54/54), gcc static-only (141932359709;
      117 / 119 of 203; 53/53), gcc OpenSSL (141932359845; 140 / 142;
      54/54), clang OpenSSL (141932359910; 138 / 140; 54/54), MinGW
      (141932359212: `[134/223] Linking C executable examples\status.exe`,
      `[135/223] … examples\sign.exe`; 53/53), MinGW shared-only
      (141932359448; 134 / 135; 53/53), static-only (141932359630; 112 /
      113 of 201; 52/52), OpenSSL (141932359832; 134 / 135; 53/53); the
      two `live` legs of the dispatch run 46328263578 (7676cc6) built them
      too (jobs 141551949801, 141551950086). The virtual-HEM run is the
      2026-11-28 record above (scratchpad step-m14-270/live_examples.log
      re-read: status exit 0; sign exit 0 with a 64-byte Ed25519
      signature; the temporary key deleted, 0 EHEMTEST keys after; no
      example source change after it — the step's review fixes touched
      only an ehem.h comment). The guide's "Examples and hem-tool"
      re-read against both sources: the calls it names are the ones they
      make (status: `ehem_global_init`, `ehem_options_init`,
      `ehem_system_status` / `_free`, `ehem_last_error`, `tls_expired`,
      `ehem_build_info_get`; sign: `ehem_system_check_firmware` before
      `ehem_login`, `ehem_key_list_all`, `ehem_key_type_parse`,
      `ehem_sign` with `flags` 0, `sig_len`, `ehem_signature_free`), and
      its build line's targets / output names match
      examples/CMakeLists.txt:13, :20.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] The conventions that span symbols are documented in one place
      (docs/API-GUIDE.md "Conventions"): error model +
      `ehem_last_error`, ownership/`*_free` rules, `ehem_options`
      abi_size discipline, auth modes (passphrase/mobile), scope model
      (`keymgmt:use:<kid>`), TLS trust modes, and the
      automatic-recovery behaviors — plus worked examples
      (2026-08-06).
- [x] README updated to the 1.0 surface (status, docs section,
      hem-tool auth model incl. --mobile and the default URL, stale
      M1/Argon2 text removed) and linking the reference (2026-08-06).
- [x] M13 (rev 3): `examples/status.c` and `examples/sign.c` compile on every
      ci.yml leg (`EHEM_BUILD_EXAMPLES`, default ON when top level) and are
      explained in docs/API-GUIDE.md "Examples and hem-tool" beside the pointer
      to encedo-hem-tool; `docs_coverage` stays green (STEP-M13-040).
      *(2026-11-03, 4f22e22: examples/CMakeLists.txt builds `ehem-example-status`
      and `ehem-example-sign` (public API only; the shared SDK when built, else
      the static alias); EHEM_BUILD_EXAMPLES defaults ON when CMAKE_SOURCE_DIR
      is the SDK, OFF for an add_subdirectory consumer — the subdir_consumer
      gate refuses example targets. CI run 41681675157 (push of 4f22e22):
      10/10 legs green with both examples compiled on each, MinGW included;
      docs_coverage green on every leg. The guide's "Examples and hem-tool"
      explains each example by the shape it shows and the symbols it uses, the
      build/run commands, then hem-tool's pointer; the intro names examples/
      and encedo-hem-tool instead of src/tools/hem-tool. Attended the same day
      from this host: `status` under system trust exit 0 with the device's
      fields; `sign` with a temporary EHEMTEST Ed25519 key → a 64-byte
      signature, the key deleted afterwards; the wrong-passphrase and
      unknown-label paths report as documented.)*
