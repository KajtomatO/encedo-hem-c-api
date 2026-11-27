---
id: REQ-API-007
title: API reference documentation for the public surface of each release
status: needs-reverify
priority: must
revision: 5   # 2026-11-26 (M14): meaning change — the obligation holds at every release, not "at the 1.0 release"; 2.0.0 is the first release it binds again (the 2.0 surface: new symbols, the 2.0 conventions, the examples on the 2.0 API); the 1.0-content criteria move to History; needs-reverify until STEP-M14-270. Rev 4 = 2026-11-03 (STEP-M13-040 done): the M13 criterion ticked — examples/ compiled on all 10 ci.yml legs (run 41681675157), explained in the guide beside the encedo-hem-tool pointer, docs_coverage green, both examples run attended against the dev device; needs-reverify → verified (record only, no meaning change). Rev 3 = 2026-10-28 (M13 decomposition, §6.2 approved with the hem-tool split plan 2026-10-27): meaning change — "hem-tool remains the runnable examples" becomes `examples/` (two programs compiled in CI) plus a pointer to encedo-hem-tool; needs-reverify until STEP-M13-040 ticks the new criterion. Rev 2 = format decided (user decision 2026-08-06)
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
- [ ] 2.0.0 (STEP-M14-270): `docs_coverage` green on the release-candidate
      tree — every symbol added or changed in M14 indexed, no removed one
      left in the index (grep of the 1.x names REQ-API-012 lists).
- [ ] 2.0.0: docs/API-GUIDE.md "Conventions" rewritten for 2.0 — the
      error model with `EHEM_ERR_STATE` / `EHEM_ERR_VERIFY_FAILED` and the
      "HTTP mapping" table (REQ-API-013), the request pre-checks
      (REQ-NET-007), the scope model with scope sets, the any-token rule
      and `ehem_auth_prefetch`, the secret-buffer rule (REQ-API-014), TLS
      trust modes, the automatic recoveries as 1.3.1 behaves, and the 2.x
      ABI promise; the guide's title no longer says 1.2; its worked
      examples follow the 2.0 signatures (the 1.x sign / verify snippet's
      argument order and its `sig->len` — the field is `sig_len` — are
      fixed with the new `flags` argument).
- [ ] 2.0.0: README updated to the 2.0 surface — Status, firmware 1.3.x
      only (1.2.2 devices stay on SDK ≤ 1.2.1), the docs section with the
      migration pointer, the virtual HEM / physical device note.
- [ ] 2.0.0: `examples/status.c` and `examples/sign.c` build against the
      2.0 API on every ci.yml leg (`EHEM_BUILD_EXAMPLES`) and run on the
      virtual HEM — `status` under system trust, `sign` with a temporary
      `EHEMTEST` key deleted afterwards (re-prove on fw 1.3.1, virtual
      HEM); the guide's "Examples and hem-tool" matches them.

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
