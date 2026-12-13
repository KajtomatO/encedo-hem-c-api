---
id: REQ-SYS-015
title: Firmware compatibility check (ehem_system_check_firmware)
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-13 (record only, STEP-M14-310 closed): the physical criterion ticked by its own clause — the pre-upgrade probe not run, the post-upgrade OK and the unit test for UNSUPPORTED. Rev 3: 2026-11-27 (STEP-M14-080 done): approved → implemented — ehem_system_check_firmware with the parsed version fields — unit and virtual-HEM criteria ticked (5008dc6); the physical criterion is carried by STEP-M14-310. Rev 2: 2026-11-27 (STEP-M14-080): record only — the version GET goes through REQ-NET-005's expired-certificate recovery like every call ("exactly one" is the count without it), recorded under "Request" (status unchanged)
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D5 — explicit `ehem_rc ehem_system_check_firmware(ehem_ctx *ctx, ehem_version_info **out /* may be NULL */)`, EHEM_ERR_UNSUPPORTED with a detail naming the found and the required version when `fwv` parses below 1.3.0, 1.3.0 / 1.3.1 / 1.3.2-sim and newer accepted, EHEM_ERR_PROTOCOL when unparseable, ehem_version_info gains `int fw_major, fw_minor, fw_patch` (-1 when unparseable), no automatic probe; decision D1 — the SDK targets firmware 1.3.x only, 1.2.2 is served by the releases up to 1.2.1); ARCHITECTURE.md §11 M14 decomposition decisions ("a firmware check function, no automatic probe (`ehem_system_check_firmware`, REQ-SYS-015)"); OAS 1.3.1 1622-1650 (`GET /api/system/version`: no token, no scope, plain HTTP, any device state, no busy check 1632-1634), 10145-10147 (`fwv` = the firmware footer name, e.g. "Encedo nGINE FW v1.3.1"), 1666 and 1678 (examples) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:288 (`fwv` = `MyFooter.MyName`), Firmware/src/main.h:41 ("-DEBUG"), :69 ("-DIAG"), :74-78 (`APP_VERSION` "1.3.1" + DIAG + DEBUG suffixes, `APP_NAME` "Encedo nGINE FW v" APP_VERSION) at tag 1.3.1 — 1.2.2 used the same pattern (git show 1.2.2:Firmware/src/main.h:59-61, per the cross-cutting study); the M14 cross-cutting study 2026-11-26 (item firmware-version-check: a 2.0 SDK against a 1.2.2 device fails loudly in most bindings but silently in one — 1.2.2 ignores the unknown `hkdf_ctx`, so an ECDH-derived cipher / wrap would run without the caller's context; an automatic probe would shift every scripted fake-transport test by one request; tests/support/fake_transport.h is a FIFO); baseline run 2026-11-26 on the virtual HEM (`fwv` "Encedo nGINE FW v1.3.1-sim"; the 2026-11-15 study saw "… v1.3.2-sim"; the physical dev device reports "… v1.2.2-DIAG")
depends_on: ["REQ-SYS-002", "REQ-API-003", "REQ-API-004", "REQ-API-005"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Firmware compatibility check (ehem_system_check_firmware)

The SDK SHALL provide `ehem_system_check_firmware(ctx, out)`, which reads
`GET /api/system/version` and returns `EHEM_ERR_UNSUPPORTED`, with a
detail naming the version found and the version required, when the
firmware version parsed from `fwv` is below 1.3.0.

- **Public surface:** `EHEM_API ehem_rc ehem_system_check_firmware(ehem_ctx
  *ctx, ehem_version_info **out);` — `out` may be NULL. On `EHEM_OK` and
  a non-NULL `out`, `*out` receives the version struct of
  `ehem_system_version` (REQ-SYS-002; freed with
  `ehem_system_version_free`); on every other return `*out` is NULL
  (REQ-API-005).
- **Request:** exactly one unauthenticated `GET /api/system/version` (no
  Authorization header; no busy or FLS check on the device, plain HTTP
  allowed — OAS 1632-1634), reusing the `ehem_system_version` parse, so a
  reply without `hwv` / `fwv` is `EHEM_ERR_PROTOCOL` as there.
  *(Record, rev 2 — 2026-11-27, STEP-M14-080: the GET is an ordinary SDK
  request, so the expired-certificate recovery of REQ-NET-005 applies to
  it as to every call — with an expired device certificate and
  `ehem_options.no_auto_checkin` off, the three check-in legs and one
  retry of the GET follow; "exactly one" is the count without that
  recovery. The header and docs/API-GUIDE.md say so;
  `test_check_firmware_expired_cert_recovery` pins both sequences.)*
- **Parse and verdict** (the `fw_major` / `fw_minor` / `fw_patch` of
  REQ-SYS-002 — the last `v<major>.<minor>.<patch>` token of `fwv`,
  optionally followed by a `-<suffix>`):
  - (major, minor) ≥ (1, 3) → `EHEM_OK`: "Encedo nGINE FW v1.3.0",
    "… v1.3.1", "… v1.3.1-DIAG", "… v1.3.1-DIAG-DEBUG", "… v1.3.1-sim",
    "… v1.3.2-sim", and newer minors and majors ("… v1.4.0", "… v2.0.0");
  - below 1.3.0 → `EHEM_ERR_UNSUPPORTED`, detail for example "device
    firmware v1.2.2 is not supported by encedo-hem 2.x (requires v1.3.0
    or newer; encedo-hem 1.2.1 supports 1.2.x)" — the found version as
    parsed and the required 1.3.0 are both in it;
  - no such token (`fw_major` −1) → `EHEM_ERR_PROTOCOL`, detail quoting
    `fwv` ("cannot read a firmware version from 'garbage'").
  The check is deliberately looser than the live-suite gate of
  REQ-TEST-008 (1.3.x only): newer firmware is the caller's risk, older
  firmware is a known hazard.
- **No automatic probe** (decision D5): no other public function calls
  it or sends `GET /api/system/version` on its own — not
  `ehem_ctx_create`, not `ehem_login`, not any binding. Consumers
  (encedo-hem-tool `status` / login, an encedo-pkcs11 slot open) call it
  explicitly; an opt-in `ehem_options` flag is a possible later addition,
  not part of this requirement.
- **Pre-validation:** NULL `ctx` → `EHEM_ERR_ARG` with no network I/O.
  Transport and device failures of the version request return as
  `ehem_system_version` returns them.
- **Docs:** the header comment and docs/API-GUIDE.md state the supported
  range (1.3.0 and newer), that 1.2.x devices need encedo-hem 1.2.1, and
  why a caller should check once per session before cryptographic work.

**Rationale:** 2.0.0 drops firmware 1.2.2 (D1). Against a 1.2.2 device
most 2.0 bindings fail loudly (missing `verified`, raw `r ‖ s` refused),
but one does not: 1.2.2 ignores the unknown `hkdf_ctx` member, so an
ECDH-derived encryption or wrap would silently run without the caller's
context (cross-cutting study, inferred from the "unknown fields ignored"
rule and the 1.2.2 field name `ctx`). A cheap explicit check lets a
consumer refuse such a device up front. The user chose an explicit
function over an automatic probe (D5): the probe would add a request to
every session — and to every scripted fake-transport test, whose FIFO
order it would shift. `fwv` is the firmware footer name
"Encedo nGINE FW v" + version, with "-DIAG" / "-DEBUG" appended in those
builds (main.h:41, :69, :74-78; api_system.c:288); the virtual HEM appends
"-sim". `EHEM_ERR_UNSUPPORTED` is reused rather than a new code (D5, the
cross-cutting study's recommendation): the operation is not supported
against this device.

**Acceptance criteria:**
- [x] Unit (fake transport, tests/unit/test_system.c, STEP-M14-080):
      `fwv` "Encedo nGINE FW v1.3.0", "… v1.3.1", "… v1.3.1-DIAG",
      "… v1.3.1-DIAG-DEBUG", "… v1.3.1-sim", "… v1.3.2-sim", "… v1.4.0"
      and "… v2.0.0" → `EHEM_OK`. — 2026-11-27 (STEP-M14-080):
      `test_check_firmware_supported` (all eight; `*out` set, the detail
      empty, one unauthenticated version GET each).
- [x] Unit: "… v1.2.2-DIAG" and "… v1.2.2" → `EHEM_ERR_UNSUPPORTED`
      whose detail contains "1.2.2" and "1.3.0"; "garbage", "… v1.3" and
      "" → `EHEM_ERR_PROTOCOL` whose detail quotes the string; in every
      failure `*out` is NULL. — 2026-11-27: `test_check_firmware_too_old`
      (both, the detail "device firmware v1.2.2 is not supported by
      encedo-hem 2.x (requires v1.3.0 or newer; encedo-hem 1.2.1 supports
      1.2.x); fwv '…'", http_status 200, `*out` NULL; also v0.9.9 with
      `out` NULL), `test_check_firmware_unparseable` (the detail "…
      cannot read a firmware version from '<fwv>'", `*out` NULL),
      `test_check_firmware_failures_pass_through` (transport failure, no
      `fwv`, a 503 → `*out` NULL).
- [x] Unit: with `out` NULL the call succeeds and leaks nothing (ASan /
      LSan); with `out` non-NULL `*out` carries `fw_major` 1 /
      `fw_minor` 3 / `fw_patch` 1 for "… v1.3.1"; exactly one request is
      sent, `GET /api/system/version`, without an Authorization header;
      NULL `ctx` → `EHEM_ERR_ARG` with zero transport calls. — 2026-11-27:
      `test_check_firmware_out_and_null_out` (1 / 3 / 1 and `fwc` from the
      OAS `ppa` example; `out` NULL → OK, one GET without Authorization;
      LSan clean under `./dev test asan`),
      `test_check_firmware_failures_pass_through` (NULL ctx → ARG with
      `*out` NULL and 0 requests on the context's fake);
      `test_check_firmware_expired_cert_recovery` (an expired device
      certificate with `no_auto_checkin` set → the one GET, its
      `EHEM_ERR_NETWORK`, `*out` NULL; with the recovery on → the
      REQ-NET-005 sequence: GET, three check-in legs, the GET again on a
      fresh connection, `EHEM_OK`).
- [x] Unit: no automatic probe — the scripted request sequences of the
      existing unit suites are unchanged (no extra `/api/system/version`
      request after `ehem_ctx_create` or `ehem_login`). — 2026-11-27: every
      other unit suite passes with its FIFO scripts untouched (40/40 on
      each matrix leg); `test_no_automatic_firmware_probe` (0 requests
      after `ehem_ctx_create` and `ehem_login`, then a status call sends
      exactly its own GET); in src/ only `ehem_system_version` sends
      `/api/system/version` and only `ehem_system_check_firmware` calls it
      (grep).
- [x] include/ehem/system.h and docs/API-GUIDE.md document the function,
      the accepted range and the three outcomes (docs_coverage gate). —
      2026-11-27: the system.h comment (range 1.3.0+, 1.2.x needs
      encedo-hem 1.2.1, the three outcomes, `*out` rules, why to call it
      once per session before cryptographic work, no automatic probe);
      API-GUIDE "Firmware compatibility" section, the Getting-started
      example calling it, the index row and the "Migrating from 1.x" row;
      `EHEM_ERR_UNSUPPORTED`'s comment in ehem.h names it; docs_coverage
      Passed; `ehem_system_check_firmware` in
      tests/unit/exports_baseline_2.0.txt, export_symbols Passed.
- [x] Live on the virtual HEM (`./dev test it --virtual`):
      tests/integration/test_system_live.c calls
      `ehem_system_check_firmware` → `EHEM_OK`, `fw_major` 1 and
      `fw_minor` 3. — 2026-11-27 (STEP-M14-080, `v1.3.1-sim`, under the
      hem.lock): `test_check_firmware_live` green alone and in
      `./dev test it --virtual` (`check_firmware: OK, fwv=Encedo nGINE FW
      v1.3.1-sim (1.3.1)`; the `out` NULL call OK too).
- [x] Physical validation (STEP-M14-310, attended): before the upgrade
      the physical unit (fw "… v1.2.2-DIAG") answers
      `EHEM_ERR_UNSUPPORTED` with the detail; after the 1.3.1 upgrade
      `EHEM_OK`. If the pre-upgrade probe is not run, that is recorded
      here and the unit criterion stands for the negative path.
      — 2026-12-13 (STEP-M14-310): the pre-upgrade probe was not run:
      the user's tooling upgraded both units to 1.3.1 before any SDK
      contact, and the user skipped the remaining physical tests
      (2026-12-13). After the upgrade `ehem_system_check_firmware`
      answered `EHEM_OK` on the 1.3.1 DIAG image (2026-12-05, parsed
      1.3.1) and, in `test_check_firmware_live`, on the release image
      (2026-12-11, the deps-openssl build's verbose run:
      "check_firmware: OK, fwv=Encedo nGINE FW v1.3.1 (1.3.1)";
      test_system_live green again in the 2026-12-12 runs). As this
      criterion provides, the unit criterion stands for the
      `EHEM_ERR_UNSUPPORTED` path. Ticked.
