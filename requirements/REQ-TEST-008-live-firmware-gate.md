---
id: REQ-TEST-008
title: The live suite refuses a target whose firmware is not 1.3.x
status: approved
priority: must
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D20 — a firmware gate in ehem_require_test_url over GET /api/system/version, fwv to read "… v1.3.<n>…", otherwise exit 1 with a clear message — not a skip —, override EHEM_TEST_ANY_FIRMWARE=1; the physical 1.2.2 unit is refused by the gate until phase 8; decision D1 — the SDK targets firmware 1.3.x only); ARCHITECTURE.md §11 M14 phase 1 (baseline and harness) and phase 8 (physical validation); OAS 1.3.1 1632-1634 (system/version: no token, no scope, plain HTTP allowed, any device state), 1666 (fwv "Encedo nGINE FW v1.3.1"), 14 (APP_NAME) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:288 (fwv = the firmware footer name) and Firmware/src/main.h:74-78 (APP_VERSION "1.3.1", APP_NAME "Encedo nGINE FW v" APP_VERSION) at tag 1.3.1; the M14 docs / harness study 2026-11-26 (harness item 2; tests/support/integration_env.h:207-240); baseline run 2026-11-26 (the virtual HEM reports "Encedo nGINE FW v1.3.1-sim")
depends_on: ["REQ-TEST-002", "REQ-SYS-002"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# The live suite refuses a target whose firmware is not 1.3.x

When `EHEM_TEST_URL` is set, the live-test startup helper
`ehem_require_test_url()` SHALL read `GET /api/system/version` before any
other device request and end the test with exit status 1 and a message
naming the reported `fwv` and the required 1.3.x when that firmware
string does not carry a version 1.3.<n>, unless `EHEM_TEST_ANY_FIRMWARE=1`
is set.

- **Order inside the helper:** `EHEM_TEST_URL` unset → skip (exit 77,
  REQ-TEST-002, no request); then the firmware gate; then the optional
  per-test reboot (REQ-TEST-005). `ehem_require_disruptive()` calls the
  same helper, so the disruptive suite is gated too.
- **The rule:** the last `v<major>.<minor>.<patch>` token of `fwv`
  (optionally followed by a `-suffix`) has major 1 and minor 3 —
  "Encedo nGINE FW v1.3.1", "… v1.3.1-sim", "… v1.3.2-sim",
  "… v1.3.1-DIAG-DEBUG" pass; "… v1.2.2-DIAG", "… v1.4.0" and an
  unparseable string are refused. The gate is deliberately stricter than
  `ehem_system_check_firmware()` (REQ-SYS-015, which accepts newer
  minors): a later minor is a contract this suite has not been checked
  against. It is parsed in the harness (header-only, public API only —
  `ehem_system_version()` through `ehem_test_ctx()`, so the
  `EHEM_TEST_INSECURE` / `EHEM_TEST_CACERT` settings apply), so it does not
  wait for REQ-SYS-015.
- **A failed probe** (unreachable target, TLS failure, malformed reply)
  also ends the test with exit 1 and the rc plus `ehem_last_error()`
  message — a configured but unusable target is a failure, not a skip.
- **Override:** `EHEM_TEST_ANY_FIRMWARE=1` prints "[firmware-gate]
  disabled by EHEM_TEST_ANY_FIRMWARE" on stderr and continues without the
  probe.
- **The physical 1.2.2 unit:** a run whose `EHEM_TEST_URL` names it
  (hem.env's default) is refused by the gate until it runs 1.3.x (phase 8,
  STEP-M14-310); the gate's one unauthenticated, read-only version request
  is the only request such a run sends to it.
- encedo-hem-tool's live suites include this header from the SDK
  submodule and inherit the gate at their pin bump.

**Rationale:** from 2.0.0 the SDK speaks the 1.3.x API only (D1). Against
another firmware most live tests would fail for reasons that say nothing
about the SDK, and some would mutate keys on a device that is out of scope
(the physical 1.2.2 unit stays untouched before phase 8, D28). The
version endpoint needs no token and works in any state and over plain
HTTP (OAS 1632-1634), so the probe is cheap and harmless; release images
name themselves "Encedo nGINE FW v<version>" (Firmware/src/main.h:74-78,
api_system.c:288) with build suffixes such as `-DIAG` or the virtual
HEM's `-sim`. Exit 1 rather than a skip, so that a wrong target turns the
run red instead of green-with-skips (user decision D20).

**Acceptance criteria:**
- [ ] Unit: the harness's fwv check (a pure function in
      `tests/support/integration_env.h`, exercised by a unit test) accepts
      "Encedo nGINE FW v1.3.0", "… v1.3.1", "… v1.3.1-sim", "… v1.3.2-sim",
      "… v1.3.1-DIAG-DEBUG" and refuses "… v1.2.2-DIAG", "… v1.4.0",
      "… v1.30.0", "", NULL and "garbage".
- [ ] Live on the virtual HEM (`./dev test it --virtual`): every
      integration test passes the gate (fwv "Encedo nGINE FW
      v1.3.1-sim" logged once per binary on stderr) and runs.
- [ ] Refusal, demonstrated without the physical unit: against a local
      stub serving `{"fwv":"Encedo nGINE FW v1.2.2-DIAG", …}` on
      `http://127.0.0.1:<port>`, every integration and disruptive test
      exits 1 with the message naming v1.2.2-DIAG and 1.3.x, and the stub
      sees only `GET /api/system/version` — also with
      `EHEM_TEST_REBOOT_EACH=1` (no login, no reboot); with
      `EHEM_TEST_ANY_FIRMWARE=1` the gate prints its note and sends
      nothing (scratch script and log in the step evidence).
- [ ] A closed local port as `EHEM_TEST_URL` → exit 1 with the transport
      detail (not 77); `EHEM_TEST_URL` unset → 77 with no request, as
      before.
- [ ] tests/README.md and the header comment of `integration_env.h`
      document the gate, the rule and the override.
- [ ] Physical validation (STEP-M14-310): after the upgrade the physical
      device passes the gate with its own fwv (recorded).
