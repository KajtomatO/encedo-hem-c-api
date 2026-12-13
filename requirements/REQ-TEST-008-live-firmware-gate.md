---
id: REQ-TEST-008
title: The live suite refuses a target whose firmware is not 1.3.x
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 3: 2026-11-27 (STEP-M14-010 done): status approved → implemented (the gate and test_live_gate.c in 181b17c); verified once the physical-validation criterion closes at STEP-M14-310. Rev 2:2026-11-27 (STEP-M14-010): record only — "the rule" bullet names the probe's context as ehem_test_ctx()'s options with the SDK's automatic check-in recovery off; that follows from "the gate's one unauthenticated, read-only version request is the only request such a run sends" and "TLS failure → exit 1" (an expired device certificate would otherwise start a check-in, whose last leg is a mutating device POST — found in review); obligations, criteria and status unchanged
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
  `ehem_system_version()` on a context with `ehem_test_ctx()`'s options,
  so the `EHEM_TEST_INSECURE` / `EHEM_TEST_CACERT` settings apply, and with
  the SDK's automatic check-in recovery off, so an expired device
  certificate is a TLS failure below, never a check-in), so it does not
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
- [x] Unit: the harness's fwv check (a pure function in
      `tests/support/integration_env.h`, exercised by a unit test) accepts
      "Encedo nGINE FW v1.3.0", "… v1.3.1", "… v1.3.1-sim", "… v1.3.2-sim",
      "… v1.3.1-DIAG-DEBUG" and refuses "… v1.2.2-DIAG", "… v1.4.0",
      "… v1.30.0", "", NULL and "garbage".
      *(2026-11-27: `ehem_test_fw_is_13x` in integration_env.h;
      `tests/unit/test_live_gate.c` green with these vectors plus "… v1.3.1-DIAG",
      "… v11.3.1", the last-token cases and non-tokens (v1.3, v1.3.1.4,
      FWv1.3.1, v01.3.1, …); unit suite 39/39 on gcc, clang, both backends and
      ASan — STEP-M14-010 evidence.)*
- [x] Live on the virtual HEM (`./dev test it --virtual`): every
      integration test passes the gate (fwv "Encedo nGINE FW
      v1.3.1-sim" logged once per binary on stderr) and runs.
      *(2026-11-27: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` — all 21
      binaries logged `[firmware-gate] target firmware "Encedo nGINE FW
      v1.3.1-sim" (1.3.x) — OK` once and ran: 8 pass, 13 fail on the
      baseline's SDK root causes, recorded in docs/FW-1.3.1-DIFFERENCES.md
      with their owning steps — STEP-M14-010 evidence.)*
- [x] Refusal, demonstrated without the physical unit: against a local
      stub serving `{"fwv":"Encedo nGINE FW v1.2.2-DIAG", …}` on
      `http://127.0.0.1:<port>`, every integration and disruptive test
      exits 1 with the message naming v1.2.2-DIAG and 1.3.x, and the stub
      sees only `GET /api/system/version` — also with
      `EHEM_TEST_REBOOT_EACH=1` (no login, no reboot); with
      `EHEM_TEST_ANY_FIRMWARE=1` the gate prints its note and sends
      nothing (scratch script and log in the step evidence).
      *(2026-11-27: a python http.server stub (`python3 -I`) — all 24
      binaries (21 integration + 3 disruptive, EHEM_ALLOW_DISRUPTIVE=1)
      exit 1 with `[firmware-gate] target firmware "Encedo nGINE FW
      v1.2.2-DIAG" is not 1.3.x — …`; the stub logged 24 × `GET
      /api/system/version` without Authorization and nothing else, with
      and without EHEM_TEST_REBOOT_EACH=1; with EHEM_TEST_ANY_FIRMWARE=1 23
      binaries printed `[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE`
      and the stub saw no version GET (only two tests' own first requests);
      the physical unit was not contacted — STEP-M14-010 evidence. Re-run
      on the final header with the same results; over TLS as well (an
      HTTPS stub, `EHEM_TEST_CACERT` = its CA): with a valid leaf, 24 ×
      exit 1 with the refusal and 24 × the version GET; with an expired
      leaf, 24 × exit 1 with `EHEM_ERR_NETWORK (… certificate has
      expired)` and the gate's hint, the stub saw 24 refused handshakes
      and no HTTP request — no `/api/system/checkin` — also with
      EHEM_TEST_REBOOT_EACH=1; a control with the recovery on sent `GET
      /api/system/checkin`.)*
- [x] A closed local port as `EHEM_TEST_URL` → exit 1 with the transport
      detail (not 77); `EHEM_TEST_URL` unset → 77 with no request, as
      before.
      *(2026-11-27: `http://127.0.0.1:<closed>` → exit 1, `[firmware-gate]
      GET /api/system/version on "…" failed: EHEM_ERR_UNREACHABLE
      (/api/system/version: Failed to connect to 127.0.0.1 port … Couldn't
      connect to server)` for an integration and a disruptive binary;
      unset → exit 77 with the skip message — STEP-M14-010 evidence.)*
- [x] tests/README.md and the header comment of `integration_env.h`
      document the gate, the rule and the override.
      *(2026-11-27: tests/README.md "Running integration tests" — the
      firmware-gate paragraph with the rule, the refusal message and
      EHEM_TEST_ANY_FIRMWARE; the header comment and the comments at
      `ehem_test_fw_is_13x` / `ehem_test_require_firmware` /
      `ehem_require_test_url` — STEP-M14-010.)*
- [x] Physical validation (STEP-M14-310): after the upgrade the physical
      device passes the gate with its own fwv (recorded).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the second physical PPA (hwv 'PPA rev 2.2', the
      official 1.3.1 release image, bootloader v2.0.2), v2.0.0-rc1 code: every
      live binary logs '[firmware-gate] target firmware "Encedo nGINE FW
      v1.3.1" (1.3.x) — OK'. That is 29/29 integration (static OpenSSL 3.5.9,
      -V) and 5/5 disruptive, and the wolfSSL and OpenSSL 3.0.13 runs are
      29/29 green. The gate exits 1 on any refusal, and EHEM_TEST_ANY_FIRMWARE
      was not set (run-rel.sh unsets all EHEM_* variables, and hem.env sets
      none). The unit the user upgraded had already passed the gate on
      2026-12-05 with 'Encedo nGINE FW v1.3.1-DIAG-DEBUG'. fwv recorded:
      'Encedo nGINE FW v1.3.1'.
