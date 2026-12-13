---
id: REQ-TEST-009
title: Live tests assume no device identity beyond what the target reports
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 3: 2026-11-27 (STEP-M14-010 done): status approved → implemented (181b17c); the test_config_live criterion closes with STEP-M14-080, the physical one at STEP-M14-310. Rev 2:2026-11-27 (STEP-M14-010): record only — the host-name bullet's reason corrected: the virtual HEM's front end need not carry the module's configured name (on the 2026-11-26 module it does: the configured host name equals the URL host, docs/FW-1.3.1-DIFFERENCES.md); the rule (the expected name never derived from EHEM_TEST_URL), the criteria and the status unchanged
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D20 — optional EHEM_TEST_HOSTNAME, no device-identity pins: hostname, key inventory, build); ARCHITECTURE.md §11 M14 phase 1 ("the my.ence.do host name pins leave the tests"); OAS 1.3.1 42 (factory host names: PPA my.ence.do, EPA _unknown_.cloud.ence.do), 1565-1568 (status hostname depends on the Host header), 1644-1647 (bootloader fields only with a matching footer Publisher; release CIDs only on release builds), 1935-1949 (newcrt is matched to the host name by SAN DNS, or CN when there is no SAN DNS; a wildcard only as the whole left-most label), 437 and 2062-2063 (devid removed in 1.3.0) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 docs / harness study 2026-11-26 (hostname_pins A–C; in the tree: tests/integration/test_config_live.c:50-56 (devid asserted, host name pinned to my.ence.do), tests/integration/test_checkin_live.c:45, :60 (leaf CN pinned to my.ence.do), test_keymgmt_live.c:44-46 (the protected TLS pair presumed), test_logger_live.c:9-10, :73-74 (PPA presumed), test_config_live.c:113-119 (the EPA 404 attestation branch), test_system_live.c:51 (`blv` asserted), test_auth_live.c:173-178 (the "~8%-fast RTC" ordering note)); baseline run 2026-11-26 (test_config_live failed on the hostname pin — the virtual HEM reports its own host name)
depends_on: ["REQ-TEST-002", "REQ-TEST-003", "REQ-TEST-008"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Live tests assume no device identity beyond what the target reports

Integration and disruptive tests SHALL NOT assert a device identity — a
host name, a key inventory, a build variant or a firmware build string —
that the target has not itself reported in the same run, an expected host
name coming only from the optional environment variable
`EHEM_TEST_HOSTNAME`.

- **Host name:** `integration_env.h` gains `ehem_test_hostname()`
  (`EHEM_TEST_HOSTNAME`, NULL when unset or empty). When it is set, tests
  compare the device's host name with it; when it is not, they assert only
  that the reported host name is non-empty and print it. The expected
  name is never derived from `EHEM_TEST_URL`: the virtual HEM is reached
  through a playground front end whose host need not be the module's
  configured name (on the 2026-11-26 module it is the same), and a device
  can be addressed by IP. A certificate's identity is
  compared with the same rule the device applies (exact, or a wildcard as
  the whole left-most label, OAS 1938-1939) against `EHEM_TEST_HOSTNAME`
  or the host name `ehem_system_config()` returned in the same run, and
  skipped with a stderr note when neither is available.
- **Key inventory:** a test asserts nothing about keys other than its
  own `EHEMTEST` keys (REQ-TEST-003); a test that needs a key to observe
  creates one. No test assumes the TLS pair, a paired authenticator or
  any other system record exists, or that the store is otherwise empty.
- **Build variant:** PPA vs EPA, DIAG / DEBUG builds, the presence of
  bootloader fields (`blv`, `blk`, `bls`, `blc`) and release CIDs (`fwc`,
  `blc`) are read from what the device returns (`ehem_system_status`,
  `ehem_system_version`, a 404 for a build-specific route), never
  presumed; an assertion on such a field is conditional on its presence.
- **Firmware build string:** beyond the gate of REQ-TEST-008 no test pins
  the patch level or a suffix (`-sim`, `-DIAG`).
- **Device timing:** no test depends on one unit's clock offset or speed
  (for example the "~8 %-fast RTC" ordering note of test_auth_live).
- Unit-test fixtures (recorded wire shapes) and the SDK's documented
  product default `https://my.ence.do` are not pins in this sense.

**Rationale:** the M14 suite runs on the virtual HEM and, at the end, on
a freshly wiped and re-initialised physical 1.3.1 device (ARCHITECTURE.md
§11 M14 phases 1 and 8); later perhaps on modules a CI job brings up. A
test that knows `my.ence.do`, a protected key or a PPA build is a test of
one unit, not of the SDK: on 2026-11-26 test_config_live failed on the
virtual HEM for exactly that reason (and on the removed `devid`). The
1.3.x device itself is variable here: `hostname` in status depends on the
`Host` header (OAS 1565-1568), bootloader fields and CIDs on the build
(OAS 1644-1647), the certificate on SAN or CN (OAS 1935-1949).

**Acceptance criteria:**
- [x] `ehem_test_hostname()` exists in `tests/support/integration_env.h`
      and is documented there and in tests/README.md.
      *(2026-11-27: `ehem_test_hostname()` (`implements: REQ-TEST-009`) in
      integration_env.h, its header comment's Environment list, and
      tests/README.md's variables table and "No device identity" paragraph
      — STEP-M14-010.)*
- [x] `grep -rn 'my\.ence\.do' tests/integration tests/disruptive` finds no
      assertion or comparison (comments that name the product default are
      allowed and listed in the step evidence).
      *(2026-11-27: one line, a comment — test_config_live.c:57 (:60 since
      STEP-M14-080's edit of the file; still the only hit), the factory
      defaults by build (OAS 42); the config and check-in pins are gone —
      STEP-M14-010 evidence.)*
- [x] test_config_live: host name compared with `EHEM_TEST_HOSTNAME` when
      set, else non-empty and printed; no `devid` assertion. Live on the
      virtual HEM once with the variable unset and once set to the
      module's configured host name.
      *(2026-11-27: the devid assert and print are gone with the member
      (REQ-SYS-004 rev 5); live on the virtual HEM `v1.3.1-sim` under the
      hem.lock — unset: `test_config_hostname` green, the host name
      non-empty and printed ("EHEM_TEST_HOSTNAME unset"); set to the
      module's configured host name (read from the device in the unset
      run, kept out of tracked files): green, "== EHEM_TEST_HOSTNAME";
      all 3 functions green both times; a control run with a wrong name
      failed the comparison — STEP-M14-080 evidence.)*
- [x] test_checkin_live: the harvested leaf's identity compared as above
      or skipped with a note; live on the virtual HEM both ways.
      *(2026-11-27: the leaf CN is compared by the device's rule
      (`ehem_test_cert_name_matches`, unit-tested in test_live_gate) with
      EHEM_TEST_HOSTNAME, else with the config's host name from the same
      run, else skipped with a stderr note; live on the virtual HEM with
      the variable unset and set to the module's configured host name —
      both pass; the check-in delivered no newcrt chain on either run, so
      there was no leaf to compare — STEP-M14-010 evidence.)*
- [x] Review of every live test file for inventory, build-variant and
      timing assumptions (test_keymgmt_live, test_logger_live,
      test_config_live's attestation branch, test_system_live's `blv`,
      test_storage_live, test_auth_live and the rest), each finding fixed
      or justified — the list in the step evidence.
      *(2026-11-27: all 24 live files reviewed — fixed: the `blv` assert
      (printed), the TLS-pair inventory pin (envelope only), the PPA
      presumption of test_logger_live's comments, test_auth_live's RTC
      ordering note; justified or left to the owning step: the EPA-404
      attestation branch (read from the device; STEP-M14-260), the 1.2.2
      behaviour pins of the crypto / keymgmt / ext tests, the disruptive
      placements — the list in STEP-M14-010's evidence notes.)*
- [x] Physical validation (STEP-M14-310): the live suite runs on the
      physical 1.3.1 device with no source edit, only environment
      variables.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): On the second physical PPA (fw 'Encedo nGINE FW
      v1.3.1'), the v2.0.0-rc1 library and live tests ran unchanged. src/,
      tests/integration and tests/disruptive equal the tag, and the only later
      include change, f70573a's system.h, is comment-only. The unit was chosen
      by environment variables only: EHEM_TEST_URL, EHEM_TEST_REPEAT=1,
      EHEM_TEST_PASSPHRASE from hem.env and EHEM_ALLOW_DISRUPTIVE=1, with
      EHEM_TEST_HOSTNAME and EHEM_TEST_KDF_ITERS unset. Results: integration
      29/29 on wolfSSL (814 s), OpenSSL 3.0.13 (742 s) and static OpenSSL
      3.5.9 (483 s; 98 cmocka cases OK, none skipped), and disruptive 5/5 (96
      s). test_config_live ran its 'EHEM_TEST_HOSTNAME unset' branch, so no
      host name was pinned.
