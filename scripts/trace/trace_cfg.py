# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-30 (STEP-M14-290 DONE — the virtual HEM in GitHub CI: a live job in ci.yml (dispatch and "
    "v* tags; Linux, gcc / wolfSSL; policy legs 0x0 and 0x7) starts a fresh hem-playground module on the runner's "
    "loopback, initialises it with an in-job passphrase (playground_init), runs the integration, disruptive and "
    "disposable labels against it at EHEM_TEST_PACE_MS '0' and EHEM_TEST_KDF_ITERS '1000', checks the ctest logs "
    "for the passphrase and uploads only them; the disposable-module guard (REQ-TEST-010) and the classic / "
    "factory wipe tests; the offline ci.yml check ci_workflow; CTest TIMEOUT 300 on every live test. Proof: the "
    "user's push run 46328045560 (live skipped, all ten unit legs green) and dispatch 46328263578 (both live legs "
    "green, 35/35 tests each, 4 min 59 s / 4 min 54 s) of 7676cc6. REQ-TEST-002, REQ-BUILD-002, REQ-TEST-007 "
    "verified; REQ-TEST-010, REQ-BUILD-012 and REQ-SYS-022 implemented (REQ-BUILD-012's rc1 criterion: "
    "STEP-M14-300; REQ-SYS-022's attended run: STEP-M14-310). On 2026-11-29: REQ-BUILD-012 rev 3 / 4 (the KDF "
    "count; 'ANY_FIRMWARE wins'), the live job unpaced, STEP-M14-287, 288 (REQ-BUILD-007 verified), 289, the §6.2 "
    "addendum (REQ-TEST-010 rev 2, REQ-BUILD-007 rev 6), STEP-M14-290 detailed. Earlier: on 2026-11-28 "
    "STEP-M14-270, 230, 260, 090, 240; on 2026-11-27: STEP-M14-285, 280, 070, 180, 170, 140, 200, 210, 195, 110, "
    "190, 250, 120, 220, 100, 160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and the decomposition (below).)"
)

TOTALS_NOTE = (
    "M14 is open (its steps are listed in the scan inputs above). Approved REQs are new M14 requirements whose "
    "step is not done yet; needs-reverify REQs are §6.2 revisions — of the M14 decomposition (2026-11-26) or of the "
    "STEP-M14-290 CI decisions (2026-11-29) — each until the step that reworks it is done; implemented REQs either wait for a criterion a later step carries "
    "(each listed in that step's implements) or are the CI/script-proven build REQs without a `verifies:` test "
    "(BUILD-004, BUILD-006; BUILD-002 is a needs-reverify revision until STEP-M14-290 adds its YAML check). Superseded rows: the hem-tool requirements (27 + REQ-TOOL-026), "
    "REQ-BUILD-005/009 → REQ-BUILD-010, and from M14 REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010, "
    "whose code tags STEP-M14-020 and STEP-M14-200 retag."
)
UNIMPL_NOTE = (
    "each is a new M14 requirement; the Steps column names the step that implements it."
)
UNVERIFIED_NOTE = (
    "Besides the build REQs proven by CI or the script rather than by a `verifies:` unit test (BUILD-004, "
    "BUILD-006; BUILD-002 is now a needs-reverify revision for the CI live job, STEP-M14-290), the "
    "implemented M14 REQs wait for criteria later steps carry: REQ-TEST-008 (physical, STEP-M14-310) and "
    "REQ-TEST-009 (STEP-M14-080, STEP-M14-310)."
)
SUPERSEDED_NOTE = (
    "REQ-TOOL-001…025, 027, 028 → encedo-hem-tool, the same ids (hem-tool moved there at 1.2.0; text frozen "
    "here); REQ-TOOL-026 → encedo-hem-tool REQ-PKG-003; REQ-BUILD-005 and REQ-BUILD-009 → REQ-BUILD-010; "
    "REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010 (M14). Excluded from every figure above."
)
OPEN_CRITERIA = (
    "the M14 criteria — every new or rewritten criterion of the approved and needs-reverify REQs is open until "
    "its step; criteria marked \"physical validation (STEP-M14-310)\" wait for the physical HEM on 1.3.1. Pre-M14: "
    "REQ-BUILD-004's original fresh-checkout criterion (2026-07-16) is carried by the RC gate STEP-M14-300; the "
    "superseded REQs' criteria are frozen records."
)
CONVENTIONS_NOTE = (
    "REQ-TEST-001/002/003/004 verified via their test files / support (the test *is* the implementation); "
    "REQ-TEST-005 realized in `dev` + `supports:` tags in `tests/support/integration_env.h`; REQ-TEST-006 in "
    "`tests/support/ext_sim.{h,c}` (`implements:` tags there) + the shim seam; REQ-API-007 and the ABI REQ "
    "(REQ-API-008 until 1.2.1, REQ-API-012 from 2.0.0) realized by the CTest gates "
    "`tests/unit/check_docs_coverage.cmake` / `check_exports.cmake` over the headers and `docs/API-GUIDE.md` "
    "(tagged `verifies:` only); REQ-TEST-007 by the absence of live init/wipe tests, the attended records and the "
    "label docs (checked at the M10 gate); REQ-API-009 likewise by the ASCII sweep of `src/` and the CTest gate "
    "`tests/unit/check_ascii_strings.c` (tagged `verifies:` only). Established conventions — not coverage gaps."
)

# Used only while a REQ is in needs-reverify.
REVERIFY_NOTE = (
    "They are §6.2 revisions — of the M14 decomposition (2026-11-26) and of the STEP-M14-290 CI decisions "
    "(2026-11-29: REQ-TEST-002, REQ-TEST-007, REQ-BUILD-002, REQ-SYS-022) — each reworked by the step named in its "
    "Steps column."
)
