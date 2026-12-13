# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-12-13 (STEP-M14-320: the user approved the §6.2 report of REQ-BUILD-012 rev 7 and the ten "
    "exceptions; the dispatch 49101753917 at the pin green (REQ-BUILD-012 rev 8); PR #11 merged to main (36f5db9); the "
    "docs checklist for 2.0.0 (README Status, KNOWN-ISSUES 'SDK 2.0.0', COVERAGE re-check). Earlier the same day: "
    "STEP-M14-320 started — the virtual HEM pinned at hem-playground c740331, its main "
    "of 2026-12-13 (the user's decision): REQ-BUILD-012 rev 7 (§6.2) needs-reverify until STEP-M14-320 is done; "
    "the job replayed locally at the pin, both policies green on all three labels. Before it the same day: "
    "STEP-M14-310 DONE — the physical validation on two PPAs rev 2.2 with firmware 1.3.1 "
    "(the DIAG image 2026-12-05, the release image 2026-12-11 / 12): the integration suite green on three crypto "
    "builds, paced and unpaced, the disruptive label, the read-only probes, no load stall, the clock about -60 ppm; "
    "the attended items (the SDK wipe and init over http://, ehem_tls_recover, the factory wipe, a delivered "
    "certificate, the expired-certificate recovery, the phone flows) skipped by the user on 2026-12-13, each open "
    "criterion recording it. 33 REQs verified at the close, REQ-SYS-013 implemented. STEP-M14-311 done the same "
    "day: ./dev test it unpaced by default, the keygen matrix in the integration label (REQ-TEST-004 rev 6, "
    "REQ-NET-006 rev 3). This regeneration (§4.3) verifies REQ-API-014, KEY-002, 005, 009, 010, 011, 012 and "
    "TEST-010 (every criterion ticked, every step done, the suites green). On 2026-12-05: STEP-M14-300 done "
    "(v2.0.0-rc1, 3d4d281). Earlier: on 2026-11-30 STEP-M14-290; on 2026-11-29 STEP-M14-287, 288, 289 and "
    "REQ-BUILD-012 rev 3 / 4; on 2026-11-28 STEP-M14-270, 230, 260, 090, 240; on 2026-11-27: STEP-M14-285, 280, "
    "070, 180, 170, 140, 200, 210, 195, 110, 190, 250, 120, 220, 100, 160, 050, 150, 060, 130, 040, 080, 030, "
    "020, 010 and the decomposition (below).)"
)

TOTALS_NOTE = (
    "M14 is open (its last step, the release gate STEP-M14-320, is listed in the scan inputs above). No REQ is "
    "approved; REQ-BUILD-012 needs-reverify (below). The implemented REQs are of three kinds: ten keep one physical or attended "
    "criterion that STEP-M14-310 closed without, because the user skipped the remaining physical tests on "
    "2026-12-13 (REQ-SYS-013, NET-005, NET-007, SYS-003, SYS-004, SYS-022, AUTH-009, AUTH-010, AUTH-011, "
    "AUTH-014 — approved by the user as the release gate's exceptions on 2026-12-13); REQ-BUILD-010 waits for the push to `main` (STEP-M14-320's); and the CI/script-proven build REQs without a `verifies:` test "
    "(BUILD-004, BUILD-006). Superseded rows: the hem-tool requirements (27 + REQ-TOOL-026), REQ-BUILD-005/009 "
    "→ REQ-BUILD-010, and from M14 REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010, whose code tags "
    "STEP-M14-020 and STEP-M14-200 retag."
)
UNIMPL_NOTE = (
    "each is a new M14 requirement; the Steps column names the step that implements it."
)
UNVERIFIED_NOTE = (
    "These are the build REQs proven by CI, `./dev` or the release workflow rather than by a `verifies:` unit "
    "test: BUILD-004 (the fresh-clone run of every `./dev` command, STEP-M14-300), BUILD-006 (the switch legs "
    "of ci.yml) and BUILD-010 (the release runs and package-lib.sh's asserts; its push to `main` is "
    "STEP-M14-320's)."
)
SUPERSEDED_NOTE = (
    "REQ-TOOL-001…025, 027, 028 → encedo-hem-tool, the same ids (hem-tool moved there at 1.2.0; text frozen "
    "here); REQ-TOOL-026 → encedo-hem-tool REQ-PKG-003; REQ-BUILD-005 and REQ-BUILD-009 → REQ-BUILD-010; "
    "REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010 (M14). Excluded from every figure above."
)
OPEN_CRITERIA = (
    "the M14 criteria still open are the ten physical / attended ones STEP-M14-310 closed without (the user "
    "skipped the remaining physical tests on 2026-12-13; each records it), REQ-BUILD-010's push to `main` "
    "and REQ-BUILD-012's v2.0.0 tag run at the pin (both the release gate STEP-M14-320's). The superseded REQs' criteria are frozen records."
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
    "REQ-BUILD-012 rev 7 (§6.2, the user's decision of 2026-12-13): the live job's hem-playground pin moved from "
    "f475f49 to c740331; the local replay at the pin is ticked, the v2.0.0 tag run at the pin is STEP-M14-320's."
)
