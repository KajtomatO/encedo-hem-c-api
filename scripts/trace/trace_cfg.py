# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-12-05 (STEP-M14-300 DONE — the RC gate: v2.0.0-rc1, the user's annotated tag on 3d4d281, "
    "pre-release 469867834 with the 8 assets (release run 47450597009; ci.yml tag run 47450597333 with both live "
    "legs green; the public assets checked: checksums, listings, version files, SONAME libencedo-hem.so.2, the "
    "package-mode consumer gate, the status example). Before the tag: the local matrix, the MinGW, GCC 16 and "
    "clang pre-checks, the replay of the live job, the hosted virtual HEM on three crypto builds, ./dev from a "
    "fresh clone; the user's push run 47445687566, release dispatch 47445770646 and ci.yml dispatch 47449524044. "
    "The 2.0 export baseline frozen (133). Fixed at the gate: the wolfSSL small-order X25519 refusal, ./dev clean "
    "--all, one const-pointer read. REQ-API-002, REQ-NET-003, REQ-SYS-005 (test_reboot_live), REQ-API-012 and "
    "REQ-API-007 verified; open: the physical and attended criteria (STEP-M14-310; REQ-SYS-013 needs-reverify) "
    "and the main push and playground pin (STEP-M14-320). On 2026-11-30: STEP-M14-290 done (the virtual HEM in "
    "CI). Earlier: on 2026-11-29 STEP-M14-287, 288, 289 and REQ-BUILD-012 rev 3 / 4; on 2026-11-28 STEP-M14-270, "
    "230, 260, 090, 240; on 2026-11-27: STEP-M14-285, 280, 070, 180, 170, 140, 200, 210, 195, 110, 190, 250, 120, "
    "220, 100, 160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and the decomposition (below).)"
)

TOTALS_NOTE = (
    "M14 is open (its steps are listed in the scan inputs above). No REQ is approved: every new M14 requirement's "
    "step is done. The one needs-reverify REQ, REQ-SYS-013, is a §6.2 revision of the M14 decomposition "
    "(2026-11-26) that STEP-M14-310 reworks. Implemented REQs either wait for a criterion a later step carries "
    "(each listed in that step's implements: STEP-M14-310's physical and attended criteria, STEP-M14-320's push "
    "to `main` and playground pin), or have every criterion ticked (the transition candidates), or are the "
    "CI/script-proven build REQs without a `verifies:` test (BUILD-004, BUILD-006). Superseded rows: the hem-tool "
    "requirements (27 + REQ-TOOL-026), REQ-BUILD-005/009 → REQ-BUILD-010, and from M14 REQ-API-008 → "
    "REQ-API-012 and REQ-OPS-002 → REQ-OPS-010, whose code tags STEP-M14-020 and STEP-M14-200 retag."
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
    "the M14 criteria still open are STEP-M14-310's — those marked \"physical validation (STEP-M14-310)\" and "
    "the attended ones, waiting for the physical HEM on 1.3.1, and REQ-SYS-013's rev-2 unit and docs criteria "
    "(that step implements the REQ) — and REQ-BUILD-010's push to `main` (the release gate STEP-M14-320). "
    "The superseded REQs' criteria are frozen records."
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
    "It is a §6.2 revision of the M14 decomposition (2026-11-26), reworked by STEP-M14-310 (its Steps column)."
)
