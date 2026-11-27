# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-27 (STEP-M14-195 DONE — an inserted chore fixing a 1.x defect found in the STEP-M14-110 "
    "review: ehem_key_delete, ehem_system_reboot, ehem_system_shutdown and the storage lock / unlock calls read "
    "EHEM_ERR_PROTOCOL with http_status 200 as success, so a login whose token POST answered 200 without a token "
    "returned EHEM_OK and the operation was never sent. All four now read the route's own reply status "
    "(ehem_proto_request_any_2xx): a 2xx from the route, with or without a body, is success; reboot / shutdown "
    "drop the token cache only then. Proof: ./dev ci gcc + clang 44/44 on both backends, ASan 44/44, the gates, "
    "MinGW -fsyntax-only, nine mutants killed (the 1.x sources fail the new cases); the virtual HEM: "
    "test_keymgmt_mutate_live 4/4 and test_hmac_live 5/5 (cleanup through the new delete path). No status change; "
    "REQ-SYS-008 rev bump (its success bullet, record only) and REQ-SYS-005 criterion 1 ticked (a records gap "
    "since M7; criteria 2 and 3 carried by STEP-M14-300). STEP-M14-210 is in doing (its own worktree). Same day, "
    "earlier: STEP-M14-110, 190, 250, 120, 220, 100, 160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and the "
    "decomposition (below).)"
)

TOTALS_NOTE = (
    "M14 is open (its steps are listed in the scan inputs above). Approved REQs are new M14 requirements whose "
    "step is not done yet; needs-reverify REQs are the §6.2 revisions of the M14 decomposition (2026-11-26), each "
    "until the step that reworks it is done; implemented REQs either wait for a criterion a later step carries "
    "(each listed in that step's implements) or are the CI/script-proven build REQs without a `verifies:` test "
    "(BUILD-002, BUILD-004, BUILD-006). Superseded rows: the hem-tool requirements (27 + REQ-TOOL-026), "
    "REQ-BUILD-005/009 → REQ-BUILD-010, and from M14 REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010, "
    "whose code tags STEP-M14-020 and STEP-M14-200 retag."
)
UNIMPL_NOTE = (
    "each is a new M14 requirement; the Steps column names the step that implements it."
)
UNVERIFIED_NOTE = (
    "Besides the build REQs proven by CI or the script rather than by a `verifies:` unit test (BUILD-002, "
    "BUILD-004, BUILD-006 — BUILD-002's M14 revision for a virtual HEM in CI is planned after STEP-M14-280), the "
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
    "They are the §6.2 revisions of the M14 decomposition (2026-11-26), each reworked by the step named in its "
    "Steps column."
)
