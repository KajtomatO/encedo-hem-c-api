# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-28 (STEP-M14-240 DONE — keymgmt extras on firmware 1.3.1: ehem_key_list / "
    "ehem_key_list_all with EHEM_KEY_LIST_PUBKEY read /api/keymgmt/list/{offset}/{limit}/pubkey and decode each "
    "entry's pubkey (NULL without the device policy pubkey_in_list; the PQC page cut walked), "
    "ehem_key_search_params gain the type / mode filters and with_pubkey (pubkey_in_search), ehem_key_create / "
    "ehem_key_derive gain record_out (+ return_pubkey) with the record or kid-only reply; ehem_key_entry grows "
    "pubkey / pubkey_len (a 2.0.0 layout change). Proof: ./dev ci gcc + clang 48/48 on both backends, ASan 48/48, "
    "the gates, MinGW -fsyntax-only, 13 mutants killed; the hosted virtual HEM (policy 0x7): the four live "
    "binaries green on both backends — the policy-on branches; a fresh local hem-playground module (policy 0x0, "
    "the lead): the full integration label 27/27 and the policy-off branches of list, search and raw ECDH (the "
    "REQ-OPS-004 403 leg carried from STEP-M14-170, now ticked). Status changes: REQ-KEY-010 / 011 / 012 → "
    "implemented; REQ-KEY-002 / 005 / 009 → implemented (re-verified on the 2.0.0 signatures). STEP-M14-090 is in "
    "doing (its own worktree). Earlier (2026-11-27): STEP-M14-285, 280, 070, 180, 170, 140, 200, 210, 195, 110, "
    "190, 250, 120, 220, 100, 160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and the decomposition (below).)"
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
