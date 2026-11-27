# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-27 (STEP-M14-100 DONE — key management on firmware 1.3.1. ehem_key_get returns the "
    "list-style record (ehem_key_details gains label and created; the flag-set type; descr); the list walk "
    "advances by the wire `listed` (ehem_key_page gains slots, deleted, invalid); ehem_key_list / _all take flags "
    "(every bit refused until STEP-M14-240); ehem_key_search takes ehem_key_search_params (pattern 1..128 B, "
    "offset / limit ≤ 65535; no 404 → empty remap); labels 1..64, descr ≤ 128, the EXTAID descr prefix refused "
    "client-side; import 409 on a duplicate, a 2592-byte public-key cap; the classifier knows SHA1, ECDH_RAW, "
    "HPKE and PQC (24 creatable types). Proof: ./dev ci gcc + clang 40/40 on both backends, ASan 40/40, the "
    "gates, MinGW -fsyntax-only, a mutation tree (17 + 3 tests fail on the 1.x behaviour); the virtual HEM: the "
    "keymgmt live binaries, test_ext_pair_live (get returns the pairing record's label), test_hmac_live (SHA1 key "
    "→ 404), test_sign_live and the disruptive 24-row keygen matrix green; the live suite 17 pass / 4 fail; a "
    "crossed call in test_auth_live (STEP-M14-160's prefetch leg) fixed at the merge. Status changes: "
    "REQ-KEY-001, 003, 006, 008 and REQ-AUTH-006 → verified; REQ-TEST-004 and REQ-OPS-005 → implemented (physical "
    "legs carried by STEP-M14-310); REQ-KEY-002 / 005 stay needs-reverify until STEP-M14-240. STEP-M14-220 is in "
    "doing (its own worktree). Same day, earlier: STEP-M14-160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and "
    "the decomposition (below).)"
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
