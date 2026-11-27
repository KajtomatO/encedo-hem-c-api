# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-27 (M14 DECOMPOSED — firmware 1.3.1, encedo-hem-c-api 2.0.0. User, 2026-11-26: \"Decompose "
    "the requirements. Follow the process, I accept all of them\"; the plan is ARCHITECTURE.md §11 M14 (user "
    "commit ebbcce8) and its decomposition record. The contract is vendored at "
    "requirements/start_point/hem-api-1.3.1/ (openapi_1.3.1.yaml, SHA-256 6c2b6b27…; cited as OAS <line>). New: "
    "26 REQs, all approved — REQ-API-012 … 014, REQ-NET-007, REQ-TEST-008 / 009, REQ-AUTH-013 / 014, REQ-KEY-010 "
    "… 012, REQ-OPS-010 … 016, REQ-SYS-015 … 022. Superseded: REQ-API-008 → REQ-API-012 (the 1.0 ABI freeze ends; "
    "2.0.0 re-freezes) and REQ-OPS-002 → REQ-OPS-010 (the IV harvest gives way to GET /api/crypto/random). §6.2 "
    "meaning changes (approved by the same statement) set 43 REQs to needs-reverify — each until the step that "
    "reworks it is done; record-only revisions kept their status (REQ-API-011, REQ-NET-003/004/006, "
    "REQ-BUILD-007, REQ-TEST-003/005, REQ-AUTH-001/008, REQ-SYS-005/006/008). Steps STEP-M14-010 … 320 created in "
    "todo/ (32; 290 is the CI-usage placeholder planned after the hem-playground experiment 280). The generator "
    "is now committed: scripts/trace/trace_gen.py + trace_cfg.py (recovered from the transcript of the session "
    "that wrote it, validated byte for byte against the 1.2.1 TRACE.md). Before: 2026-11-03 — 1.2.1 released, M13 "
    "closed.)"
)

TOTALS_NOTE = (
    "M14 is decomposed and open (STEP-M14-010 … 320 in todo/). The 26 approved REQs are the new M14 requirements, "
    "none implemented yet; the 43 in needs-reverify are the revisions of the decomposition (§6.2, approved "
    "2026-11-26); 29 stay verified. The 2 implemented are the CI/script-proven build REQs without a `verifies:` "
    "test — BUILD-002 and BUILD-006 (BUILD-004 and BUILD-010 are in needs-reverify with their M14 criteria). The "
    "32 superseded rows are the hem-tool requirements (27 + REQ-TOOL-026), REQ-BUILD-005/009 → REQ-BUILD-010, and "
    "from M14 REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010, whose code tags are retagged by "
    "STEP-M14-020 and STEP-M14-200."
)
UNIMPL_NOTE = (
    "all 26 are the new M14 requirements; each names its step in the Steps column."
)
UNVERIFIED_NOTE = (
    "Build REQs exercised by running CI or the script rather than by a `verifies:` unit test, by convention — "
    "BUILD-002 (CI, self-verifying on each run; its M14 revision for a virtual HEM in CI is planned after "
    "STEP-M14-280) and BUILD-006 (the ci.yml switch legs)."
)
SUPERSEDED_NOTE = (
    "REQ-TOOL-001…025, 027, 028 → encedo-hem-tool, the same ids (hem-tool moved there at 1.2.0; text frozen "
    "here); REQ-TOOL-026 → encedo-hem-tool REQ-PKG-003; REQ-BUILD-005 and REQ-BUILD-009 → REQ-BUILD-010; "
    "REQ-API-008 → REQ-API-012 and REQ-OPS-002 → REQ-OPS-010 (M14). Excluded from every figure above."
)
OPEN_CRITERIA = (
    "the M14 criteria — every new or rewritten criterion of the 26 approved and 43 needs-reverify REQs is open "
    "until its step; criteria marked \"physical validation (STEP-M14-310)\" wait for the physical HEM on 1.3.1. "
    "Pre-M14: the six original criteria of REQ-BUILD-004 (2026-07-16) were never ticked (records gap found at "
    "STEP-M13-010) — its M14 revision carries them with the --virtual work of STEP-M14-010; the superseded REQs' "
    "criteria are frozen records."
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
    "The 43 are the §6.2 revisions of the M14 decomposition (2026-11-26), each reworked by the step named in its "
    "Steps column."
)