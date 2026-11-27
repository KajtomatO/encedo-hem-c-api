# Hand-kept prose for scripts/trace/trace_gen.py (REQUIREMENTS-MANAGEMENT.md §4.3).
# Edited on every regeneration: STAMP always; the notes when the figures they
# quote change. Keep the hand-written counts in agreement with the computed
# Totals line the generator prints.

MILESTONE = "M14"   # the open milestone: its open steps are listed in the scan inputs

SHOW = []           # REQ ids to print with their code/test tags in the summary (debug)

STAMP = (
    "Generated: 2026-11-27 (STEP-M14-170 DONE — ECDH on firmware 1.3.1: raw Z comes back full length (P-256 32, "
    "P-384 48, P-521 66, X448 56, X25519 / secp256k1 32 B); without alg the device needs the policy "
    "raw_ecdh_enabled or a key with mode ECDH_RAW, else 403 → EHEM_ERR_SCOPE_DENIED with that hint (hashed algs "
    "ungated); HKDF-* algs are refused by ehem_ecdh (no I/O) and go through the new ehem_ecdh_hkdf(ctx, kid, "
    "ext_kid | pubkey, alg, items[1..8], &out) — hkdf_args, outputs in item order, zeroized by "
    "ehem_hkdf_outputs_free; peer errors through the device table (400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 "
    "→ STATE); both on the secret request path. Proof: ./dev ci gcc + clang 48/48 on both backends, ASan 48/48, "
    "the gates, MinGW -fsyntax-only, 17 + 2 mutants killed; the virtual HEM (policy 0x7): test_ecdh_live 6/6 on "
    "both backends — full-length symmetric Z, X25519 / SHA-256 / SHA-384 equal to local references, HKDF outputs "
    "byte-equal to ref_hkdf, the policy leg of the raw rule. Status changes: REQ-OPS-004 and REQ-OPS-013 → "
    "implemented (the policy-off 403 leg and the physical criteria carried by STEP-M14-310); REQ-API-013's ECDH "
    "live leg passes. STEP-M14-180 is in doing (its own worktree). Same day, earlier: STEP-M14-140, 200, 210, "
    "195, 110, 190, 250, 120, 220, 100, 160, 050, 150, 060, 130, 040, 080, 030, 020, 010 and the decomposition "
    "(below).)"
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
