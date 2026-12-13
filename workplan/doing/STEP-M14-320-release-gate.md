---
id: STEP-M14-320
title: "M14 gate — 2.0.0 released: the docs checklist (README Status, COVERAGE, KNOWN-ISSUES; docs/RELEASING.md \"Final release\"), TRACE with every M14 REQ verified, the user merges development → main and tags v2.0.0, the release checked and recorded"
milestone: M14
implements: ["REQ-BUILD-010", "REQ-BUILD-012"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-310"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** encedo-hem-c-api 2.0.0 — the SDK for HEM firmware 1.3.x — is
released from `main`: the candidate tested on the virtual HEM (STEP-M14-300)
and on the physical device (STEP-M14-310) is merged by the user, tagged
`v2.0.0` from release notes drafted here, and the release run's assets are
checked; the user-facing docs describe 2.0.0; TRACE shows every M14
requirement verified; the downstream repositories have the list of changes
they adapt to.

**Notes:** milestone gate (chore — `implements: []`). The docs checklist of
REQUIREMENTS-MANAGEMENT §5.3 step 3 and docs/RELEASING.md "Final release"
applies: `README.md` Status block (version 2.0.0, date, scope: firmware 1.3.x
only — 1.2.2 devices stay on 1.2.1; the ABI break with SONAME 2 and the pointer
to "Migrating from 1.x"; the next milestone or "none open — BACKLOG.md"),
new APIs in their sections, the Documentation list (incl.
`docs/FW-1.3.1-DIFFERENCES.md`) and the Layout; `docs/COVERAGE.md` (every
path 2.0.0 binds marked BOUND with its symbols — re-checked against the final
code, the physical findings included); `KNOWN-ISSUES.md` (what users of the
packages will hit on 1.3.x hardware, from STEP-M14-310). `CMakeLists.txt`
already carries 2.0.0 (STEP-M14-020). Release notes: Markdown, drafted from
the README Status block and the §11 M14 entry (the supported firmware, the
migration section, the new bindings), tagged with `git tag -a v2.0.0
--cleanup=whitespace -F release-notes-2.0.0.md` by the user. Commits are
Claude's, pushes, the merge and the tag the user's (D27).

*Downstream* — encedo-hem-tool bumps its pin to 2.0.0 in its own repository
(its decomposition takes the "Migrating from 1.x" list: `ehem_random` without
kid, `ehem_system_wipeout` mode, `ehem_logger_list` limit, `ehem_key_list` /
`_all` flags, the search params struct, `ehem_key_create` / `_derive`
`record_out`, `ehem_key_update`'s new form, EHEM_ERR_ARG for device 400s,
EHEM_ERR_STATE, the harness gate it inherits through `integration_env.h`);
encedo-pkcs11 adapts (the ML-DSA `mode` argument, EHEM_ERR_VERIFY_FAILED →
CKR_SIGNATURE_INVALID, raw r‖s ECDSA, `ehem_random` for C_GenerateRandom, the
create record). Both are recorded in the release notes and the §11 entry, not
done here.

*Size:* S.

**Definition of done**
- [ ] STEP-M14-310 and every inserted fix step in `done/`; the last candidate
      green on the virtual HEM and on the physical device (run and release ids
      in the evidence).
- [ ] The `v2.0.0` tag push's ci.yml run shows both `live` legs (policy
      0x0 / 0x7) green — integration, disruptive and disposable — before the
      release is declared good (user decision 2026-11-29, "RC gate checks
      it": release.yml does not wait for the live job); run id in the
      evidence and under REQ-BUILD-012.
- [ ] The virtual HEM pinned (user note 2026-11-29: "Before a final release,
      we will have to tie specific virtual hem commit or tag"): the
      hem-playground commit or tag the release candidate was verified
      against is fixed in the CI live job (REQ-BUILD-012) and recorded in the
      release notes, docs/RELEASING.md and docs/FW-1.3.1-DIFFERENCES.md,
      together with the firmware string it reports (`v1.3.1-sim`); the
      hosted module's version is recorded too, or the record says why it
      cannot be (the hosted server does not report its commit). A floating
      ref (a branch) is not acceptable at the final tag. The playground's
      runtime floats as well (its Dockerfile and compose.yaml use moving
      image tags — node / redis / caddy — and `apk add openssl`), so the
      record also lists the image digests the release-candidate run used
      (from the job log), or the job pins them by digest.
- [ ] Docs checklist: README Status (2.0.0, date, supported firmware, ABI /
      migration pointer, next milestone), new APIs, Documentation list, Layout;
      COVERAGE.md re-checked; KNOWN-ISSUES.md current for 1.3.x hardware;
      docs/RELEASING.md "Final release" items all true.
- [ ] TRACE regenerated: every M14 REQ `verified` (or an explicit user-approved
      exception recorded), REQ-API-008 / REQ-OPS-002 superseded with no code or
      test tag, no orphan tag, no broken anchor, no open M14 step but this one.
- [ ] Release notes drafted (Markdown); the user's push of `development` CI
      green; the pull request `development` → `main` merged by the user with CI
      green; the user's annotated `v2.0.0` on the merge commit.
- [ ] The push to `main` (the merge) runs the Release workflow with
      artifacts and no release (run id); the `v2.0.0` release run green; the
      release has the REQ-BUILD-010 asset set (8 assets); `SHA256SUMS`
      verified; the plain Linux package smoke-tested (archive
      listing, `libencedo-hem.so.2` SONAME in the `-shared` one, the status
      example built against it and run against the virtual HEM).
- [ ] Records commit: REQ-BUILD-010's release criterion (the main-push and
      tag run ids, the release id), README date, ARCHITECTURE §11 M14
      "Released", TRACE; the
      downstream change list in the release notes and §11.
- [ ] REQ-BUILD-010 (carried from STEP-M14-020): the push-to-main run and the final v2.0.0 tag run publish the 8 assets with libencedo-hem.so.2 — its last criteria ticked, status → verified.
