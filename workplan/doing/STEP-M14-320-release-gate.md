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
  notes:
    - "2026-12-13, the virtual HEM pin (the user: 'hem-playground -> pin current origin/main commit'): `git ls-remote` of encedo/hem-playground → main = c740331faca2835cb5ce883f5ea39add7b1c1330 (2026-12-13, v1.0.1-22-gc740331, untagged); ci.yml's checkout moved from f475f49 to it. f475f49..c740331 (12 commits): the Manager submodule 171dde8 → 66ba2b7, the top-level sdk submodule (not in the image), the Dockerfile's and deploy/deploy.sh's optional MANAGER_COMMIT build argument, server/web/pg.css, README, test/manager-live.mjs — the simulator (server/ but pg.css) unchanged, server/sim/index.mjs:184 (KNOWN-ISSUES' reboot note) the same line. The hosted module the same day: its pages show 'v1.0.1 (c740331)', fwv 'Encedo nGINE FW v1.3.1-sim'."
    - "2026-12-13, §6.2 impact of the pin change (presented to the user in chat on 2026-12-13 for approval; the pin itself is the user's instruction): changed — REQ-BUILD-012's statement ('The module' bullet: the commit, the base-image clause, the final-release sentence) → rev 7, implemented → needs-reverify until this step is done, three rev-7 criteria (the local replay, ticked; a ci.yml dispatch at the pin before the tag and the v2.0.0 tag run at the pin, open — this step's DoD items 1-3). No REQ depends on REQ-BUILD-012; its depends_on (BUILD-002, TEST-002/007/008/010) unaffected (the pin is not in them). Steps: STEP-M14-290 (done, built the job) — no rework, the replay re-verifies the job at the new commit; STEP-M14-300 (done, rc1 at f475f49) — history, no action. Code / tests tagged REQ-BUILD-012: ci.yml (the ref and its comment), tests/unit/check_ci_workflow.cmake (checks 40 hex, not the value — no change, ci_workflow passes), tests/disposable/playground_init.c (no change). Docs: ARCHITECTURE §9 CI bullet (the 2.0.0 pin named), docs/RELEASING.md (the checklist item and a new section 'The virtual HEM pin'), docs/FW-1.3.1-DIFFERENCES.md (run 2026-12-13), KNOWN-ISSUES (the reboot note names c740331). ci.yml:236-240's stale pace comment left as it was (not asked)."
    - "2026-12-13 10:25:04-10:33:50Z, the local replay of the live job at c740331 (scratchpad pin320/replay.sh: a fresh clone outside this repository, Compose project ehem-replay and image tag ehem-replay-app:c740331 — the user's hem-playground project and image untouched, redis / caddy the local tags, not pulled; the job's .env, loopback check, build, playground_init, the three labels, the leak check, down -v; the SDK at 5c2a84d, gcc + wolfSSL, EHEM_TEST_PACE_MS=0, EHEM_TEST_KDF_ITERS=1000, one attempt per test): policy 0x0 — integration 30/30 (222 s), disruptive 4/4 (16 s), disposable 2/2 (13 s); policy 0x7 — the same; none skipped; no passphrase in any log; afterwards `docker ps -a` / `docker volume ls` / `docker images` filtered on the project showed nothing left. The fresh module fwv 'Encedo nGINE FW v1.3.1-sim', inited False, RTC unset; images node:24-alpine@sha256:0b019592…77c4, redis@sha256:7f7d30b7…7fbe, caddy@sha256:4c6e91c6…530d; openssl-3.5.10-r0."
    - "2026-12-13, the user's answers: the §6.2 report 'Approve' (REQ-BUILD-012 rev 8 records it); the exception list 'Approve' — the ten REQs that keep one physical / attended criterion STEP-M14-310 closed without (REQ-SYS-013, NET-005, NET-007, SYS-003, SYS-004, SYS-022, AUTH-009, AUTH-010, AUTH-011, AUTH-014) are the user-approved exceptions of this gate's TRACE item, staying implemented; 'Done' — the user pushed development (CI push 49101698958 on 28c5c1f green), dispatched ci.yml (49101753917, both live legs green at c740331 — REQ-BUILD-012's dispatch criterion) and merged PR #11 development → main (36f5db9, 11:30:07Z; CI pull_request run 49103659733 green)."
    - "Found at the tag request (2026-12-13): main (36f5db9) still carried the rc-era README Status block; the docs checklist (README Status, KNOWN-ISSUES' 2.0.0 section) is done in a records commit on development and goes to main in one more merge before the tag, so the tag does not freeze rc1 docs (docs/RELEASING.md 'Final release'). The release notes are drafted outside the repository (the tag message, as for 1.x)."
    - "2026-12-13, the docs checklist (a records commit on development, then one more development → main merge before the tag): README Status 2.0.0 (date, virtual HEM pin, the physical validation and what it did not run, 1.2.1 for 1.2.2 devices, no milestone open), the Supported-firmware row, the Documentation list, the Download example; KNOWN-ISSUES' rc section → 'SDK 2.0.0' (the attended paths not run on a physical 1.3.x device, what the physical runs covered, what hardware showed), the stale STEP-M14-310-as-pending lines; COVERAGE re-checked for v2.0.0 (src/ unchanged since v2.0.0-rc1, include/ one comment; the init / wipe rows no longer claim physical runs — also in API-GUIDE's index); FW-1.3.1-DIFFERENCES' rules and open probes past tense. Release notes drafted outside the repository (scratchpad release-notes-2.0.0.md, the tag message). A review workflow (3 agents) checked the edits and the notes against the records, the headers and the migration table; its findings are applied. This commit changes docs and records only (src/, include/, CMake, ci.yml and release.yml unchanged since 28c5c1f, the dispatched commit): the dispatch stands for the code; the v2.0.0 tag run covers the tagged commit itself."
    - "Open: the v2.0.0 tag's ci.yml run (both live legs at the pin, its job-summary digests → REQ-BUILD-012's last criterion and docs/RELEASING.md 'The virtual HEM pin'), the release run and its asset check, the records commit (REQ-BUILD-010, ARCHITECTURE §11 M14 'Released', TRACE)."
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
(its decomposition takes the "Migrating from 1.x" list — among others, the
release notes name more: `ehem_random` without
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
