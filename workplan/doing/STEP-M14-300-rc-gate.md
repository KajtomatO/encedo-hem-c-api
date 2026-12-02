---
id: STEP-M14-300
title: "RC gate — every suite green on the virtual HEM (local and CI), tests/unit/exports_baseline_2.0.txt frozen, the docs checklist, a local release dry run with the .so.2 assets, then the user's v2.0.0-rc1 and its release run"
milestone: M14
implements: ["REQ-API-012", "REQ-BUILD-010", "REQ-BUILD-004", "REQ-SYS-014", "REQ-SYS-022", "REQ-SYS-005", "REQ-API-007", "REQ-BUILD-012"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#4-public-api--conventions"]
depends_on: ["STEP-M14-270", "STEP-M14-290"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the release candidate of 2.0.0 (ARCHITECTURE §11 M14 phase 7): all
M14 code is in, every unit, gate and live suite is green on the virtual HEM
locally and in CI, the 2.0 export baseline is frozen (REQ-API-012), the
user-facing docs pass the checklist (REQUIREMENTS-MANAGEMENT §5.3 step 3,
docs/RELEASING.md "Final release"), a local release dry run produces the
2.0.0 assets with `libencedo-hem.so.2`, and the user's annotated
`v2.0.0-rc1` produces the pre-release with the asset table of REQ-BUILD-010.

**Notes:** gate step. GitHub CI evidence is collected here at the latest
(D27): Claude commits, the user pushes and tags.

*Local matrix on the RC commit* — `./dev ci` (gcc + clang), `./dev ci
--openssl`, `./dev test asan`, a shared-only (`EHEM_BUILD_STATIC=OFF`) and a
static-only (`EHEM_BUILD_SHARED=OFF`) build, all gates (export_symbols,
public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free,
consumer_interface, subdir_consumer). Windows: the MinGW cross build of the
four ci.yml Windows legs (default, shared-only, static-only, OpenSSL) (as STEP-M12-010 did), not only `-fsyntax-only`.
The runners compile with newer compilers than the dev host (MSYS2 GCC 16 on
the Windows legs; clang 21+ / GCC 15 on ubuntu-latest = Ubuntu 26.04): new
warnings show only there — pre-check with GCC 16 over the compile commands and
the clang warning scan before the push.

*Live on the virtual HEM* — `EHEM_TEST_REPEAT=1 ./dev test it --virtual`
(serialised) on the wolfSSL and the `--openssl` builds: every integration
binary green; the build against the `deps-openssl` prefix (OpenSSL 3.5.9) for
the ML-KEM / ML-DSA / HPKE external checks (STEP-M14-220 / 230); the
`disruptive` label run explicitly (`./dev test it --virtual -d`: keygen
matrix — 24 types, REQ-TEST-004 —, storage, defrag start, the broker
registration per REQ-TEST-006's gating), run explicitly at the gate and
reported (D20; no wipe or init without the session's grant, L14). The CI job
of STEP-M14-290 (as detailed there) green on the RC commit.

*Export baseline (REQ-API-012)* — `tests/unit/exports_baseline_2.0.txt`
regenerated from the built shared library with the gate's own listing,
checked equal to every `EHEM_API` symbol declared in `include/ehem/*.h`, and
diffed against the working list and the "Migrating from 1.x" section (every
new name has an API-GUIDE row, every removal a migration row); the
STEP-M14-270 header-diff script (`v1.2.1` headers → the candidate's: symbols,
prototypes, struct members, macros, enum values) re-run and its output fully
covered by the section (recorded); then frozen:
`tests/unit/check_exports.cmake`'s messages say "frozen 2.0 baseline" (no more
"working list"); the negative check (a scratch copy with one name removed
from the library's view fails the gate with the REQ-API-012 message) re-run.
`include/ehem/ehem.h`'s 2.x promise re-read.

*REQ-API-014 coverage* — `git grep` over `src/` for the secret request path:
every binding on REQ-API-014's list uses it (STEP-M14-190's list plus the
bindings STEP-M14-200 … 230 added), and `test_secret_wire` has a case per
listed binding.

*Attended-only greps (REQ-SYS-014, REQ-SYS-022, REQ-TEST-007)* — `git grep -n
'ehem_system_wipeout\|EHEM_WIPE_FACTORY\|ehem_device_init' tests/integration tests/disruptive`
finds nothing (since REQ-TEST-007 rev 3 such calls live only in
`tests/disposable/`, behind the REQ-TEST-010 guard); output in the evidence and the two REQs' criteria ticked.

*Docs checklist* — README Status block (version 2.0.0-rc1 and date, scope,
supported firmware 1.3.x, the next step: physical validation), new APIs in
their sections, the Documentation list, the Layout; `docs/COVERAGE.md` (the
STEP-M14-270 rebuild re-checked against the final code); `KNOWN-ISSUES.md`
(anything a 2.0.0-rc user will hit); `docs/RELEASING.md` current;
`docs/FW-1.3.1-DIFFERENCES.md` rows complete for the virtual HEM.

*Release dry run (REQ-BUILD-010)* — `scripts/release/package.sh deps linux
<scratch dist>` and `package.sh deps-openssl linux <scratch dist> static`
against the pinned prefixes: the unit suite, the classifier (`tls-probe`),
`package-lib.sh`'s link asserts with the derived SONAME
(`libencedo-hem.so.2`), the consumer gates; asset names carry 2.0.0;
`shellcheck scripts/release/*.sh` clean. Then, after the push and before the
first tag, the user dispatches the release workflow on `development`: the 8
assets as artifacts labelled `2.0.0+g<sha>`, every assert, the unit suites,
the consumer gates and the classifier checks green on both platforms (run
id, REQ-BUILD-010).

*The candidate* — the user pushes `development`; ci.yml all legs green (run
id); the user creates the annotated `v2.0.0-rc1` on `development` and pushes
it (docs/RELEASING.md "1. Release candidate"); the release run green (run id);
the pre-release has the REQ-BUILD-010 asset set (8: per platform the static
SDK package, the `-shared` package and the wolfSSL archive; the wolfSSL
source tarball; `SHA256SUMS`), its text = the annotation + checksums,
`SHA256SUMS` re-verified in the publishing job; here, from the public
assets: `sha256sum -c SHA256SUMS --ignore-missing`, the Linux archive
listings (libraries, headers, CMake config, `.pc`, README, LICENSES, no
program; `libencedo-hem.so.2.0.0` with SONAME `libencedo-hem.so.2` in the
-shared package), the version files 2.0.0, the consumer gate in package mode
against both Linux packages, and `examples/status.c` built against the
unpacked plain Linux package and run against the virtual HEM. A broken
candidate is fixed on `development` and replaced by `-rc2` (the procedure
repeats).

*Records* — REQ-API-012 / REQ-BUILD-010 criteria ticked (frozen baseline;
rc tag, run and release ids); TRACE: no M14 REQ in `needs-reverify` or
`approved` except those whose remaining criteria are physical (REQ-SYS-013,
REQ-NET-005, every "physical validation (STEP-M14-310)" criterion, and the
attended / policy-on criteria a step deferred to STEP-M14-310 under L14 —
wipe, init, the uninitialised-device random, the policy-on list / search —
listed in the evidence), no orphan tag, no live tag on REQ-API-008 / REQ-OPS-002, no
broken anchor; ARCHITECTURE §11 M14 RC-gate record.

*Cross-repo* — the rc's plain package is what encedo-hem-tool's 2.x pin bump
and encedo-pkcs11 build against; their own steps, after 2.0.0. Record the
API-change list for them (it is the "Migrating from 1.x" section).

*Size:* M.

*Watch item — RESOLVED 2026-11-27 by STEP-M14-285 (a test defect: the tamper
changed only the padding bits of the HS256 tag's last base64url character, one
run in 16; it now tampers a full-data character):* `test_ext_login_live`'s
tampered-authreply leg (`tests/integration/test_ext_login_live.c:331`) failed
once inside a full serialised wolfSSL `./dev test it --virtual` run and passed
alone twice; the cause was not established. If it fails again in the RC-gate
runs, investigate before the RC (timing of the token window vs the tamper
check, or the sim's answer to a tampered signature) and record it in the
difference log or KNOWN-ISSUES.

**Definition of done**
- [ ] All M14 steps 010 … 290 in `done/` (or cancelled with a reason); the
      local matrix green on the RC commit (both compilers, both backends,
      ASan, shared-only, static-only, all gates); the MinGW cross build of the
      Windows legs links; the newer-compiler pre-checks clean.
- [ ] `EHEM_TEST_REPEAT=1 ./dev test it --virtual` green on the wolfSSL and
      OpenSSL builds; the `deps-openssl` build's external checks green; the
      disruptive label green on the virtual HEM; the STEP-M14-290 CI job green
      (run id).
- [ ] `exports_baseline_2.0.txt` regenerated, equal to the headers'
      `EHEM_API` set, reviewed against the migration notes and frozen;
      `check_exports.cmake` says frozen; the negative check fails as
      expected; the header-diff script re-run and covered (`verifies:
      REQ-API-012` evidence).
- [ ] REQ-API-014 coverage grep clean (every listed binding on the secret
      path, each with a `test_secret_wire` case); the attended-only grep
      (`ehem_system_wipeout` / `EHEM_WIPE_FACTORY` / `ehem_device_init`
      absent from tests/integration and tests/disruptive) clean.
- [ ] Docs checklist: README Status (2.0.0-rc1, date), new APIs,
      Documentation list, Layout; COVERAGE; KNOWN-ISSUES; RELEASING; the
      difference log's virtual-HEM column complete.
- [ ] Release dry run green for both variants with 2.0.0 asset names and the
      `.so.2` SONAME; `shellcheck scripts/release/*.sh` clean; the
      release dispatch on `development` green with the 8 `2.0.0+g<sha>`
      artifacts (run id).
- [ ] The user's `v2.0.0-rc1` → release run green, pre-release with the 8
      assets and the annotation + checksums text; `SHA256SUMS` verified,
      archive listings and version files checked, the package-mode consumer
      gate green against both Linux packages, the status example built
      against the package and run against the virtual HEM (run id, release
      id recorded under REQ-BUILD-010).
- [ ] REQ-API-012 / REQ-BUILD-010 criteria ticked; TRACE regenerated with
      only the physical and STEP-M14-310-deferred criteria open (listed);
      ARCHITECTURE §11 M14 RC record written.
- [ ] REQ-BUILD-004 (carried from STEP-M14-010): every `./dev` command run once from a fresh clone of the release candidate on the dev host (the original 2026-07-16 criterion; `install-dependencies` only up to its prompt), recorded in the criterion.
- [ ] Windows link check (from STEP-M14-050): the wolfSSL crypto shim now calls `wc_ecc_rs_raw_to_sig`; the Windows CI legs (MSYS2 wolfSSL) and the release job's pinned wolfSSL 5.7.2 must link it — confirmed from the CI / release run logs of the candidate.
- [ ] REQ-SYS-014 / REQ-SYS-022 (carried from STEP-M14-250): the RC-gate grep — no file under tests/integration or tests/disruptive calls ehem_system_wipeout or uses EHEM_WIPE_FACTORY (attended-only, REQ-TEST-007).
- [ ] REQ-SYS-005 records gap (found at STEP-M14-195): criteria 2 (the reboot error rows under the 2.0 table — a reboot 409 / 401 / 403 unit case) and 3 (the disruptive-gated live leg, e.g. EHEM_TEST_REBOOT_EACH / the disruptive reboot path on the virtual HEM) were never ticked although the REQ has been verified since M7 — closed with evidence at the RC gate (or the REQ set to needs-reverify if they cannot be).
- [ ] Records sweep (found at STEP-M14-195, 2026-11-27): every `verified` REQ has all its acceptance criteria ticked with evidence, or is set to needs-reverify with the reason. On 2026-11-27 thirteen verified REQs had unticked boxes, all from M1–M2 (statuses set without ticking): REQ-API-001 (4), API-002 (3), API-004 (3), API-005 (3), API-006 (1), AUTH-001 (6), BUILD-003 (3), NET-001 (3), NET-003 (3), NET-004 (3), SYS-005 (2), TEST-001 (3), TEST-002 (3). The scripted check (count `- [ ]` between **Acceptance criteria** and **History** in every verified REQ) prints nothing at the gate.
- [ ] REQ-BUILD-012 (added 2026-11-29 with STEP-M14-290's detail): the ci.yml run of the
      user's `v2.0.0-rc1` tag push shows both live legs (policy 0x0 / 0x7)
      green — integration, disruptive and disposable — with the run id and
      the hem-playground commit recorded under REQ-BUILD-012's criterion.
- [ ] REQ-API-007 (carried from STEP-M14-270): examples/status.c and examples/sign.c build on every ci.yml leg (EHEM_BUILD_EXAMPLES) — the job logs of the push's CI run (D27); the virtual-HEM run and the local legs are already in the REQ's evidence.
