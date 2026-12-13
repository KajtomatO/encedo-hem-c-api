---
id: REQ-TEST-007
title: Device init and wipe — live CTest only in the disposable class; attended runs for hosted and physical modules
status: verified
priority: must
revision: 4   # 2026-11-30 (STEP-M14-290 done): needs-reverify → verified — every rev-3 criterion ticked: the placement grep on 7676cc6 (only tests/disposable/), the labels and docs, and the REQ-SYS-022 rule — this run leaves REQ-SYS-022 at implemented; the disposable tests green in both live legs of CI run 46328263578. Rev 3: 2026-11-29 (§6.2, the STEP-M14-290 decisions; impact report approved by the user, 'OK'): MEANING CHANGE by user decision 3 (option (b)) — init (REQ-AUTH-011) and wipe (REQ-SYS-014, the factory mode REQ-SYS-022) may have live tests of the disposable class (REQ-TEST-010), which run only against a module the run itself created; against hosted and physical modules the live verification stays attended. Title changed accordingly (the filename stays). The rev-2 criteria 1 and 2 still hold and keep their ticks; criterion 3 ("so nobody adds such a test later") is invalidated and moves to History; four new criteria (placement, labels, docs, REQ-SYS-022's attended record); the rev-2 statement stays in git history, its title in the Revision 3 paragraph. verified → needs-reverify until STEP-M14-290 is done. Rev 2: 2026-10-28 (M13 decomposition): annotation only — hem-tool and the REQ-TOOL ids it cites live in encedo-hem-tool since the split (user decision 2026-10-27); no meaning change, status kept.
source: user decision 2026-10-07 ("both init and wipe can be tested only manually"); ARCHITECTURE.md §9 (attended-only bullet); approved 2026-10-07 (M10 decomposition, user go-ahead); rev 3: user decisions 2026-11-29 (STEP-M14-290 questions: decision 3 — "option (b) — a new class: live init / wipe tests are allowed only against a disposable module the run itself created (a parsed loopback host plus an explicit opt-in variable); attended-only stays for hosted and physical modules"); §6.2 impact report approved by the user 2026-11-29 ('OK') — "REQ-TEST-007 rev 3 (verified -> needs-reverify; meaning change, approved by the user's decision 3 and the 'OK')"; ARCHITECTURE.md §9 (the narrowed attended-only bullet and the disposable-module class) and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment (2026-11-27: on the local module, check-in + init + verify in 10 s and a classic or factory wipe → check-in → init → verify in 14 s, with no human step)
depends_on: ["REQ-TEST-002", "REQ-TEST-010"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Device init and wipe — live CTest only in the disposable class; attended runs for hosted and physical modules

Device initialisation (REQ-AUTH-011) and device wipe (REQ-SYS-014, with
its factory mode REQ-SYS-022) SHALL have no live test in the CTest tree
except tests of the disposable class (REQ-TEST-010), which run only
against a module the run itself created; against hosted and physical
modules their live verification stays an attended run whose date, device
and outcome are recorded in the owning REQ's acceptance criteria and in
the implementing step's `evidence.notes`.

- **The disposable class** lives in `tests/disposable/` under the CTest
  label `disposable` — never under `integration` or `disruptive` — and is
  guarded by REQ-TEST-010 (CI placement and order: REQ-BUILD-012).
- **Attended-only** still covers every hosted module (the developers'
  virtual HEM) and every physical device: no CTest may reach them with an
  init or a wipe, whatever its label. The REQ-TEST-010 guard keeps them out
  by host and opt-in; a physical device forwarded to a loopback port is
  also kept out by the disposable tests' `-sim` firmware check, a hosted
  module forwarded that way by the opt-in alone.
- Until the SDK's 1.2.1 the hem-tool commands driving these bindings were
  in the class too; they are encedo-hem-tool's REQ-TOOL-021/022 now.
- The offline fake-transport unit tests of both bindings remain mandatory
  (ARCHITECTURE §9).

**Rationale:** both operations destroy or create the device's identity
(configuration, user keys, key repository, TLS material). On 2026-10-07 the
user ruled that a human must be present and decide each time, and the
`disruptive` label's opt-in was not enough. The STEP-M14-280 experiment
showed a third kind of target: a module the run starts itself on the
runner's loopback interface, used by nobody else and discarded afterwards,
where init and wipe run without a human step in seconds. The user allowed
live tests there (decision 3, 2026-11-29) and kept the attended rule for
every module someone else depends on.

**Revision 3 (2026-11-29):** rev 2 (title "Attended-only verification
class — no live CTest for device init and wipe") forbade any live CTest
for init and wipe, not even under `disruptive`. Rev 3 admits the
disposable class and keeps the prohibition for hosted and physical
modules; the attended-run records REQ-AUTH-011, REQ-SYS-014 and
REQ-SYS-022 carry stay as they are — the disposable tests add CI evidence
beside them, they do not replace them.

**Acceptance criteria:**
- [x] No file under `tests/integration/` or `tests/disruptive/` calls
      `ehem_system_wipeout` or `ehem_device_init` (checked at the M10
      gate; a grep gate in the unit suite MAY enforce it). *(M10 gate
      2026-10-10, STEP-M10-070: grep over both directories → no match; no
      grep gate added.)* *(Still required by rev 3; re-checked by
      STEP-M14-290's grep, which covers both names and `EHEM_WIPE_FACTORY`
      — STEP-M14-300's RC-gate grep covers the wipe names only.)*
- [x] REQ-AUTH-011, REQ-SYS-014, REQ-TOOL-021 and REQ-TOOL-022 each carry
      an attended-run record (date, device, outcome) before they are
      marked verified; the §4.3 procedure treats that record as the
      "passing test" for these four REQs (recorded exception, like the
      TOOL-001/002/014 live/manual convention). *(All four recorded
      2026-10-10 from the user's v1.1.0-rc4 runs on Windows and Linux;
      verified by the §4.3 runs of the same day.)* *(Still valid under
      rev 3 for the hosted and physical modules; REQ-TOOL-021/022 are
      superseded since M13.)*
- [x] Rev 3: every file under `tests/` outside `tests/unit/` that calls
      `ehem_device_init` or `ehem_system_wipeout` (or passes
      `EHEM_WIPE_FACTORY`) lives under `tests/disposable/` — the CI init
      helper included (`git grep -n
      'ehem_device_init\|ehem_system_wipeout\|EHEM_WIPE_FACTORY' --
      'tests/*.c' 'tests/*.h' 'tests/*CMakeLists.txt' 'tests/*.cmake'
      ':!tests/unit'` in the STEP-M14-290 evidence; the guard call itself
      is REQ-TEST-010's criterion). — 2026-11-29 (STEP-M14-290): that grep
      (with `--untracked`, the files not yet committed) lists only
      tests/disposable/disposable_init.h (the shared init routine, used by
      playground_init.c and the tests), tests/disposable/disposable_wipe.h
      (the shared wipe sequence) and the two test sources
      test_wipe_classic_disposable.c / test_wipe_factory_disposable.c —
      nothing under tests/integration, tests/disruptive, tests/support,
      tests/release or tests/consumer.
- [x] Rev 3: REQ-SYS-022 (the factory mode, named by this revision) is
      marked verified only once it carries an attended-run record (date,
      device, outcome) like the four REQs above; the disposable-class tests
      add evidence but do not replace that record, and until it exists the
      §4.3 runs leave REQ-SYS-022 at `implemented` (the record itself:
      REQ-SYS-022's "Attended run" criterion — STEP-M14-310, or a lead run
      under a user grant). — 2026-11-30 (STEP-M14-290 done, the §4.3 run):
      REQ-SYS-022 has no attended-run record yet, so this run sets it
      `needs-reverify` → `implemented`, not `verified`, although its
      disposable criterion is ticked (CI run 46328263578). The placement
      grep re-run on the committed tree (7676cc6, tracked files only):
      tests/disposable/disposable_init.h, disposable_wipe.h,
      test_wipe_classic_disposable.c and test_wipe_factory_disposable.c —
      nothing outside tests/disposable/.
- [x] Rev 3: every CTest declared in `tests/disposable/` carries the label
      `disposable` and no other, with `SKIP_RETURN_CODE 77`
      (`ctest --show-only=json-v1` in the STEP-M14-290 evidence). —
      2026-11-29 (STEP-M14-290): `ctest --test-dir build --show-only=json-v1`
      (step-m14-290/ctest_props.py): `test_wipe_classic_disposable` and
      `test_wipe_factory_disposable`, LABELS ["disposable"],
      SKIP_RETURN_CODE 77, RUN_SERIAL true, TIMEOUT 300 — the only tests of
      the label (88 tests: unit 53, integration 29, disruptive 4,
      disposable 2); playground_init is built there but is not a CTest.
- [x] Rev 3: tests/README.md (the label table: a `disposable` row; the
      attended-only row narrowed to hosted and physical modules) and
      ARCHITECTURE §9 (the "Disposable-module class" and "Attended-only"
      bullets) describe both classes. *(ARCHITECTURE §9 written with this
      revision on 2026-11-29; tests/README.md by STEP-M14-290.)* —
      2026-11-29 (STEP-M14-290): tests/README.md's label table has the
      `disposable` row and the attended-only row reads "Device wipe and
      initialisation of a **hosted or physical** module … No CTest reaches
      them"; the disruptive section's "no live test at all" sentence and the
      other attended-only texts (README.md, docs/COVERAGE.md,
      docs/API-GUIDE.md, include/ehem/auth.h and system.h comments,
      test_random_live.c) reworded to "attended on hosted and physical
      modules; disposable-class tests on a module the run created".

**History (rev 2):**
- [x] The `disruptive` label's documentation (tests/README.md,
      ARCHITECTURE §9) names the attended-only class so nobody adds
      such a test later. *(tests/README.md label table row "none —
      attended-only"; ARCHITECTURE §9 "Attended-only" bullet; checked at
      the M10 gate 2026-10-10.)* — invalidated at rev 3 (2026-11-29):
      disposable-class tests may now be added; the new documentation
      criterion above replaces it.
