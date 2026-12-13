---
id: REQ-TEST-003
title: Device-key hygiene in tests — EHEMTEST prefix, own-key-only mutation
status: verified
priority: must
revision: 2   # 2026-11-26 (M14): record only — 1.3.1's label limit (64) and reserved descr prefix EXTAID noted against the EHEMTEST helpers; the cross-run hazards of the prefix sweep and of second-granular import material recorded (live runs on one module are serialised); criteria and status unchanged
source: ARCHITECTURE.md §9 (reserved EHEMTEST prefix); user decision 2026-07-15 (disposable device EXCEPT the protected set); REQ-TEST-002 rationale ("those rules bind from M3"); approved 2026-07-16; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 11397-11404 (KeymgmtLabel 1..64 printable ASCII), 478-483 and 4767-4768 (a descr starting with EXTAID is reserved: 400 in create / import / derive / update), 5114-5117 (import of an already stored KID → 409), 528-530 (a delete keeps 16 B until the next reclaim), 349 (409 when the repository is full) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 docs / harness study 2026-11-26 (ehemtest_sweeps: tests/support/ehem_test_keys.h:44-53, :103-124; concurrency hazards 1, 4, 5, 6); ARCHITECTURE.md §11 M14 phase 6 (simultaneous CI runs are not to share one module unprotected; run-namespaced labels deferred by the user)
depends_on: ["REQ-TEST-002", "REQ-KEY-005", "REQ-KEY-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy"]
---

# Device-key hygiene in tests — EHEMTEST prefix, own-key-only mutation

Integration and disruptive tests SHALL confine device-key mutations to
keys carrying the reserved label prefix `EHEMTEST`: every key a test
creates is labeled `EHEMTEST…`, every key a test deletes matches that
prefix (its own creations, plus optionally leftover `EHEMTEST` keys from
interrupted earlier runs — the reason the prefix is reserved), and no
test modifies or deletes any other key — the protected set (REQ-TOOL-005
labels) is thereby doubly out of bounds. Each test cleans up its
creations before finishing, pass or fail, so the disposable dev device
does not accumulate garbage.

**Rationale:** the disposable-device decision (2026-07-15) allows tests
to create/delete freely *except* the device's TLS material and paired
authenticators; a reserved prefix makes test keys recognizable, safely
sweepable, and distinguishable from anything a human created. This rule
was announced in REQ-TEST-002's rationale as binding from M3 — this REQ
makes it normative now that M3 tests actually create keys.

**Revision 2 (2026-11-26, M14 — record only):** the rule is unchanged; the
1.3.1 facts around it:
- *Label length:* 1.3.1 accepts labels of 1..64 printable ASCII
  characters (OAS 11397-11404); the SDK's client cap was 32
  (`src/proto_keymgmt.c:387`) and becomes 64 with REQ-KEY-005. The
  helper's labels (`EHEMTEST-<6 digits>-<n>`, at most about 26
  characters) fit either; the "31-byte" device limit in
  `ehem_test_keys.h` is a fw 1.2.2 record (history).
- *Reserved description:* a `descr` whose bytes start with `EXTAID` is the
  device's mark of a paired authenticator and is refused in create,
  import, derive and update (400, OAS 478-483, 4767-4768). Test keys
  never carry it; the only `EXTAID` records a test produces are the
  pairings the device writes for the simulated authenticator, under the
  `EHEMTEST-extsim…` labels (REQ-TEST-006), which this rule already covers.
- *Hazard — cross-run deletion:* `ehem_test_sweep()` deletes every
  `EHEMTEST` key on the module, whichever run made it. Two runs on one
  module (two sessions, CI and a session, this SDK's and encedo-hem-tool's
  suites) therefore delete each other's keys mid-test. Live runs against
  one module are serialised (one run at a time, CTest without `-j`; the
  2026-11-15 and 2026-11-26 runs held a lock file); run-namespaced labels
  and an own-run sweep are the pool shape the user deferred (ARCHITECTURE
  §11 M14 phase 6).
- *Hazard — same-second material:* labels and the import test's X25519
  seed (`test_update_import_live.c`) derive from wall-clock seconds; two
  processes in the same second mint equal labels, and equal imports give
  the second a 409 on 1.3.1 (OAS 5114-5117).
- *Capacity:* the 1.3.x key store is append-only until a reclaim (a delete
  keeps 16 B, OAS 528-530) and answers 409 when full (OAS 349); every
  create / delete cycle, sweep and re-run (`--repeat until-pass`) adds dead
  records, so long campaigns watch `defrag/check` and need a reclaim
  (REQ-SYS-016 / REQ-SYS-017), which reboots and is never run unattended
  on a shared module.

**Acceptance criteria:**
- [x] A shared test-support helper produces `EHEMTEST`-prefixed labels
      (unique per run, e.g. suffixed with a timestamp) and a cleanup
      routine deleting the keys it registered; tests use it instead of
      ad-hoc labels (grep: no integration test creates a key with a
      literal non-EHEMTEST label). — tests/support/ehem_test_keys.h
      (ehem_test_label = "EHEMTEST-<time>-<counter>", ehem_test_track /
      ehem_test_cleanup); the only key-creating test uses it.
- [x] Cleanup runs even when the test body fails (teardown path), and a
      leftover-sweep utility (or test-suite preamble) can remove stray
      `EHEMTEST` keys by prefix. — cmocka setup/teardown: cleanup in
      teardown (runs after a failed body), ehem_test_sweep in setup
      (verified: a leftover from an earlier failed run was swept).
- [x] No integration/disruptive test issues a delete/update for a kid it
      did not create or sweep by `EHEMTEST` prefix (review criterion,
      checked at M3 gate). — the sole mutating test deletes only its own
      tracked kids and EHEMTEST-prefixed sweep hits; to be re-confirmed at
      the M3 gate as more mutating tests land.
