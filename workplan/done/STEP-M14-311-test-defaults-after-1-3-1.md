---
id: STEP-M14-311
title: "Test defaults after the physical 1.3.1 re-tests — `./dev test it` unpaced by default, the keygen matrix in the `integration` label (REQ-TEST-004 rev 6, REQ-NET-006 rev 3)"
milestone: M14
implements: ["REQ-TEST-004", "REQ-NET-006"]
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#12-risks--open-questions"]
depends_on: ["STEP-M14-300"]
evidence:
  commits: ["99432db", "f2f6d5f"]   # start; the change (the move, ./dev, the REQs and docs)
  tests:
    - "2026-12-13: gcc, clang and --openssl builds clean; ./dev ci 54/54 (gcc) + 54/54 (clang); build/tests/integration/test_keygen_matrix_live without EHEM_TEST_URL -> exit 77, no request; ctest -N: integration 30 tests, disruptive 4 (storage, notify_register, defrag_start, reboot)."
    - "2026-12-13, the hosted virtual HEM (v1.3.1-sim; under the hem.lock; scratchpad step-m14-311/virtual-it-d.log): EHEM_TEST_REPEAT=1 ./dev test it -d --virtual with EHEM_TEST_PACE_MS unset (unpaced), 00:11:12-00:24:31Z — integration 30/30 (772 s; test_keygen_matrix_live 59.8 s, verifies: REQ-TEST-004), disruptive 4/4 (27 s; the disruptive tests on the virtual HEM are allowed in this session and reported)."
  notes: "User 2026-12-13, answering the STEP-M14-310 report ('with no stall on 1.3.1, ./dev's 150 ms pacing and the keygen matrix's disruptive label could go. That's your call, and it's tied to the REQ-TEST-004 placement decision'): '2.) Ok'. REQ-TEST-004's physical criterion left the placement to the physical validation (rev 4: 'decided then and recorded as a revision of this REQ'), and ARCHITECTURE §9 kept the matrix in `disruptive` 'until the physical 1.3.1 device has run it'. Impact (§6.2, the user's decision): REQ-TEST-004 rev 6 (meaning change of the placement; needs-reverify until this step is done); REQ-NET-006 rev 3 (record only — the `./dev` default is description, the option and its criteria are unchanged); ARCHITECTURE §9 (the disruptive class), §11 M14 (the CI live job's label list) and §12 risk 10 (the key-store growth note) follow; tests/README.md, README.md, KNOWN-ISSUES.md, dev, tests/support/integration_env.h (a comment) follow. Done steps: STEP-M14-100 (the matrix) and STEP-M14-290 (the CI live job) are not reopened — the test's body does not change, and ci.yml runs `integration` and `disruptive` on the same module, so the matrix still runs in the live job (now in its `integration` step). ci.yml is not edited: it sets EHEM_TEST_PACE_MS '0' explicitly, which stays correct; its comment on the 150 ms test pace (ci.yml:236-240, whose last sentence './dev and physical runs keep 150.' is now stale) is left for the user — the one known inconsistency this step leaves (no CI work the user did not ask for). `EHEM_TEST_REPEAT`'s 3 attempts are not part of the decision and stay."
reopened: []
cancelled: null
---

**Goal:** the live-test defaults match what the physical 1.3.1 device
showed at STEP-M14-310 (no stall under unpaced or paced load, the keygen
matrix green alone and after three back-to-back suites): `./dev test it`
no longer paces requests unless `EHEM_TEST_PACE_MS` is set, and
`test_keygen_matrix_live` runs in the `integration` label.

**Notes:** a fix step inserted into STEP-M14-310 (its *Fixes* paragraph).
Test and tooling only — no library change, so no new candidate is needed
for it (the release builds `src/` only; STEP-M14-320's final candidate
includes it). The matrix moves with `git mv` to `tests/integration/`; its
`main()` gates on `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` as the other
integration binaries do. Proven on the virtual HEM (the user's
instruction "Use virtual hem for testing"); the user skipped further
physical runs on 2026-12-13.

*Size:* S.

**Definition of done**
- [x] `test_keygen_matrix_live` in `tests/integration/` with the label
      `integration`; no `EHEM_ALLOW_DISRUPTIVE` needed; exit 77 without the
      target; `tests/disruptive/` declares the other four.
- [x] `./dev test it` passes no pace unless `EHEM_TEST_PACE_MS` is set;
      `./dev help` and the comments say so.
- [x] Builds clean (gcc, clang, `--openssl`); `./dev ci` green.
- [x] `./dev test it --virtual` green (the matrix included, unpaced) and
      `./dev test it -d --virtual` runs four disruptive tests, green.
- [x] REQ-TEST-004 rev 6 criterion ticked; REQ-NET-006 rev 3 recorded;
      docs (README, tests/README, ARCHITECTURE §9 / §11 / §12,
      KNOWN-ISSUES) consistent.
