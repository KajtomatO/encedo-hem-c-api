---
id: STEP-M14-311
title: "Test defaults after the physical 1.3.1 re-tests — `./dev test it` unpaced by default, the keygen matrix in the `integration` label (REQ-TEST-004 rev 6, REQ-NET-006 rev 3)"
milestone: M14
implements: ["REQ-TEST-004", "REQ-NET-006"]
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#12-risks--open-questions"]
depends_on: ["STEP-M14-300"]
evidence:
  commits: []
  tests: []
  notes: "User 2026-12-13, answering the STEP-M14-310 report ('with no stall on 1.3.1, ./dev's 150 ms pacing and the keygen matrix's disruptive label could go. That's your call, and it's tied to the REQ-TEST-004 placement decision'): '2.) Ok'. REQ-TEST-004's physical criterion left the placement to the physical validation (rev 4: 'decided then and recorded as a revision of this REQ'), and ARCHITECTURE §9 kept the matrix in `disruptive` 'until the physical 1.3.1 device has run it'. Impact (§6.2, the user's decision): REQ-TEST-004 rev 6 (meaning change of the placement; needs-reverify until this step is done); REQ-NET-006 rev 3 (record only — the `./dev` default is description, the option and its criteria are unchanged); ARCHITECTURE §9 (the disruptive class), §11 M14 (the CI live job's label list) and §12 risk 10 (the key-store growth note) follow; tests/README.md, README.md, KNOWN-ISSUES.md, dev, tests/support/integration_env.h (a comment) follow. Done steps: STEP-M14-100 (the matrix) and STEP-M14-290 (the CI live job) are not reopened — the test's body does not change, and ci.yml runs `integration` and `disruptive` on the same module, so the matrix still runs in the live job (now in its `integration` step). ci.yml is not edited: it sets EHEM_TEST_PACE_MS '0' explicitly, which stays correct; its comment on the 150 ms test pace (ci.yml:236-238) is left for the user. `EHEM_TEST_REPEAT`'s 3 attempts are not part of the decision and stay."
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
- [ ] `test_keygen_matrix_live` in `tests/integration/` with the label
      `integration`; no `EHEM_ALLOW_DISRUPTIVE` needed; exit 77 without the
      target; `tests/disruptive/` declares the other four.
- [ ] `./dev test it` passes no pace unless `EHEM_TEST_PACE_MS` is set;
      `./dev help` and the comments say so.
- [ ] Builds clean (gcc, clang, `--openssl`); `./dev ci` green.
- [ ] `./dev test it --virtual` green (the matrix included, unpaced) and
      `./dev test it -d --virtual` runs four disruptive tests, green.
- [ ] REQ-TEST-004 rev 6 criterion ticked; REQ-NET-006 rev 3 recorded;
      docs (README, tests/README, ARCHITECTURE §9 / §11 / §12,
      KNOWN-ISSUES) consistent.
