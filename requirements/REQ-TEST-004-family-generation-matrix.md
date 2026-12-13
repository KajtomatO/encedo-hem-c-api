---
id: REQ-TEST-004
title: Per-family generation matrix — every fw create type exercised live
status: verified
priority: must
revision: 8   # 2026-12-13 (STEP-M14-310 done): needs-reverify → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 7: 2026-12-13 (record only, STEP-M14-311 done): the rev-6 criterion ticked (f2f6d5f; the virtual HEM unpaced: integration 30/30 with the matrix, disruptive 4/4); status needs-reverify until STEP-M14-310, which also implements this REQ, is done. Rev 6: 2026-12-13 (STEP-M14-311; the placement decision this REQ's physical criterion left to the physical validation — the user's decision of 2026-12-13, "Ok" to "the keygen matrix's `disruptive` label could go"): MEANING CHANGE of the suite placement — the matrix runs under the `integration` label (no `EHEM_ALLOW_DISRUPTIVE`), because the fw 1.2.2 stall did not recur on the physical 1.3.1 device (unpaced and paced, STEP-M14-310); the physical criterion ticked; a rev-6 criterion added; implemented → needs-reverify until STEP-M14-311 is done. Rev 5: 2026-11-27 (STEP-M14-100 done): needs-reverify → implemented — its steps 050 and 100 are done (c20a285: 24 types incl. SHA1, raw ECDSA sign leg, the get flag-set record — the matrix green on the virtual HEM); the physical criterion is carried by STEP-M14-310. Rev 4: 2026-11-26 (M14): meaning change — the matrix covers the 24 types firmware 1.3.1 creates (SHA1 added); the ECDSA sign leg checks a raw r||s signature of exactly the classifier's sig_len and verifies it locally in raw form; the get leg checks the flag-set record (type equal to the list's, the created label, created / updated); the absence check expects 404; placement stays `disruptive` (the stall history is the physical 1.2.2 device's) and the matrix runs explicitly at every virtual-HEM gate and at the physical validation; the 1.2.2 records move to History; verified → needs-reverify until STEP-M14-050 (raw sign leg) and STEP-M14-100 (vocabulary, get record). Rev 3 = 2026-08-06 (M8 gate): `disruptive` placement; rev 2 = the 21 → 23 type-count fix
source: ARCHITECTURE.md §11 (M5 gate); user decision 2026-07-16 (M5 decomposition); firmware v1.2.2 api_keymgmt.c:866-963 (create type vocabulary, ground truth per REQ-MGMT §8); approved 2026-07-16; rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D6 (ECDSA raw r||s; the crypto shim's local ehem_ecdsa_verify takes raw r||s; sig_len), D16 (24 creatable types with SHA1; get returns the flag-set record) and D20 (keygen matrix stays `disruptive`, run explicitly at the gates on the virtual HEM) of the M14 decomposition; rev 6 2026-12-13: the user's decision after the physical 1.3.1 runs (STEP-M14-310: no stall; KNOWN-ISSUES "Device stalls/hangs", re-test paragraph); ARCHITECTURE.md §11 M14 phases 2-3 and 7-8; OAS 1.3.1 436 (raw r||s), 4742-4760 (resulting flags per type; NIST keys without a mode have none), 11227-11241 (type / mode table), 11417-11420 (24 type names), 11949-11953 (signature sizes), 4627-4630 (get of a deleted KID → 404) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:1410-1418 (SHA1) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items keygen-matrix-1-3-1, keytype-ecdsa-raw) and classic study (item ecdsa-raw-rs; tests/disruptive/test_keygen_matrix_live.c:41, :59-93, :282-305); baseline run 2026-11-26 on the virtual HEM (the disruptive label was not run; test_sign_live received 64-byte P-256 and 96-byte P-384 raw signatures)
depends_on: ["REQ-KEY-001", "REQ-KEY-003", "REQ-KEY-004", "REQ-KEY-005", "REQ-KEY-006", "REQ-OPS-001", "REQ-TEST-002", "REQ-TEST-003", "REQ-TEST-008"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Per-family generation matrix — every fw create type exercised live

The live suite SHALL include a per-family generation matrix test that,
for **every** key type firmware 1.3.1's create endpoint accepts (OAS
11417-11420 — 24 types: `SECP256R1/384R1/521R1/256K1`, `CURVE25519/448`,
`ED25519/448`, `SHA2-256/384/512`, `SHA3-256/384/512`, `SHA1`,
`AES128/192/256`, `MLKEM512/768/1024`, `MLDSA44/65/87`), performs the
cycle create → list → get and classify → sign and verify locally (where
the family is ExDSA-capable) → delete.

1. **create** with an `EHEMTEST`-prefixed label (REQ-TEST-003); the four
   NIST-P/K types are created with mode `ECDH,ExDSA` (on 1.3.1 a SECP* key
   without a mode has no usage flag at all, OAS 4743-4746, and the sign leg
   needs `ExDSA`);
2. **list** (full paginated walk, REQ-KEY-001) — the new kid is present
   and its flag-set `type` string is captured;
3. **get** (REQ-KEY-003) — the flag-set record: `type` equals the list
   entry's, the label equals the created label, `created` and `updated`
   are present; REQ-KEY-006 classification cross-check — the family
   matches the created type and the public material length matches the
   classifier's `pubkey_len` for the asymmetric families (symmetric
   families, `SHA1` included, return no material);
4. **sign + local verify** (REQ-OPS-001 + crypto shim) — only for the
   ExDSA-capable families (NIST-P/K ×4, ED25519, ED448): the signature is
   exactly the classifier's `sig_len` bytes (ECDSA raw `r || s`: 64 / 96 /
   132 / 64; Ed25519 64; Ed448 114) and verifies locally against the get
   pubkey — ECDSA through the shim's raw-form `ehem_ecdsa_verify`
   (decision D6), Ed448 through `ehem_ed448_verify` (NOT_COMPILED_IN →
   `EHEM_ERR_UNSUPPORTED`, recorded, not failed);
5. **delete** (REQ-KEY-004) → absence check (a get of the kid →
   `EHEM_ERR_NOT_FOUND`, http_status 404).

The matrix runs sequentially with **at most one matrix key alive at a
time** (repo capacity is small), and cleanup failures fail the test
(REQ-TEST-003). Its other "use" legs (HMAC, cipher, OTP with the `SHA1`
seed, ML-KEM, ML-DSA, ECDH) belong to the operation REQs' own live tests,
not to the matrix.

**Suite placement (rev 6, user decision 2026-12-13):** the matrix runs
under the **`integration`** CTest label, with the rest of the live suite:
it needs `EHEM_TEST_URL` and `EHEM_TEST_PASSPHRASE` only (exit 77 without
them), not `EHEM_ALLOW_DISRUPTIVE`. The physical 1.3.1 device ran it
without a stall, unpaced, three times — the last alone, right after the
full suite had run unpaced, paced and unpaced again (STEP-M14-310) — so
the reason for the `disruptive` label below is history. Each run leaves
24 deleted records in the append-only key store until a reclaim
(REQ-SYS-017), against about 200 per integration run (643 reclaimed after
three runs, 2026-12-05).

*History of the placement (rev 3, M8 gate, user decision 2026-08-06;
kept by rev 4 and 5):* the matrix ran under the `disruptive` CTest label,
not `integration`. On the physical fw 1.2.2 device it reproducibly
HARD-STALLED the firmware — 4/4 that day, including alone on a freshly
power-cycled, orphan-free, otherwise idle device (died in the FIRST
family's sign; near-identical ops in test_sign_live passed minutes
earlier) — and recovery was a physical power-cycle, the definition of
disruptive here (fw 1.2.2, history; the KNOWN-ISSUES stall entry has the
full record). Rev 4: the virtual HEM has no such history, but the label
stayed until the physical 1.3.1 device had run the matrix (STEP-M14-310);
until then it ran **explicitly** at every virtual-HEM gate
(`./dev test it -d --virtual`, which selects the `disruptive` label and
sets `EHEM_ALLOW_DISRUPTIVE=1`; REQ-BUILD-004) and is reported with the
gate's evidence. ML-KEM / ML-DSA key generation is slow; the per-operation
timeout of 120 s stays.

**Rationale:** this is the substance of the M5 gate ("generate → list →
sign where ExDSA-capable → delete cycle per family on the real device",
§11 wording per the 2026-07-16 decomposition). The exdsa sign leg cannot
apply to AES/HMAC/ML-KEM/ML-DSA/X25519/X448 — their "use" operations
(HMAC, cipher, encaps/decaps, ML-DSA sign, ECDH) arrive at M6, which
extends the use leg. The flag-set capture closes REQ-KEY-006's open
vocabulary criterion. Firmware-vocabulary ground truth beats the doc:
unknown types are device 400, repo failure 406.

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.3.1 creates
24 types — `SHA1`, a 20-byte HOTP / TOTP seed, is new (OAS 4757-4758,
11417-11420; api_keymgmt.c:1410-1418) — so the matrix gains one row. The
ECDSA sign leg changes format: 1.3.x returns raw `r || s` of a fixed
length (OAS 436, 11949-11953), and the matrix's DER assertions
(`sig[0] == 0x30`, a DER verify) would fail on every NIST row; the leg now
asserts the exact length and verifies the raw form locally (user decision
D6). get returns the same flag-set record as list (REQ-KEY-003), which the
get leg now checks instead of the 1.2.2 bare name. A deleted kid answers
404 (OAS 4627-4630). The 1.3.1 mode variants (`ECDH_RAW`, `HPKE`, no mode)
are checked by REQ-KEY-005's live criteria, so the matrix stays one row per
type. The `disruptive` placement is kept as decision D20 records: the
stall evidence is the physical 1.2.2 device's, and the decision to move the
matrix to `integration` belongs to the physical validation. The live
firmware gate (REQ-TEST-008) refuses a target that is not 1.3.x before the
matrix runs.

**Acceptance criteria:**
- [x] Rev 4: the matrix is table-driven and covers exactly the 24
      firmware 1.3.1 create types (`SHA1` added, a symmetric row with no
      sign leg); adding a future type is a one-row change; the file header
      names firmware 1.3.1 as the vocabulary source.
      — 2026-11-27 (STEP-M14-100): tests/disruptive/test_keygen_matrix_live.c
      `MATRIX[]` — 24 rows, the `SHA1` row (`EHEM_KEY_FAMILY_HMAC_SHA1`,
      symmetric, `SIG_NONE`) after SHA3-512; the file header and the table
      comment name the 24 KeymgmtTypeName values of firmware 1.3.1 (OAS
      11417-11420) — the "fw v1.2.2 vocabulary" text is gone. No row count
      is written in the test: `test_family_matrix` first runs
      `assert_matrix_shape` (no type string or family in two rows; every
      family of the classifier's enum that a create type produces — all
      but UNKNOWN, CERT and DER_PKEY, 24 today — has a row), so a new type
      is one row once the SDK classifies it. Proven offline against the
      table (scratchpad step-m14-100/shape/shape.log): the real table → 24
      rows OK; the SHA1 row dropped → "no MATRIX row for the family SHA1";
      the AES128 row doubled → "rows 15 (AES128) and 16 (AES128) repeat a
      type or family".
- [x] Sequential create→…→delete with ≤ 1 matrix key alive; a mid-cycle
      failure still attempts deletion of the live key before failing
      (no stranded `EHEMTEST` keys on a green-or-red run). — run_row deletes
      + untracks before the next row; teardown ehem_test_cleanup deletes any
      still-tracked key pass-or-fail; verified across the flaky-device runs
      (no EHEMTEST leftovers after a mid-run failure) (re-prove on fw 1.3.1,
      virtual HEM).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, under the hem.lock: the
      green run (24 rows, 10:23-10:24Z) left no `EHEMTEST` record (a
      read-only list check after it: the store held its 2 system records);
      a failure-injection run from a scratch copy of the tree whose
      SECP521R1 row expects the wrong family (scratchpad step-m14-100/mut,
      10:25:18-10:25:36Z) failed at the get-leg classification of row 3
      after create / list / get — and its teardown deleted the live key:
      the check after it again found no `EHEMTEST` record. Rows 1-2 had
      deleted theirs before row 3 was created (≤ 1 key alive).
- [x] Rev 4, sign leg: the six ExDSA-capable families sign; every ECDSA
      signature is exactly 64 / 96 / 132 / 64 bytes (SECP256R1 / 384R1 /
      521R1 / 256K1, equal to the classifier's `sig_len`) and verifies
      locally in raw form; Ed25519 (64 B) and Ed448 (114 B) verify locally;
      no DER check remains in the test.
      — 2026-11-27 (STEP-M14-050): tests/disruptive/test_keygen_matrix_live.c
      asserts `sig_len == info.sig_len` for every signing row and verifies
      ECDSA through the raw-form `ehem_ecdsa_verify` (the `sig[0] == 0x30`
      and `<= sig_max_len` checks removed; grep finds no DER check). Live on
      `v1.3.1-sim`, the matrix alone under the lock
      (`EHEM_ALLOW_DISRUPTIVE=1`, wolfSSL build, 89 s, 07:58-08:00Z):
      SECP256R1 / 384R1 / 521R1 / 256K1 (mode `ECDH,ExDSA`) 64 / 96 / 132 /
      64 B, ED25519 64 B, ED448 114 B, each verified locally (no
      `UNSUPPORTED`); all 23 rows of the current table green. The 24-type
      table, the get-record leg and the full rev-4 run are STEP-M14-100's.
- [x] Rev 4, get leg: for every row the get `type` equals the list `type`,
      the label equals the created label, `created` and `updated` are
      present, the family classifies to the row's family, and the
      asymmetric rows' pubkey length equals `pubkey_len`.
      — 2026-11-27 (STEP-M14-100): `run_row` step 3 asserts get `type` ==
      the list entry's, get label == list label == the created label,
      `created` / `updated` > 0 and equal to the list entry's, the family,
      `der` NULL, the asymmetric rows' `pubkey_len` == the classifier's
      (nonzero), the symmetric rows (SHA1 included) without `pubkey`;
      step 5 asserts the get of the deleted kid → NOT_FOUND / 404 (the
      list-absence walk it replaces). All 24 rows green in the run below.
- [x] Rev 4, live on the virtual HEM: the full matrix is green — all 24
      types create → list → get/classify → sign (where ExDSA) → delete →
      404 — run explicitly (`./dev test it -d --virtual`); the 24 list
      `type` strings are recorded into REQ-KEY-006's rev 2 live criterion
      and any difference from OAS 11227-11241 into
      docs/FW-1.3.1-DIFFERENCES.md; the run time is recorded.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_keygen_matrix_live run
      explicitly and alone — `EHEM_ALLOW_DISRUPTIVE=1` with the virtual
      HEM's `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE`, under the hem.lock,
      wolfSSL build, 10:23:00-10:24:32Z, the test's own clock 89 s: 24 / 24
      rows create → list → get / classify → sign (six rows: 64 / 96 / 132 /
      64 / 64 / 114 B = `sig_len`, verified locally, no UNSUPPORTED) →
      delete → 404. The 24 strings are in REQ-KEY-006's rev 2 live
      criterion; no difference from the OAS (the differences log row
      "create vocabulary — the 24 type strings"). The other two disruptive
      binaries were not run; no wipe / init. Re-run the same way after the
      shape guard replaced the count assert (11:08:49-11:10:21Z, the test's
      clock 89 s): 24 / 24 green, the same strings and signature lengths;
      no `EHEMTEST` record left.
- [x] Physical validation (STEP-M14-310): the full matrix is green on the
      physical 1.3.1 device; whether the 1.2.2 stall recurs is recorded
      here and in KNOWN-ISSUES, and the placement (`disruptive` or
      `integration`) is decided then and recorded as a revision of this
      REQ.
      — STEP-M14-310, two physical PPAs rev 2.2 on v2.0.0-rc1's tree,
      `EHEM_ALLOW_DISRUPTIVE=1`, all 24 rows create → list → get / classify
      → sign (64 / 96 / 132 / 64 / 64 / 114 B, verified locally) → delete
      → 404: on the 1.3.1 DIAG image 2026-12-05 (the disruptive label, 48
      s) and on the 1.3.1 release image 2026-12-11 (the disruptive label,
      45 s) and 2026-12-12 (alone and unpaced, right after
      three back-to-back integration runs — unpaced 554 s, paced 830 s,
      unpaced 574 s — 49 s; uptime on without a reset, `fls` 0, no
      `FAULT_RESET` in the readable audit files). No stall: recorded in
      KNOWN-ISSUES ("Device stalls/hangs", re-test paragraph). Placement:
      the user's decision of 2026-12-13 — `integration` (rev 6).
- [x] Rev 6: `test_keygen_matrix_live` lives in `tests/integration/`,
      carries the CTest label `integration` (not `disruptive`), skips with
      77 without `EHEM_TEST_URL` or `EHEM_TEST_PASSPHRASE` and needs no
      `EHEM_ALLOW_DISRUPTIVE`; the `integration` label is green with it on
      the virtual HEM (`./dev test it --virtual`), and the `disruptive`
      label runs the other four tests.
      — 2026-12-13 (STEP-M14-311, f2f6d5f): `git mv` to
      tests/integration/; tests/integration/CMakeLists.txt declares it
      with `LABELS integration`, tests/disruptive/CMakeLists.txt no longer
      does (`ctest -N -L disruptive`: test_storage_live,
      test_notify_register_live, test_defrag_start_live, test_reboot_live);
      `main()` calls ehem_require_test_url() and checks the passphrase
      (the binary without `EHEM_TEST_URL`: exit 77, no request). gcc,
      clang and `--openssl` builds clean; `./dev ci` 54/54 on gcc and
      clang. On the hosted virtual HEM (`v1.3.1-sim`, under the hem.lock,
      00:11-00:24Z, `EHEM_TEST_REPEAT=1 ./dev test it -d --virtual`, no
      `EHEM_TEST_PACE_MS` — unpaced): `integration` 30/30 (772 s;
      test_keygen_matrix_live passed in 59.8 s), `disruptive` 4/4 (27 s).

**History (fw 1.2.2, SDK ≤ 1.2.1):** the 1.2.2 vocabulary
(api_keymgmt.c:866-963) had 23 types; the NIST keys defaulted to
ECDH-only (python OQ-19), and get returned bare algorithm names for the
asymmetric families.
- [x] The matrix is table-driven and covers exactly the 23 fw v1.2.2
      types; adding a future type is a one-row change. — MATRIX[] in
      test_keygen_matrix_live.c, 23 rows, one struct per type.
- [x] Sign leg: signatures from all six ExDSA-capable families verify
      locally via the crypto shim (Ed448 via `ehem_ed448_verify`;
      NOT_COMPILED_IN → EHEM_ERR_UNSUPPORTED, recorded-not-failed). — LIVE
      2026-07-17: SECP256R1 71B, SECP384R1 102B, SECP521R1 138B, SECP256K1
      71B (DER, each ≤ classifier max), ED25519 64B, ED448 114B — all
      verified locally against the device-exported pubkeys.
- [x] RESOLVED (live): the observed flag-set strings for AES/HMAC/MLKEM/
      MLDSA are recorded into REQ-KEY-006 (its open criterion, now closed);
      the new `PQC` token needed NO parser change (tolerant walk).
- [x] RESOLVED (live): full matrix green against the dev device — all 23
      families create → list → get/classify → sign(where ExDSA) → delete.
      Classifier pubkey_len cross-checks matched the wire for every
      asymmetric family (33/49/67/33/32/57/32/56; ML-KEM 800/1184/1568;
      ML-DSA 1312/1952/2592). Run ~142 s; the dev device's intermittent
      reachability (bounces, TCP-close per response) required the test's
      per-op transient-network retry to complete a stable run.
