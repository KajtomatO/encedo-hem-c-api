---
id: STEP-M14-287
title: "The Windows wolfSSL unit legs green again — test_hpke_ref runs wolfCrypt's global init (MSYS2 wolfSSL 5.9.4's RNG crashed without it), and the shim's ECDSA verify reports a curve the wolfSSL build lacks as EHEM_ERR_UNSUPPORTED (MSYS2's has no secp256k1)"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ctest -L unit` green on the three wolfSSL Windows legs of
`ci.yml` (default, shared-only, static-only) against MSYS2's wolfSSL 5.9.4.
Inserted by the lead on 2026-11-29 after the user's push of `ci-live`
(CI run 46268968538): a chore, two test-side defects of earlier M14 steps,
no change to any public behaviour.

**Notes:** the push run was the first CI run since 1.2.1 (2026-11-03), so
M14's new unit tests met MSYS2's wolfSSL for the first time. On all three
legs (`Windows (MinGW)`, `shared-only`, `static-only`) two tests failed;
the OpenSSL Windows leg and every Linux leg were green:

- **`test_hpke_ref`** (STEP-M14-230): 7 of 9 cases end with cmocka's
  "exception (11)" (a crash): RFC 9180 A.1 / A.2 / A.3 / A.6, X448 RFC 7748,
  the EC helpers, the round trips. Each of them reaches wolfCrypt's RNG —
  `ref_random` (`wc_InitRng`), X25519 through `wc_curve25519_generic`
  (blinding, default from wolfSSL 5.8.2), the ECC calls
  (`ECC_TIMING_RESISTANT`); the two cases that pass (`test_aead_opens`,
  `test_sizes_and_limits`) do not. The test's `main()` runs no
  `ehem_global_init()`, so `wolfCrypt_Init()` never runs and the RNG's
  global mutex is uninitialised — on Windows an access violation, on
  Linux's zero-initialised pthread mutex nothing. test_crypto.c:618-619
  documents the same crash and calls `ehem_global_init()`. MSYS2's
  `options.h` was checked for hidden layout options of the stack-allocated
  `curve448_key` / `ecc_key` of `tests/support/crypto_ref_wolfssl.c`: no
  `WOLF_CRYPTO_CB` (the DLL exports no `wc_CryptoCb_*`), no async;
  `ECC_TIMING_RESISTANT` is visible — those layouts match. Fix: the
  test's `main()` calls `ehem_global_init()` / `ehem_global_cleanup()`
  around the run, as test_crypto does.
- **`test_crypto` `test_ecdsa_verify_raw_curves`** (STEP-M14-050): on
  secp256k1, `ehem_ecdsa_verify` returns `EHEM_ERR_PROTOCOL` (rc 10,
  test_crypto.c:402) — MSYS2's wolfSSL is built without
  `HAVE_ECC_KOBLITZ`, so `wc_ecc_import_x963_ex(…, ECC_SECP256K1)` fails,
  and the shim reports every import failure but `NOT_COMPILED_IN` as a
  protocol error. Fix: the wolfSSL shim asks `wc_ecc_get_curve_idx()`
  first and returns `EHEM_ERR_UNSUPPORTED` for a curve the build does not
  have — what it already returns for a compressed point without
  `HAVE_COMP_KEY` ("this build can't", not "bad input"); the test accepts
  `EHEM_ERR_UNSUPPORTED` for secp256k1 only (an optional wolfSSL curve),
  printing a NOTE, and still requires P-256 / P-384 / P-521 everywhere.
  `ehem_ecdsa_verify` is the shim's test-use verify (no public API calls
  it; REQ-OPS-001's criterion "green on wolfSSL and OpenSSL" was proven on
  the Linux backends, whose wolfSSL has secp256k1 — a dated note there).

No Windows host here (no wine): the local proof is the Linux matrix and
the MinGW cross build; the next push run is the Windows proof.

*Size:* S.

**Definition of done**
- [ ] `tests/unit/test_hpke_ref.c`: `ehem_global_init()` before the run,
      `ehem_global_cleanup()` after, with the reason in a comment.
- [ ] `src/crypto_shim_wolfssl.c`: a curve the build lacks →
      `EHEM_ERR_UNSUPPORTED` before any import; `tests/unit/test_crypto.c`
      accepts it for secp256k1 only (a NOTE line), the other curves
      unchanged.
- [ ] `./dev ci` (gcc + clang), `./dev ci --openssl`, `./dev test asan`
      green; GCC 16 over the changed files (Debug and Release) clean; the
      MinGW cross build of the four Windows legs links.
- [ ] The STEP-M14-290 replay of the final tree green (the shim is in the
      live job's build).
- [ ] The next push run of `ci-live`: every `unit` leg green, the three
      wolfSSL Windows legs included (run id); REQ-OPS-001's evidence note;
      TRACE regenerated.
