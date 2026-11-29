---
id: STEP-M14-287
title: "The unit suite green on the Windows wolfSSL legs and in the release job's Release builds — test_hpke_ref runs wolfCrypt's global init (MSYS2 wolfSSL 5.9.4's RNG crashed without it), the shim's ECDSA verify reports a curve the wolfSSL build lacks as EHEM_ERR_UNSUPPORTED (MSYS2's and the release's wolfSSL have no secp256k1), test_secret_wire's harness self-check survives -O3"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: ["bcef593", "1a5e7af", "7a3cf34", "08087d7"]   # inserted; start; the fixes (test_hpke_ref's global init, the wolfSSL shim's curve check + test_crypto's secp256k1 NOTE, test_secret_wire's -O3 harness) and the replay of record; the record's notes key restored with the push-run evidence; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-29, CI run 46268968538 (the user's push of ci-live, 64e3411): 'Windows (MinGW)', '… shared-only' and '… static-only' red in ctest -L unit — test_hpke_ref 7 of 9 cases 'Test failed with exception: (11)' (A.1 / A.2 / A.3 / A.6, X448 RFC 7748, the EC helpers, the round trips; test_aead_opens and test_sizes_and_limits passed) and test_crypto test_ecdsa_verify_raw_curves '10 != 0' at test_crypto.c:402 after 'ECDSA raw r||s: secp256k1'; MSYS2 mingw-w64-ucrt-x86_64-wolfssl-5.9.4-1 (options.h: HAVE_ECC_KOBLITZ undefined, no WOLF_CRYPTO_CB — the DLL exports no wc_CryptoCb_*); the OpenSSL Windows leg and the six Linux legs green (gh run view --log-failed, scratchpad step-m14-290/push-run-failed.log)."
    - "2026-11-29, reproduction on Linux against the release prefix's wolfSSL 5.7.2 (deps/, no HAVE_ECC_KOBLITZ; LD_LIBRARY_PATH=deps/lib, ldd checked) at 1a5e7af: test_crypto fails at test_crypto.c:402 with 0xa on secp256k1; with the fix 53/53 (Debug), the NOTE line printed for secp256k1, P-256 / P-384 / P-521 verified (scratchpad step-m14-287/)."
    - "2026-11-29, test_secret_wire in Release (-O3): at 1a5e7af test_harness_detects_leaks fails (test_secret_wire.c:1746, log_has(m, 16)) with gcc on both backends and in package.sh's runs; clang passes; with only -fno-builtin-* it still fails with gcc (the leaf attribute), with only the volatile state it fails at the marker copy (test_secret_wire.c:1750); with both: green with gcc and clang, wolfSSL and OpenSSL (scratchpad step-m14-287/q-*)."
    - "2026-11-29 14:13-14:18Z, the fixed tree (scratchpad step-m14-287/verify.sh, verify.out): ./dev ci gcc 53/53 + clang 53/53, ./dev ci --openssl gcc 53/53 + clang 53/53, ./dev test asan 53/53, ./dev test asan --openssl 53/53; scripts/release/package.sh on Linux — dynamic (deps/ wolfSSL 5.7.2 shared, Release) unit 53/53, the tls-probe classifier, the library package smoke, SHA256SUMS; static (deps-openssl/ OpenSSL 3.5.9, Release) unit 52/52, the same; a Release configure against the system wolfSSL 5.6.6 and OpenSSL 3.0.13: unit 53/53 each; GCC 16.2.0 over every compile command (Release -O3: 134 / 134, Debug -fsyntax-only and -O2: 268 / 268) of both backends: 0 warnings; MinGW cross build of the four Windows legs in Debug and in Release: 84 executables each, 0 warnings."
    - "2026-11-29 14:19:06-14:45:30Z, the STEP-M14-290 replay of the fixed tree (identity c07c2defccca1121fc1f5e7c1f21f27c4c04414e58d86d571bda715d9efa174f): policy 0x0 green in 791 s, 0x7 in 793 s (integration 669 / 671 s, disruptive 75 / 76 s, disposable 25 s each), no skipped test, the leak check clean."
    - "2026-11-29, CI run 46277243834 (the user's second push of ci-live, 7a3cf34, 2026-11-29 15:14Z): every unit leg green — 'Windows (MinGW)', 'Windows (MinGW, shared-only)', 'Windows (MinGW, static-only)' (MSYS2 wolfSSL 5.9.4, GCC 16.2.0), 'Windows (MinGW, OpenSSL)', the six Linux legs (ubuntu-latest: gcc 15.2.0, clang 21.1.8); the live job skipped; the dispatched run on the same commit, 46277961234, green on every unit leg too."
  notes: "Three fixes, all test-side but one shim branch: (1) tests/unit/test_hpke_ref.c calls ehem_global_init() / ehem_global_cleanup() around the cmocka run (wolfCrypt_Init — the RNG's global mutex; the crash was Windows-only); (2) src/crypto_shim_wolfssl.c ehem_ecdsa_verify returns EHEM_ERR_UNSUPPORTED when wc_ecc_get_curve_idx(curve_id) < 0, before any import, and tests/unit/test_crypto.c accepts that for secp256k1 only (a NOTE line); (3) tests/unit/test_secret_wire.c: the wrappers' state volatile, tests/unit/CMakeLists.txt: -fno-builtin-malloc/-realloc/-free for that target. Found: (1) and (2) by the user's first push (CI run 46268968538), (2) also in the release prefix's wolfSSL 5.7.2 and (3) by the lead's run of scripts/release/package.sh — both would have failed the release job's unit runs at the v2.0.0-rc1 tag. The record's notes key was restored after the fix commit dropped it."
reopened: []
cancelled: null
---

**Goal:** `ctest -L unit` green on the three wolfSSL Windows legs of
`ci.yml` (default, shared-only, static-only) against MSYS2's wolfSSL 5.9.4,
and in the release job's Release builds (`scripts/release/package.sh`,
both variants).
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

- **The same secp256k1 failure in the release builds** (found by the
  lead's reproduction, 2026-11-29): the release prefix's wolfSSL 5.7.2
  (`deps/`, scripts/release/build-deps.sh) has no `HAVE_ECC_KOBLITZ`
  either — test_crypto.c:402 fails there with `0xa` at HEAD (reproduced on
  Linux against `deps/`), so `package.sh`'s unit run of the `-shared`
  package would have failed at the `v2.0.0-rc1` tag. The fix above covers
  it.
- **`test_secret_wire` `test_harness_detects_leaks`** (STEP-M14-190) fails
  in every Release (`-O3`) build — the release job's unit runs, both
  backends, gcc (clang passes): the harness's own malloc / free cases see
  no logged block. Two optimizer facts: GCC treats `free` / `realloc` as
  builtins and deletes the marker `memcpy` into a block that is freed next
  (a dead store); and glibc declares them `__THROW` (GCC's `leaf`: no
  access to this file's statics), so GCC drops the window's `g_armed = 1`
  before a direct `free()` and keeps `g_log_len` at 0 across it. Fix:
  `-fno-builtin-malloc -fno-builtin-realloc -fno-builtin-free` for this
  test's target, and the wrappers' state (`g_armed`, `g_log_len`,
  `g_log_overflow`, `g_released`, `g_moved`) `volatile` — each alone still
  fails (checked). The SDK's code is unchanged: in a Release build an
  elided write before a free is a secret that never reached the heap.

No Windows host here (no wine): the local proof is the Linux matrix, the
release script on Linux and the MinGW cross build; the next push run is
the Windows proof.

*Size:* S.

**Definition of done**
- [x] `tests/unit/test_hpke_ref.c`: `ehem_global_init()` before the run,
      `ehem_global_cleanup()` after, with the reason in a comment.
- [x] `src/crypto_shim_wolfssl.c`: a curve the build lacks →
      `EHEM_ERR_UNSUPPORTED` before any import; `tests/unit/test_crypto.c`
      accepts it for secp256k1 only (a NOTE line), the other curves
      unchanged.
- [x] `./dev ci` (gcc + clang), `./dev ci --openssl`, `./dev test asan`
      green; GCC 16 over the changed files (Debug and Release) clean; the
      MinGW cross build of the four Windows legs links.
- [x] `tests/unit/test_secret_wire.c` / `tests/unit/CMakeLists.txt`: the
      volatile wrapper state and the `-fno-builtin-*` options, each with
      its reason; `scripts/release/package.sh` on Linux, both variants
      (`deps/` wolfSSL 5.7.2 shared, `deps-openssl/` OpenSSL 3.5.9 static):
      the Release unit run green; a Release unit run against the system
      wolfSSL and OpenSSL green.
- [x] The STEP-M14-290 replay of the final tree green (the shim is in the
      live job's build). — 2026-11-29: evidence.tests[4].
- [x] The next push run of `ci-live`: every `unit` leg green, the three
      wolfSSL Windows legs included (run id); REQ-OPS-001's evidence note;
      TRACE regenerated.
      — 2026-11-29: run 46277243834 (evidence.tests[5]); REQ-OPS-001's note
      (rev 4).
