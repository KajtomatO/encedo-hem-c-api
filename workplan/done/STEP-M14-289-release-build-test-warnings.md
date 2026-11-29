---
id: STEP-M14-289
title: "Two M14 tests build in a Release configure — test_kdf.c checks its snprintf (-Wformat-truncation) and test_keymgmt_search_live.c fills its 128-byte descr without the vectorised overrun warning (-Wstringop-overflow)"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: ["348aa35", "38047f4", "f649925"]   # inserted; start; the two test fixes (test_kdf's checked snprintf, test_keymgmt_search_live's descr fill) and the final STEP-M14-290 replay recorded; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-29, before the fix (scratchpad gcc16/, conda-forge gcc 16.2.0-7 via micromamba; gcc16_check.py replays every compile command): GCC 16 over a Release configure (-O3 -DNDEBUG, the project's -Werror) of both backends — 134 compiles each, 2 failing: tests/unit/test_kdf.c:114 (-Werror=format-truncation=, '%s' directive output may be truncated writing up to 199 bytes into a region of size 120) and tests/integration/test_keymgmt_search_live.c:146 (-Werror=stringop-overflow=, writing 16 bytes into a region of size 10, offset [118, 128] into descr128); the host GCC 13 fails both files the same way; GCC 16 over the Debug configures: test_kdf.c fails at -O2 only, -fsyntax-only clean."
    - "2026-11-29 12:55-12:59Z, after the fix (scratchpad step-m14-289/verify.sh, verify.out): GCC 16.2.0 and GCC 13 over the Release configure, wolfSSL and OpenSSL — 134 / 134 compiles each, 0 with a warning or error; GCC 16 over the Debug configures (-fsyntax-only and -O2) — 268 / 268 each, 0; ./dev ci gcc 53/53 + clang 53/53, ./dev ci --openssl gcc 53/53 + clang 53/53, ./dev test asan 53/53 (test_kdf green); MinGW cross build in Release against the MSYS2 packages (OpenSSL 4.1.0): the default, shared-only, static-only and OpenSSL legs each link 84 executables with 0 warnings."
    - "2026-11-29 13:00:28-13:26:51Z, the STEP-M14-290 replay of the final tree (identity 94d2be737d5397f4e493c8ad99dbff6331d997733d99e92abad07e52797e2b15), local hem-playground modules: test_keymgmt_search_live passed on policy 0x0 (28.43 s) and 0x7 (28.06 s) — the 128-byte descr key created and found by its prefix as before."
  notes: "test_kdf.c okm_reply: the snprintf result is asserted (>= 0 and < cap) — -Wformat-truncation=1 warns about calls whose result is unused; a cut reply would now fail the test instead of testing a truncated body. test_keymgmt_search_live.c: the 128 bytes are filled with 0x80 + i % 64 first, then the \"S128:<label>:\" prefix (snprintf into a 48-byte buffer, its length asserted) is copied over the start — the same 128 bytes as before. Why it was missed: the CI legs and ./dev ci configure without a build type (the project default Debug, -O0); only release.yml's package jobs build the unit suite in Release (scripts/release/package.sh:117), first at the v2.0.0-rc1 tag. A Release leg in ci.yml is a candidate for the user (not added here)."
reopened: []
cancelled: null
---

**Goal:** every translation unit, the tests included, compiles under the
project's `-Werror` in a `-DCMAKE_BUILD_TYPE=Release` configure (`-O3
-DNDEBUG`) with GCC 13 (dev host) and GCC 16 (MSYS2's, the Windows release
job), so the release workflow's package jobs — they build the unit suite in
Release and run it (`scripts/release/package.sh:117-120`) — do not fail at
the `v2.0.0-rc1` tag. Inserted by the lead on 2026-11-29: a chore, two test
defects, no SDK behaviour.

**Notes:** found by the lead's GCC 16 pre-check before the user's push of
`ci-live` (conda-forge GCC 16.2.0 over the compile commands, the pattern of
the msys2-gcc16 memory; 2026-11-29). The CI legs configure without a build
type, so the project's default `Debug` (`-O0`) applies there and neither
warning fires; `./dev ci` likewise. Both files are new in M14 and were
never built in Release:

- `tests/unit/test_kdf.c:114` (`okm_reply`, STEP-M14-210):
  `snprintf(reply, cap, "{\"okm\":\"%s\"}", b64)` with `char b64[200]` and
  128-byte callers → `-Wformat-truncation=` at `-O2` / `-O3` (GCC 13 and
  16). The real output is at most 98 bytes (64 bytes of OKM). Fix: assert
  the return value (`>= 0` and `< cap`) — the warning's level 1 is for
  unused return values, and the test then catches a real truncation.
- `tests/integration/test_keymgmt_search_live.c:146`
  (`test_search_prefix_and_no_match`, STEP-M14-240): the filler loop after
  the `snprintf`ed `"S128:<label>:"` prefix → `-Wstringop-overflow=`
  ("writing 16 bytes into a region of size 10", the vectorised loop with an
  unknown start) at `-O3` (GCC 13 and 16). Fix: fill all 128 bytes with
  the filler first, then copy the prefix (its length asserted to fit) over
  the start — the same 128 bytes as today (byte i ≥ the prefix length is
  `0x80 + i % 64` either way).

Not changed: the CI legs' build type (a Release leg would have caught this
at the push; a candidate for the user — BACKLOG, not this step).

*Size:* S.

**Definition of done**
- [x] The two fixes; no other change.
- [x] GCC 16.2.0 and the host GCC 13 over every compile command of a
      Release configure (`-O3 -DNDEBUG`), wolfSSL and OpenSSL: clean;
      GCC 16 over the Debug configures (`-fsyntax-only`, `-O2`): clean.
- [x] `./dev ci` (gcc + clang), `./dev ci --openssl`, `./dev test asan`
      green; MinGW cross build (the four Windows legs) in Release: every
      executable links under `-Werror`.
- [x] `test_keymgmt_search_live` green on a local hem-playground module
      (the STEP-M14-290 replay of the final tree, both policies).
- [x] TRACE regenerated.
