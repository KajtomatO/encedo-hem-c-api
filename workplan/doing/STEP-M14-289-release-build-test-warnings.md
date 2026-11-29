---
id: STEP-M14-289
title: "Two M14 tests build in a Release configure — test_kdf.c checks its snprintf (-Wformat-truncation) and test_keymgmt_search_live.c fills its 128-byte descr without the vectorised overrun warning (-Wstringop-overflow)"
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
- [ ] The two fixes; no other change.
- [ ] GCC 16.2.0 and the host GCC 13 over every compile command of a
      Release configure (`-O3 -DNDEBUG`), wolfSSL and OpenSSL: clean;
      GCC 16 over the Debug configures (`-fsyntax-only`, `-O2`): clean.
- [ ] `./dev ci` (gcc + clang), `./dev ci --openssl`, `./dev test asan`
      green; MinGW cross build (the four Windows legs) in Release: every
      executable links under `-Werror`.
- [ ] `test_keymgmt_search_live` green on a local hem-playground module
      (the STEP-M14-290 replay of the final tree, both policies).
- [ ] TRACE regenerated.
