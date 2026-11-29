---
id: STEP-M14-288
title: "OpenSSL 4.x on the Windows CI leg — the shim's two calls deprecated in OpenSSL 4.0 / 4.1 replaced (version-guarded, the same result), the leg's link assertion accepts any libcrypto major"
milestone: M14
implements: ["REQ-BUILD-007"]
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: ["539a756", "97e9d3f", "f3f6f88"]   # inserted (with the §6.2 addendum); start; the fix (asn1_string_len / first_cn, the libcrypto-[0-9] assertion); proven by the push run 46268968538; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-29, -Werror syntax check (-std=c99 -Wall -Wextra -Wpedantic -Werror) of every OpenSSL translation unit — src/crypto_shim_openssl.c and tests/support/crypto_ref_openssl.c: gcc 13 and clang 18 against the dev host's OpenSSL 3.0.13, x86_64-w64-mingw32-gcc against MSYS2's OpenSSL 4.1.0 headers — all clean; the unchanged shim (HEAD) on 4.1: 2 deprecation errors (scratchpad step-m14-288/verify.sh, verify.out)."
    - "2026-11-29 12:17-12:18Z, on the fixed tree: ./dev ci gcc 53/53 + clang 53/53, ./dev ci --openssl gcc 53/53 + clang 53/53, ./dev test asan 53/53, ./dev test asan --openssl 53/53 — test_cert (the fixture leaf's subject CN and serial through ehem_cert_parse_leaf) green on OpenSSL 3.0.13 and on wolfSSL; ci_workflow (tests/unit/check_ci_workflow.cmake on ci.yml + release.yml) PASS."
    - "2026-11-29, MinGW cross build (posix GCC 13, the project's -Werror) against MSYS2 UCRT64 curl 8.23.0, wolfSSL 5.9.4, cmocka 2.0.2 and OpenSSL 4.1.0: the default, shared-only, static-only and OpenSSL legs each link 84 executables with 0 warnings; the OpenSSL leg's libencedo-hem.dll imports libcrypto-4-x64.dll and libcurl-4.dll (matches 'DLL Name: libcrypto-[0-9]', no libwolfssl), configure reports 'crypto OpenSSL 4.1.0 (dynamic)' (step-m14-288/mingw.log)."
    - "2026-11-29, CI run 46268968538 (the user's push of ci-live at 64e3411, 2026-11-29 13:43Z): 'Windows (MinGW, OpenSSL)' green — MSYS2 mingw-w64-ucrt-x86_64-openssl-4.1.0-1 and gcc-16.2.0-7, configure 'crypto OpenSSL 4.1.0 (dynamic)', ctest -L unit 100% of 52 (test_cert included), libencedo-hem.dll imports libcrypto-4-x64.dll and libcurl-4.dll, the link assertion ('DLL Name: libcrypto-[0-9]', no libwolfssl) passed; 'Linux (gcc, OpenSSL)' and 'Linux (clang, OpenSSL)' green. The same run's three wolfSSL Windows legs failed in test_hpke_ref and test_crypto — not this step's code (MSYS2 wolfSSL 5.9.4; STEP-M14-287)."
  notes: "Before: the OpenSSL leg of the MinGW cross build stopped in src/crypto_shim_openssl.c:246 (ASN1_STRING_length, OSSL_DEPRECATEDIN_4_1) and :250 (X509_NAME_get_text_by_NID, OSSL_DEPRECATEDIN_4_0) — STEP-M14-290's finding (a) — and ci.yml's link assertion greps 'DLL Name: libcrypto-3' while MSYS2 4.1.0 ships libcrypto-4-x64.dll. Now: asn1_string_len() (ASN1_STRING_get_length under OPENSSL_VERSION_PREREQ(4, 1), else (size_t)ASN1_STRING_length) and first_cn() (X509_NAME_get_index_by_NID → X509_NAME_get_entry → X509_NAME_ENTRY_get_data, the raw bytes, at most cap - 1, terminated, \"\" without a CN — OpenSSL 3's X509_NAME_get_text_by_OBJ does the same) next to asn1_time_to_iso; ehem_cert_parse_leaf calls them; the ci.yml assertion matches 'DLL Name: libcrypto-[0-9]'. The 4.1 branch of asn1_string_len is compiled (MinGW) but not run here — no OpenSSL 4 on Linux, no Windows host: the push run's Windows OpenSSL leg runs test_cert on 4.1. The push run (the user's, run 46268968538) proved it on 4.1."
reopened: []
cancelled: null
---

**Goal:** the `Windows (MinGW, OpenSSL)` leg of `ci.yml` is green again
against MSYS2's OpenSSL 4.x, while the SDK keeps supporting OpenSSL 3.x
with an unchanged result (REQ-BUILD-007 rev 6). Inserted by the lead on
2026-11-29 after the user approved the §6.2 report ("Builds on 4.x,
supports 3.x (Recommended)"): a build fix, no SDK behaviour.

**Notes:** found by STEP-M14-290's MinGW cross build against the current
MSYS2 UCRT64 packages (2026-11-29). MSYS2 ships OpenSSL 4.1.0 since
2026-11-15 (`libcrypto-4-x64.dll`); MSYS2's curl is built against it, so
the leg cannot pin a 3.x package. Two calls of `src/crypto_shim_openssl.c`
(`ehem_cert_parse_leaf`, REQ-SYS-006) are deprecated there and fail the
build under `-Werror`:

- `ASN1_STRING_length` (line 246): `OSSL_DEPRECATEDIN_4_1_FOR("use
  ASN1_STRING_get_length()")` — the new call returns `size_t` and exists
  only from 4.1. A helper `asn1_string_len()` uses it under
  `OPENSSL_VERSION_PREREQ(4, 1)`, else the old call.
- `X509_NAME_get_text_by_NID` (line 250): `OSSL_DEPRECATEDIN_4_0`. A helper
  `first_cn()` does what OpenSSL 3's implementation of it does
  (`X509_NAME_get_index_by_NID` → `X509_NAME_get_entry` →
  `X509_NAME_ENTRY_get_data`, the raw bytes, at most cap − 1, terminated;
  `""` when the name has no CN) with calls that exist, undeprecated, in
  3.0 and 4.x — no version guard.

`ci.yml`'s OpenSSL link assertion greps `DLL Name: libcrypto-3` and would
fail against `libcrypto-4-x64.dll`: it becomes `libcrypto-[0-9]` (a
libcrypto of any major; the libwolfssl refusal stays). Every other OpenSSL
translation unit (`tests/support/crypto_ref_openssl.c`) was checked with
MSYS2's 4.1 headers: no deprecated call. The release is not affected — it
builds the pinned OpenSSL 3.5 LTS from source on both platforms
(`scripts/release/build-deps.sh`).

Committed on `ci-live` before the user's push, so the push run of
STEP-M14-290 proves both steps. GCC 16 (MSYS2's compiler) is not on the dev
host: the push run is that check.

*Size:* S.

**Definition of done**
- [x] `src/crypto_shim_openssl.c`: the two helpers, each with a comment
      naming the deprecation; no other change. — 2026-11-29 (evidence.notes).
- [x] `-Werror` syntax check of every OpenSSL translation unit against the
      dev host's OpenSSL 3.0.13 (gcc, clang) and MSYS2's OpenSSL 4.1.0
      (MinGW): clean; the unchanged file fails the 4.1 check (the fix is
      needed). — 2026-11-29: evidence.tests[0].
- [x] `./dev ci --openssl` (gcc + clang), `./dev test asan --openssl`,
      `./dev ci` and `./dev test asan` green — the X.509 leaf tests
      (subject CN, serial) unchanged on OpenSSL 3. — 2026-11-29:
      evidence.tests[1].
- [x] MinGW cross build against the MSYS2 packages: the OpenSSL leg links
      every executable under `-Werror`, `libencedo-hem.dll` imports
      `libcrypto-4-x64.dll`; the default, shared-only and static-only legs
      unchanged. — 2026-11-29: evidence.tests[2].
- [x] `ci.yml`: the link assertion accepts `libcrypto-[0-9]`;
      `ci_workflow` (the offline check) green. — 2026-11-29:
      evidence.tests[1].
- [x] The pushed branch's CI run (the user's push of `ci-live`, STEP-M14-290):
      'Windows (MinGW, OpenSSL)' and both Linux OpenSSL legs green (run id).
      — 2026-11-29: run 46268968538 (evidence.tests[3]).
- [x] REQ-BUILD-007's rev-6 criterion ticked with the evidence; TRACE
      regenerated. — 2026-11-29: the criterion ticked (run 46268968538).
