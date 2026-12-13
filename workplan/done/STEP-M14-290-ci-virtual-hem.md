---
id: STEP-M14-290
title: "Virtual HEM in GitHub CI — a live job in ci.yml (Linux, gcc / wolfSSL, policy 0x0 / 0x7) on a fresh hem-playground module per leg, on workflow_dispatch and v* tags; the disposable-module guard, the in-job init helper and the disposable init / wipe tests; the offline ci.yml check; CTest TIMEOUT 300 s for the live labels"
milestone: M14
implements: ["REQ-TEST-002", "REQ-BUILD-002", "REQ-TEST-007", "REQ-TEST-010", "REQ-BUILD-012", "REQ-SYS-022"]
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-280", "STEP-M14-270"]
evidence:
  commits: ["28d360c", "f9733af", "9a7ce28", "08087d7", "3876f42", "27d5e5e", "7676cc6"]   # start; implements REQ-SYS-022's rev-3 criterion; the live job, the guard, the helper and the disposable tests; the job unpaced (EHEM_TEST_PACE_MS '0'); the §6.2 approval of REQ-BUILD-012 rev 3; the reduced KDF count (REQ-BUILD-012 rev 3 / 4); TRACE. Proof: CI push run 46328045560 and dispatch 46328263578 of 7676cc6; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-29, unit and gates (the verification matrix on the final tree): `./dev ci` gcc 53/53 and clang 53/53, `./dev ci --openssl` gcc 53/53 and clang 53/53, `./dev test asan` (gcc, -fsanitize=address,undefined) 53/53 — every leg with the new `test_disposable_guard` (8 cmocka tests) and `ci_workflow`, and the gates export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer green (scratch step-m14-290/ci_gcc_clang.log, ci_openssl.log, asan.log). Plain `ctest --test-dir build` with EHEM_TEST_URL / _PASSPHRASE / _DISPOSABLE / EHEM_ALLOW_DISRUPTIVE unset: 88/88, the 35 live tests Skipped, disposable #87/#88 last (ctest_all_unset.log). Re-run after the review fixes on the final tree (11:04:18-11:04:47Z; step-m14-290/fix/ci_gcc_clang.log, ci_openssl.log, asan.log): `./dev ci` gcc 53/53 + clang 53/53, `./dev ci --openssl` gcc 53/53 + clang 53/53, `./dev test asan` 53/53, every gate and `ci_workflow` green, `test_disposable_guard` 8/8 with the new vectors; the plain all-labels `ctest` with the live variables unset 88/88, 35 Skipped (fix/ctest_all_unset.log)."
    - "2026-11-29, MinGW: `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` (the step010 cmocka.h, MSYS2 curl headers) on test_disposable_guard.c, the two disposable tests, playground_init.c, test_random_live.c and auth.h + system.h alone: clean (mingw-syntax.log; a first run caught `fail_msg(\"literal\")` — ISO C99 needs an argument for the macro's `...`, invisible natively because the system cmocka.h is a system header — fixed to `fail_msg(\"%s\", ...)`). Cross build (posix GCC 13, mingw/build4.sh) against MSYS2 UCRT64 curl 8.23.0, wolfSSL 5.9.4, cmocka 2.0.2 and OpenSSL 4.1.0, configure + build of everything incl. the tests: default, shared-only and static-only legs — 84 executables linked each, 0 warnings, test_disposable_guard.exe importing libcmocka.dll + libcurl-4.dll, the disposable tests and playground_init.exe libcurl-4.dll + libencedo-hem.dll (static-only: libwolfssl-46.dll); the OpenSSL leg FAILS in src/crypto_shim_openssl.c:246 (`ASN1_STRING_length`, deprecated since OpenSSL 4.1) and :250 (`X509_NAME_get_text_by_NID`, deprecated since 4.0) under -Werror — pre-existing SDK code, not this step's (MSYS2 openssl 4.1.0-1 built 2026-11-15); with -Wno-error=deprecated-declarations that leg links all 84 executables, the new unit test against libcurl-4.dll. Not run (no Windows host). Re-run after the review fixes (11:06:11-11:07:22Z, mingw/build4-fix.sh — a copy of build4.sh into mingw/fix/ with that probe leg and the SDK DLL's imports added; fix/build4-fix.log): `-fsyntax-only` clean on test_disposable_guard.c, both disposable tests and playground_init.c (all include the changed disposable_env.h; fix/mingw-syntax-fix.log); default, shared-only and static-only legs 84 executables linked each, 0 warnings, the same imports as above; the OpenSSL leg fails at the same two lines; the probe leg links all 84 and its libencedo-hem.dll imports libcrypto-4-x64.dll (finding a)."
    - "2026-11-29, newer compilers: the clang >= 21 -Wuninitialized-const-pointer emulation (const_ptr_scan2.py recovered from session 8b77b4a1's transcript; clang 18 JSON AST) over the compile commands of the five new / changed C files, wolfSSL and OpenSSL configures: 0 findings (clangscan/scan.log; re-run after the review fixes on the same compile commands: 0 findings, fix/clangscan-fix.log). GCC 16 over the compile commands: NOT run — no GCC 16 on the host this session (as STEP-M14-010 recorded); the new code was checked by hand for -Wunterminated-string-initialization (only unsized char arrays from literals)."
    - "2026-11-29, refusal before any request (REQ-TEST-010 criterion 2; stub/run_stubs.sh, stub/stubs-*.log): logging Python HTTP stubs on 127.0.0.2:<p> and 127.0.0.1:<p>, a dummy passphrase set: (A) EHEM_TEST_URL=http://127.0.0.2:<p> + EHEM_TEST_DISPOSABLE=1, (B) http://localhost:x@127.0.0.2:<p>/, (C) http://test.localhost:<p> + http_proxy=http://127.0.0.2:<p> (NO_PROXY unset), (D) the stub on http://127.0.0.1:<p>, opt-in unset → test_wipe_classic_disposable and test_wipe_factory_disposable exit 77 ('[disposable-guard] skipped: the host of EHEM_TEST_URL is not a loopback host' / 'a proxy variable applies to the host of EHEM_TEST_URL' / 'EHEM_TEST_DISPOSABLE is not exactly 1'), playground_init --policy 0x0 exits 2 ('REFUSED: …'); `ctest -L disposable` (A's environment) reports both Skipped; both stubs logged 0 requests."
    - "2026-11-29, the -sim check (stub/stubs-*.log): a stub on 127.0.0.1:<p> answering GET /api/system/version with fwv 'Encedo nGINE FW v1.3.1' (no -sim), opt-in 1 → both disposable tests exit 77 ('[disposable-guard] target firmware \"Encedo nGINE FW v1.3.1\" is not a -sim build' + the skip line), playground_init exits 2 ('REFUSED: the target's firmware is not a -sim build'); the stub logged exactly 3 requests, one `GET /api/system/version` per binary, nothing after; with EHEM_TEST_ANY_FIRMWARE=1 the same 3 exits and 3 requests."
    - "2026-11-29, ASan / LSan (build-asan, -fsanitize=address,undefined; stub/asan_refusals.sh, asan-live/): playground_init on usage (no argument, `--policy` alone, 0x8, -1, 0x7x, an extra argument) → exit 2; the guard refusals (opt-in unset / 'yes', URL unset, 127.0.0.2, userinfo, proxy) → 2; passphrase unset → 2; the -sim refusal → 2; nothing listening → exit 1 'the version read failed'; the disposable tests on three refusals → 77 — no sanitizer report on any path. On a fresh local module (10:04:17-10:04:57Z, policy 0x7): playground_init → exit 0 (check-in, init, format ~4 s, 'policy=0x7 read back - done'); again → exit 1 'not a fresh module: it is already initialised - nothing done'; `ctest -L disposable -V` → 2/2 (each 4/4 cmocka), no sanitizer report; playground_init afterwards → exit 1 again; the passphrase in none of the four logs."
    - "2026-11-29, CTest properties (`ctest --show-only=json-v1`, ctest_props.py): TIMEOUT 300 on all 35 live tests (integration 29, disruptive 4, disposable 2), none on the 53 unit tests; the two disposable tests LABELS ['disposable'] only, SKIP_RETURN_CODE 77, RUN_SERIAL true; a configure with -DEHEM_LIVE_TEST_TIMEOUT=600 → 600 on the same 35; -DEHEM_LIVE_TEST_TIMEOUT=5m → configure error 'must be a positive number of seconds'."
    - "2026-11-29, the offline ci.yml check (ci_check/negatives.py, negatives.log): on the final ci.yml + release.yml green ('3 jobs (linux;windows-mingw;live); live: if dispatch or v* tag, ubuntu-latest, policy ['0x0','0x7'], ctest -L integration|disruptive|disposable'); the six copies of Notes 6 fail with their messages (-L integration in a linux step → \"job 'linux' runs ctest with -L integration - every ctest call outside the live job runs -L unit and no other -L\"; EHEM_TEST_URL in a Windows step → 'EHEM_TEST_URL outside the live job (job 'windows-mingw')' + 'the Windows job … runs a live label or names EHEM_TEST_URL'; the disposable step before the disruptive one → 'the live job's ctest calls are '-L integration, -L disposable, -L disruptive' - they must be …'; secrets.X in live → 'secrets. inside the live job'; the group ci-${{ github.ref }} → 'does not contain github.event_name'; `if: !cancelled()` in live → 'starts with an unquoted '!''); 13 more copies fail as meant (short ref, upload path, EHEM_ALLOW_DISRUPTIVE on the integration step, EHEM_TEST_DISPOSABLE in the job env, the if: changed, runs-on ubuntu-24.04, a one-policy matrix, contents: write, another EHEM_TEST_URL value, -L integration on the Windows leg, --target test, no leak gate, -L integration on a continuation line); the copy with the -L integration line commented out (full line) and as a trailing comment passes; a CRLF copy passes and its negative fails at the same line. PyYAML: ci.yml and release.yml load; the `if: !cancelled()` copy does not (ConstructorError, tag '!cancelled()'). After the review fixes (ci_check/negatives2.log, the same script — the first version kept as negatives-v1.py — on the final files): green ('… ctest -L integration|disruptive|disposable (each step fails on a skip) …'); 30 negative copies fail with their messages, the 19 above (neg4's message now 'the secrets context inside the live job') plus 11 new: `exclude:` / `include:` (also before the policy line) / another key under `matrix:` → \"the live job's matrix holds '…' - only one line, policy: ['0x0', '0x7'] (no include:, exclude: or other key)\", a `matrix: ${{ fromJSON(…) }}` value → 'the live job's matrix is the value …', `secrets['HEM_PASS']`, `toJSON(secrets)`, `SECRETS.HEM_PASS` and `secrets.X` inside a run block → 'the secrets context inside the live job …', the disposable step without its skip check and the integration one with it commented out → \"the live job's ctest -L <label> step does not fail on a skipped test …\"; three copies pass (the commented `-L integration`, the word secrets in a live-job comment, `max-parallel: 2` beside the matrix). The reviewer's own copies (review-290-req/neg/exclude.yml, include.yml, secret_bracket.yml) now fail with those messages (ci_check/reviewer-copies.log); a CRLF copy of the final ci.yml passes (fix/ci-crlf.yml); PyYAML loads both files (fix/yaml_parse.log)."
    - "2026-11-29, REQ-TEST-007 grep: `git grep --untracked -n 'ehem_device_init\\|ehem_system_wipeout\\|EHEM_WIPE_FACTORY' -- 'tests/*.c' 'tests/*.h' 'tests/*CMakeLists.txt' 'tests/*.cmake' ':!tests/unit'` → only tests/disposable/disposable_init.h, disposable_wipe.h, test_wipe_classic_disposable.c, test_wipe_factory_disposable.c (grep-req-test-007.log); the guard calls: disposable_wipe.h:445 `ehem_require_disposable()` (first call of wipe_main), playground_init.c:165 `ehem_test_disposable_guard()` (before the passphrase, ehem_global_init and any request)."
    - "2026-11-29, the local replay of the committed job (replay/replay290.py, console-final.log; under flock pg-local.lock): it loads jobs.live from the tree's ci.yml and runs every step with bash -eo pipefail, the job / step env, the step's working-directory and if:; substitutions only for the two checkouts (a copy of the tree; `git clone` of encedo/hem-playground at the step's ref), the upload (a copy), the dependency install (skipped: sudo) and docker (through `sg docker`, COMPOSE_PROJECT_NAME pg-ci-290); every EHEM_* / VIRTUAL_* and proxy variable cleared; `::add-mask::` lines swallowed. 10:06:40-10:33:03Z — policy 0x0 green in 794 s: compose model 'caddy: 127.0.0.1:80->80, 127.0.0.1:443->443; app, redis: no ports', image build 1 s / pull 1 s (warm), first answer 1.1 s, SDK build 6 s, init 7 s, integration 29/29 671 s, disruptive 4/4 77 s, disposable 2/2 25 s, leak check 'no passphrase in' each of the three logs, artifact = the three ctest logs; policy 0x7 green in 789 s: init 7 s, 29/29 667 s, 4/4 75 s, 2/2 25 s, the same leak lines and artifact. Summary: hem-playground f475f49f0d85c915977a7e0544720f994b75ea17 2026-11-26, redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe, caddy@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d, node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 (the FROM line of the plain BuildKit log, printed for a cached build too), openssl-3.5.9-r1. No container or volume of pg-ci-290 left. A first replay (09:37:20-10:03:47Z, before three late edits: `apk info -e -v`, `-V` on the disposable call, the MinGW fail_msg fix) was green too (798 s / 790 s). Re-run after the review fixes, the replay of record (replay/console-fix.log, out-fix/replay-20261129T110526Z.log; under flock pg-local.lock), 11:05:26-11:31:56Z, on the tree identity 0bb82db895aabd695a21b9185174ef9754f701bd9aa5472fce8dcb5e67572b3d (the sha256 of the sorted sha256sum lines of the tree's 199 non-Markdown files, manifest out-fix/tree-manifest-20261129T110526Z.txt; ci.yml sha256 69dbfaf6dce99e4ac261be61ad99cea809cd8d0cbb9b61755d755624baeb57aa; the same digest on each policy's workspace copy, and on the worktree before and after the replay — only Markdown records changed after it): policy 0x0 green in 798 s — image build 2 s / pull 1 s, first answer 1.5 s, SDK build 10 s, init 8 s, integration 29/29 670 s, disruptive 4/4 75 s, disposable 2/2 25 s; policy 0x7 green in 793 s — 1 s / 1 s, 1.0 s, 6 s, 7 s, 29/29 670 s, 4/4 76 s, 2/2 26 s; on both legs no Skipped mark in any ctest log (the new skip checks passed), the leak check 'no passphrase in' each of the three logs, the artifact the three ctest logs only, the same summary (f475f49…, the three digests above, openssl-3.5.9-r1) and the same probe findings (evidence.tests[10]); no container or volume of pg-ci-290 left. The lead checks the commit against the tree identity (evidence.notes, 'Review fixes' (v)) or re-runs the replay if a non-Markdown file changes before the commit."
    - "2026-11-29, the disposable tests' probes (the final replay's verbose ctest-disposable.log, both policies, and the ASan run): classic and factory wipe → EHEM_OK, back uninitialised at the first 1-s probe (no down gap), RTC unset; never-logged-in ehem_random(32) x2 → EHEM_OK, the draws differ; ehem_hpke_seal to RFC 9180 A.1's pkRm (DHKEM-X25519) → EHEM_ERR_STATE / 409 (as the OAS — no note printed); ehem_device_init before the check-in → EHEM_ERR_DEVICE / 403 '/api/auth/init challenge: HTTP 403 - device RTC not set - run a check-in first'; check-in → OK; the re-init with the saved personalisation → EHEM_OK, format done ~4-5 s; read back: the saved policy (0x0 / 0x7), user and host name unchanged; a second ehem_device_init → EHEM_ERR_STATE / 409 '… HTTP 409 - device already initialised'; the factory test's status over http:// → 'https false, inited false' after the wipe, 'https true' after the re-init."
    - "2026-11-29, the review fixes, offline (step-m14-290/fix/): (1) no-proxy blank rule — np_probe_fix.c (a copy of the reviewer's review/np_probe2.c: the guard's verdict vs where libcurl connects, http_proxy=http://127.0.0.1:9, nothing listening) built against the repo's libcurl 8.10.1 (deps/lib/libcurl.a) and the host's 8.5.0, 22 no_proxy values for http://test.localhost:1/, http://127.0.0.1:1/ and http://[::1]:1/ (probe-after-fix.log): no row where the guard accepts and libcurl goes through the proxy on either version; 'foo bar,localhost', '.corp.example .internal,localhost', 'foo<TAB>bar,localhost', 'example.com, a b, localhost', 'foo bar,127.0.0.1', 'a b,::1' → guard refuses (8.10.1: via the proxy; 8.5.0: direct); 'localhost bar' → refused (both direct: the stricter side); 'example.com ,localhost', '<TAB>localhost<TAB>,example.com', ' localhost ', 'localhost', '*', '127.0.0.1', '::1' → accepted, both direct. The real binaries (real-binaries-noproxy.log): EHEM_TEST_DISPOSABLE=1, EHEM_TEST_URL=http://test.localhost:1, http_proxy=http://127.0.0.1:9 and no_proxy 'foo bar,localhost' / '.corp.example .internal,localhost' / 'example.com' → playground_init exit 2 'REFUSED: a proxy variable applies to the host of EHEM_TEST_URL', test_wipe_classic_disposable exit 77 with the same reason; no_proxy 'localhost' → both pass the guard and fail the version read directly on port 1 (exit 1). (2) The skip check — `ctest -L disposable --output-log` with only EHEM_TEST_DISPOSABLE=1 set: rc 0, '100% tests passed', both '***Skipped' and the '(Skipped)' summary lines in the output log (ctest-skip-outlog.log); the committed live steps run through bash with a fake ctest (skipsim.log): a clean log → exit 0, a log with the Skipped marks → exit 1 '::error::a test of the <label> label was skipped - every live test runs in this job', a failing ctest (rc 8) → exit 8, for each of the three labels; the real disposable step with the real ctest and a guard skip (https_proxy=http://127.0.0.1:9, no request) → exit 1 with that error (skipsim-real.log)."
    - "2026-11-29, the replay of record on the final tree — after STEP-M14-288 (src/crypto_shim_openssl.c, ci.yml's Windows link assertion) and STEP-M14-289 (two tests) changed code: replay290.py 13:00:28-13:26:51Z under flock pg-local.lock (scratchpad step-m14-289/replay-console.log, replay/), tree identity 94d2be737d5397f4e493c8ad99dbff6331d997733d99e92abad07e52797e2b15 (199 non-Markdown files; ci.yml sha256 aa01eb5d25dbaeaada816ac238d7f1e02afa74adf3210ce8671c97d365ce8a5e) = the tree of the STEP-M14-289 fix commit; later commits change Markdown and the trace generator's prose (scripts/trace/trace_cfg.py) only. Policy 0x0 green in 795 s (module first answer 1.8 s, SDK build 10 s, init 8 s, integration 29/29 667 s, disruptive 4/4 75 s, disposable 2/2 25 s); policy 0x7 green in 788 s (1.0 s, 6 s, 7 s, 29/29 666 s, 4/4 75 s, 2/2 26 s); no Skipped mark in any ctest log; 'no passphrase in' each of the three logs on both legs; each artifact the three ctest logs only; the summary: hem-playground f475f49f0d85c915977a7e0544720f994b75ea17, redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe, caddy@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d, node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5, openssl-3.5.9-r1; the disposable probes as in the earlier runs; no pg-ci-290 container or volume left. Earlier the same day on the STEP-M14-288 tree (identity f4bac4a09edcffdd532285f298af02c1354b15f147d077c9a0b53628cc4c23b3), 12:18:45-12:45:04Z: 793 s / 786 s, the same results."
    - "2026-11-29, the newer-compiler pre-check (the lead, scratchpad gcc16/): conda-forge GCC 16.2.0 over every compile command of the final tree — Debug (-fsyntax-only, -O2) and Release (-O3 -DNDEBUG), wolfSSL and OpenSSL — 0 warnings, after STEP-M14-289 fixed the two M14 tests it found in Release; the host GCC 13 over the Release configures 0; MinGW cross build of the four Windows legs in Debug (STEP-M14-288) and Release (STEP-M14-289) against MSYS2's packages incl. OpenSSL 4.1.0: 84 executables each, 0 warnings."
    - "2026-11-29, the replay of record after STEP-M14-287 (the wolfSSL shim's curve check, three unit tests): replay290.py 14:19:06-14:45:30Z (scratchpad step-m14-287/replay-console.log), tree identity c07c2defccca1121fc1f5e7c1f21f27c4c04414e58d86d571bda715d9efa174f (ci.yml sha256 aa01eb5d25dbaeaada816ac238d7f1e02afa74adf3210ce8671c97d365ce8a5e) = the tree of the STEP-M14-287 fix commit; later commits change Markdown and scripts/trace/trace_cfg.py's prose only. Policy 0x0 green in 791 s (init 7 s, integration 29/29 669 s, disruptive 4/4 75 s, disposable 2/2 25 s), 0x7 in 793 s (7 s, 29/29 671 s, 4/4 76 s, 2/2 25 s); no skipped test; the leak check clean on both legs; the same playground commit, image digests and openssl-3.5.9-r1; no pg-ci-290 container or volume left."
    - "2026-11-29, the replay of record at pace 0 (the user's decision 'Pace 0 before the dispatch'): replay290.py 16:2x-16:43:05Z (scratchpad step-m14-290/replay-pace0/), tree identity 4024030b1722dd7101651dc820c6fff9a7d721a0ebdbb01a5c62e4970ab4d1f6 (ci.yml sha256 0ed7dc70a13e90fba86471403e2d4c567935ed7bbef3df3e9db7224685895795, EHEM_TEST_PACE_MS '0'): policy 0x0 green in 483 s (init 6 s, integration 29/29 397 s, disruptive 4/4 41 s, disposable 2/2 18 s), 0x7 in 473 s (6 s, 29/29 394 s, 4/4 41 s, 2/2 18 s); no skipped test, the leak check clean on both legs — down from 791 / 793 s at pace 150."
    - "2026-11-29, REQ-BUILD-012 rev 3 (the KDF count) — the verification matrix on the final tree (scratchpad step-m14-290/rev3/verify.sh, a copy of step-m14-287/verify.sh with its output in rev3/ plus the scans below; verify.out, 17:39-17:46Z): `./dev ci` gcc 54/54 and clang 54/54, `./dev ci --openssl` gcc 54/54 and clang 54/54, `./dev test asan` 54/54, `./dev test asan --openssl` 54/54 — the new `test_kdf_env` (4 cmocka tests) and `ci_workflow` on every leg, every gate (export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer) green; the release script locally: package.sh dynamic (deps) 54/54 and static (deps-openssl) 53/53; Release configures on the system wolfSSL and OpenSSL 54/54 each; GCC 16.2.0 (gcc16/gcc16_check.py) over every compile command, 0 warnings — Release 135 compiles per backend, Debug 270 (-fsyntax-only and -O2) per backend; the MinGW cross build of the four Windows legs (rev3/mingw-debug.sh and mingw-release.sh, copies of step-m14-287's with O= in rev3/) in Debug and Release: 85 executables each (the earlier 84 + test_kdf_env.exe), 0 warnings; test_kdf_env.exe imports libcmocka.dll only, the live executables (test_system_live.exe, the disposable tests, playground_init.exe) no libencedo-hem.dll — the static SDK; libcurl-4 + libwolfssl-46, on the OpenSSL leg libcrypto-4-x64; MinGW -fsyntax-only (the step010 cmocka.h, MSYS2 headers) of the ten touched or harness-including sources, each with the macro where its target defines it, and of a TU including integration_env.h alone without the macro and without src/: clean (mingw-syntax3.log); the clang AST scan (-Wuninitialized-const-pointer emulation, clangscan/const_ptr_scan2.py) over those ten TUs of a clang configure: 0 findings (clangscan.log)."
    - "2026-11-29, rev 3 — the seam targets and encedo-hem-tool's view: rev3/seam_scan.py over the Release build's compile_commands.json and ldd (seam_scan.log): all 36 TUs of tests/integration, tests/disruptive and tests/disposable compile with -DEHEM_TEST_KDF_SEAM=1, none without; the only other TU with it is tests/unit/test_kdf_env.c; none of the 36 live executables links libencedo-hem.so. The tool's view (rev3/toolview/toolview.log, pp.diff): a TU including only integration_env.h compiles with -Iinclude -Itests/support and no src/ under gcc and clang (and MinGW) with -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only; with -DEHEM_TEST_KDF_SEAM and no src/ it stops at proto_auth.h (the macro is for the SDK's own targets); the preprocessed TU without the macro differs from HEAD's only by ehem_test_fw_is_sim (moved from disposable_env.h) and the firmware gate's two flags, constants there (check_13x 1, check_sim 0); built against the shared SDK once with HEAD's header and once with the new one and run on the stubs (rev3/stub/run_stubs3.sh case T), both give the same exit, the same stderr byte for byte and the same requests: EHEM_TEST_KDF_ITERS 'x' / '1000' / unset on a non-sim 1.3.1 stub → exit 0 after one version GET (the variable ignored), '1000' + EHEM_TEST_ANY_FIRMWARE=1 → exit 0, no request, '0' on a 404 stub → exit 1 after one GET, URL unset → 77, no request."
    - "2026-11-29, rev 3 — the KDF count against logging HTTP stubs on 127.0.0.1 (rev3/stub/run_stubs3.sh with stub3.py, a copy of stub/stub.py plus a -sim mode; stubs3-rel-sys-wolfssl.log on the Release build, stubs3-build-asan.log on the ASan build, the same results): (M) EHEM_TEST_KDF_ITERS '', '0', '-1', '1e3', '10x', '4294967296', ' 10', '+5' → test_system_live, test_auth_live, test_storage_live (EHEM_ALLOW_DISRUPTIVE=1), test_wipe_classic_disposable and test_wipe_factory_disposable (EHEM_TEST_DISPOSABLE=1) and playground_init --policy 0x0 (EHEM_TEST_DISPOSABLE=1) exit 1 with '[kdf-count] EHEM_TEST_KDF_ITERS=\"…\" is not a count of 1..4294967295 (ASCII decimal digits only) - nothing sent'; the stub logged 0 requests in all 48 runs. (S) '1000' on a stub answering fwv 'Encedo nGINE FW v1.3.1' → the three live tests exit 1, '[firmware-gate] EHEM_TEST_KDF_ITERS is set, but the target firmware \"Encedo nGINE FW v1.3.1\" is not a -sim build - … (REQ-BUILD-012); nothing signed in', after exactly one GET /api/system/version each; the two disposable tests exit 77 ('[disposable-guard] skipped: the target's firmware is not a -sim build' — their REQ-TEST-010 -sim read answers first) and playground_init exits 2 ('REFUSED: the target's firmware is not a -sim build'), one version GET each, no sign-in. (SA) the same with EHEM_TEST_ANY_FIRMWARE=1: the three exit 1 after one GET each. (P) '1000' on a -sim stub: '[kdf-count] EHEM_TEST_KDF_ITERS=1000: init and sign-ins derive with 1000 PBKDF2 rounds, not 600000 …' and '(1.3.x) — OK' (with EHEM_TEST_ANY_FIRMWARE=1: 'the 1.3.x check is disabled … so the -sim check still runs', '(-sim; 1.3.x not checked) - OK'), the test goes on. (U) unset on the non-sim 1.3.1 stub: no [kdf-count] line, the gate passes as before ('(1.3.x) — OK'; with EHEM_TEST_ANY_FIRMWARE=1 'disabled', no probe). ASan / LSan: no report on the M, S and SA paths; the 4 LSan reports of the ASan log are the P / U runs, where test_system_live's test_status_version_roundtrip fails a cmocka assertion on the stub's 404 and its context and version reply leak at the longjmp (test_system_live.c:60 / :64; the same with the variable unset — the test body on a fake target, not the new code; rev3/stub/leakcheck.txt)."
    - "2026-11-29, rev 3 — the offline ci.yml check (ci_check/negatives3.py, a copy of negatives.py — which stays as it was — with the anchors of the current ci.yml and the KDF cases; negatives3.log; copies3/): the final ci.yml + release.yml green ('… policy ['0x0','0x7'], KDF count 1000 (job env), ctest -L integration|disruptive|disposable …'); 53 cases as meant, 0 mismatches — the 33 earlier ones and 20 new: EHEM_TEST_KDF_ITERS on a linux step → \"outside the live job (job 'linux')\", on a Windows step → \"(job 'windows-mingw')\", in the workflow-level env → \"(top-level key 'env')\"; moved from the job env onto the integration step → 'in a step of the live job' and 'the live job does not set EHEM_TEST_KDF_ITERS in its env: block'; inside a live run line → 'in a step of the live job'; the values '0', 'x', 4294967296, '-1', '10 ', ${{ vars.KDF }} → \"the live job sets EHEM_TEST_KDF_ITERS to '…' - a count of 1..4294967295\"; removed → 'does not set'; twice → 'sets EHEM_TEST_KDF_ITERS 2 times'; as the value of another job-level key → 'outside its env: block'; in a release.yml copy → 'EHEM_TEST_KDF_ITERS in release.yml'; pass: unquoted 1000, \"1000\" with a trailing comment, '4294967295', the name in a comment of a unit leg. PyYAML loads the final ci.yml (the replay reads jobs.live from it: env {EHEM_TEST_URL, EHEM_TEST_PACE_MS '0', EHEM_TEST_KDF_ITERS '1000'})."
    - "2026-11-29, rev 3 — the replay of record at the KDF count (replay290.py, unchanged, under flock pg-local.lock; rev3/replay-console.log, rev3/replay/replay-20261129T174642Z.log), 17:46:42-17:55:41Z, tree identity 3db9ca124765f55f98917f5f8199980b19b979e7eab38a29e53f699774270e6d (200 non-Markdown files, manifest rev3/replay/tree-manifest-20261129T174642Z.txt; ci.yml sha256 92a9137073202be45479396e3eee20d767e289f1fc21892229b9462dfef8d8cc; the same digest on the worktree after the replay): policy 0x0 green in 264 s — image build 1 s / pull 2 s, first answer 1.4 s, SDK build 7 s, init 5 s ('[kdf-count] EHEM_TEST_KDF_ITERS=1000 …', check-in, init, 'policy=0x0 read back - done'), integration 29/29 208 s, disruptive 4/4 21 s, disposable 2/2 13 s; policy 0x7 green in 275 s — 1 s / 1 s, 1.6 s, 13 s, init 5 s, 29/29 212 s, 4/4 21 s, 2/2 13 s; no Skipped mark in any ctest log; the disposable tests' verbose logs show the [kdf-count] line and the -sim build passing the gate, and their re-init / read-back at that count; 'no passphrase in' ctest-disposable.log (117 lines), -disruptive (21), -integration (71) on both legs; each artifact the three ctest logs only; the summary hem-playground f475f49f0d85c915977a7e0544720f994b75ea17, redis@sha256:7f7d30b7…7fbe, caddy@sha256:4c6e91c6…530d, node:24-alpine@sha256:116b800c…85f5, openssl-3.5.9-r1 (unchanged); no pg-ci-290 container or volume left. Against the pace-0 replay at 600 000 rounds (identity 4024030b…d1f6): 483 → 264 s and 473 → 275 s per leg; integration 397 → 208 s / 394 → 212 s, disruptive 41 → 21 s, disposable 18 → 13 s, init 6 → 5 s."
    - "2026-11-29, rev 3 review fix — the verification matrix on the final tree (scratchpad step-m14-290/rev3-fix/verify.sh, a copy of rev3/verify.sh with its output in rev3-fix/ — rev3/ stays as it was; verify.out, 18:27-18:35Z): `./dev ci` gcc 54/54 and clang 54/54, `./dev ci --openssl` gcc and clang 54/54, `./dev test asan` and `./dev test asan --openssl` 54/54 — every gate (export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer) and ci_workflow green; package.sh dynamic (deps) 54/54 and static (deps-openssl) 53/53; Release configures on the system wolfSSL and OpenSSL 54/54 each; GCC 16.2.0 (gcc16/gcc16_check.py) over every compile command 0 warnings — Release 135 compiles, Debug 270 (-fsyntax-only and -O2), per backend; the MinGW cross build of the four Windows legs (rev3-fix/mingw-debug.sh and mingw-release.sh, copies with O= in rev3-fix/) in Debug and Release, 85 executables each, 0 warnings — test_kdf_env.exe imports libcmocka.dll only, test_system_live.exe, both disposable tests and playground_init.exe no libencedo-hem.dll on any leg (libcurl-4 + libwolfssl-46; libcrypto-4-x64 on the OpenSSL leg); MinGW -fsyntax-only (rev3-fix/mingw-syntax4.sh, a copy of mingw-syntax3.sh: the seven public-API live sources it covers WITHOUT src/ on the path, the internal-linking ones and the unit tests with it, integration_env.h alone with and without the macro and no src/) clean; the clang AST scan over 12 TUs (+ test_config_live.c, test_verify_live.c) 0 findings. rev3-fix/seam_scan2.py (the Release build): the 36 live TUs with -DEHEM_TEST_KDF_SEAM=1, none without, only test_kdf_env.c outside them; none of the 36 live executables links libencedo-hem.so; the 13 public-API live TUs (the ten of ehem_add_integration_test, both disposable tests, playground_init) WITHOUT src/ on the include path, the 23 internal-linking ones with it (ehem_test_support, as at HEAD); rev3-fix/internal_probe.py: the review's probe (integration_env.h + json.h + transport.h) fails with the flags of test_system_live, test_config_live, playground_init and test_wipe_classic_disposable ('json.h: No such file or directory'); rev3-fix/protocheck: integration_env.h with the seam's prototype changed to int, included with proto_auth.h → 'conflicting types for ehem_auth_test_set_kdf_iters', the real header → clean. Tree identity 05b7cb1009b9cf5ff7c1b9f4173745a2cad8541d976a9403f2e4627ac89a24a6 (200 non-Markdown files; ci.yml sha256 d9d7fcdbc983958479a55bbd46a7c53a6bdeca426cddab492a4b7de985369039)."
    - "2026-11-29, rev 3 review fix — the stubs, the tool's view and the offline check on that tree: rev3-fix/stub/run_stubs4.sh (a copy of run_stubs3.sh writing into rev3-fix/stub/; stubs4-rel-sys-wolfssl.log on the Release build, stubs4-build-asan.log on the ASan build) — the same results as the rev-3 entry above: (M) 48 runs (the 8 malformed values × test_system_live, test_auth_live, test_storage_live, both disposable tests, playground_init) exit 1 with 0 requests; (S) '1000' on the 'Encedo nGINE FW v1.3.1' stub: the three live tests exit 1 after exactly one GET /api/system/version, the disposable tests 77 and playground_init 2 after one each; (SA) with EHEM_TEST_ANY_FIRMWARE=1 the three exit 1 after one GET; (P) '1000' on a -sim stub: the [kdf-count] line, the gate passes; (U) unset: no [kdf-count] line, the gate as before; (T) HEAD's header and the new one, built without the macro against the shared SDK: identical exit, stderr and requests in all six cases. ASan / LSan: no report on M, S and SA; the same 4 LSan summaries as the rev-3 run on P / U (test_system_live's test body failing on the stub's 404, independent of the variable). rev3-fix/toolview4.sh (toolview/toolview4.log): a TU including only integration_env.h compiles under gcc and clang, -std=c99 -Wall -Wextra -Wpedantic -Werror, -Iinclude -Itests/support and no src/, without and now also with -DEHEM_TEST_KDF_SEAM; preprocessed without the macro it is byte for byte the rev-3 tree's (rev3/toolview/pp-new.c), the same hunks against HEAD, and does not name the seam. ci_check/negatives4.py (negatives4.log): 60 copies as meant, 0 mismatches — the 53 of negatives3 and the 7 key-order cases of review fix R7 (evidence.notes); on a copy of the check with R7 reverted 5 of the 7 are misread (negatives4-prefix-control.log)."
    - "2026-11-29, rev 3 review fix — the replay of record of the final tree (replay290.py, unchanged, under flock pg-local.lock; rev3-fix/verify.out, rev3-fix/replay/replay-20261129T183504Z.log), 18:35:04-18:44:03Z, tree identity 05b7cb1009b9cf5ff7c1b9f4173745a2cad8541d976a9403f2e4627ac89a24a6 (200 non-Markdown files, manifest rev3-fix/replay/tree-manifest-20261129T183504Z.txt; ci.yml sha256 d9d7fcdbc983958479a55bbd46a7c53a6bdeca426cddab492a4b7de985369039; the same digest on each leg's workspace copy and on the worktree after the replay): policy 0x0 green in 274 s — image build 2 s / pull 1 s, first answer 1.6 s, SDK build 11 s, init 5 s ('[kdf-count] EHEM_TEST_KDF_ITERS=1000 …'), integration 29/29 213 s, disruptive 4/4 21 s, disposable 2/2 13 s; policy 0x7 green in 265 s — 1 s / 2 s, 1.7 s, 6 s, init 5 s, 29/29 209 s, 4/4 22 s, 2/2 13 s; no Skipped mark in any ctest log; 'no passphrase in' ctest-disposable.log (117 lines), -disruptive (21), -integration (71) on both legs; each artifact the three ctest logs only; hem-playground f475f49f0d85c915977a7e0544720f994b75ea17, redis@sha256:7f7d30b7…7fbe, caddy@sha256:4c6e91c6…530d, node:24-alpine@sha256:116b800c…85f5, openssl-3.5.9-r1 (unchanged); no pg-ci-290 container or volume left. Against the rev-3 replay (3db9ca12…270e6d: 264 / 275 s) the same within noise; against the pace-0 replay at 600 000 rounds (4024030b…d1f6: 483 / 473 s) 274 / 265 s."
    - "2026-11-29, rev 4 (the user's decision 'ANY_FIRMWARE wins'; scratchpad step-m14-290/rev4/): ./dev ci gcc 54/54 + clang 54/54, ./dev ci --openssl 54/54 + 54/54, ./dev test asan 54/54, ./dev test asan --openssl 54/54; scripts/release/package.sh on Linux — dynamic 54/54, static 53/53; Release against the system wolfSSL / OpenSSL 54/54 each; GCC 16.2.0 over every compile command (Release 135, Debug 270 per backend) 0 warnings; MinGW cross builds of the four Windows legs, Debug and Release, 85 executables each, 0 warnings; the seam / link scan (36 live TUs with the macro, none linking libencedo-hem.so), the internal-header probe, the clang AST scan (12 TUs, 0 findings), the offline ci.yml copies (negatives4.py, 0 mismatches); stub proofs (stub/run_stubs5.sh, Release and ASan builds): malformed values exit 1 with 0 requests; '1000' + a non--sim firmware exit 1 after the version read only; '1000' + EHEM_TEST_ANY_FIRMWARE=1 — the gate prints REQ-TEST-008's note and sends nothing, the test goes on to the stub (rev 4); unset unchanged; the tool's view (no macro) — HEAD's header and the new one give the same exit, stderr and requests in all six cases; LeakSanitizer reports only where a test fails an assertion against the stub (test_system_live in every stub case, the variable unset too; test_auth_live in the ANY_FIRMWARE case, which now signs in against the stub). The replay of record 19:09:46-19:18:30Z (rev4/replay-console.log), tree identity d8ef25af59f7db189d3155844ec69eebf41ce66f94db2d8ef046e7d6c377f2fe (ci.yml sha256 d9d7fcdbc983958479a55bbd46a7c53a6bdeca426cddab492a4b7de985369039): policy 0x0 green in 262 s (init 5 s, integration 29/29 206 s, disruptive 4/4 21 s, disposable 2/2 13 s), 0x7 in 262 s (5 s, 29/29 208 s, 4/4 21 s, 2/2 13 s); no skipped test; the leak check clean on both legs; each artifact the three ctest logs only; no pg-ci-290 container or volume left. At pace 150 and 600 000 rounds the same job took 791 / 793 s."
    - "2026-11-30, CI — the user's push of `ci-live` at 7676cc6 (the rev-3 / rev-4 tree, non-Markdown identity d8ef25af…f2fe = the replay of record's), run 46328045560 (00:17:55-00:20:09Z; read with gh, read-only; scratchpad step-m14-290/run-46328045560/): `live` skipped; all ten `unit` legs green — Linux (gcc) 54/54, (clang) 54/54, (gcc, OpenSSL) 54/54, (clang, OpenSSL) 54/54, (gcc, shared-only) 54/54, (gcc, static-only) 53/53 (ubuntu-latest: CMake 4.5.1, gcc 15.2.0, libcurl 8.18.0); Windows (MinGW) 53/53, (MinGW, OpenSSL) 53/53, (MinGW, shared-only) 53/53, (MinGW, static-only) 52/52 (MSYS2 UCRT64, libcurl 8.23.0); on every leg `test_kdf_env`, `test_disposable_guard` and `ci_workflow` Passed."
    - "2026-11-30, CI — the user's dispatch of ci.yml on `ci-live` at 7676cc6, run 46328263578 (00:20:06-00:25:09Z; the run of record: `EHEM_TEST_PACE_MS` '0', `EHEM_TEST_KDF_ITERS` '1000'; job logs and artifacts in scratchpad step-m14-290/run-46328263578/): every job green; the ten `unit` legs as in the push run (Linux 53-54, Windows 52-53; `test_kdf_env`, `test_disposable_guard`, `ci_workflow` Passed on each). live 0x0 (job 141551949801) 4 min 59 s: playground_init 'fresh module (uninitialised); RTC unset' → check-in → 'config: policy=0x0 read back - done'; integration 29/29 208.18 s, disruptive 4/4 23.27 s, disposable 2/2 14.24 s; live 0x7 (job 141551950086) 4 min 54 s: 29/29 208.52 s, 4/4 23.75 s, 2/2 14.48 s; no test skipped (each label step's skip check passed); the firmware gate 'target firmware \"Encedo nGINE FW v1.3.1-sim\" (1.3.x) — OK' in both disposable tests' verbose output on each leg; leak check 'no passphrase in' ctest-integration.log (66 lines), ctest-disruptive.log (16), ctest-disposable.log (92) on both legs; hem-playground f475f49f0d85c915977a7e0544720f994b75ea17 (2026-11-26), redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe, caddy@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d, node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5, openssl-3.5.9-r1; step times (0x0 / 0x7) image build 8 / 6 s, SDK deps 19 / 16 s, SDK build 11 / 7 s, init 6 / 6 s; the disposable probes as in the local runs (random without a token OK twice, draws differ; the pubkey seal 409 → EHEM_ERR_STATE; init before the check-in 403 → EHEM_ERR_DEVICE; the second init 409 → EHEM_ERR_STATE; factory: https false / not initialised over http:// after the wipe, https true after the re-init); artifacts ctest-logs-policy-0x0 (2977 bytes) and -0x7 (2991 bytes), expire 2026-12-07, downloaded with gh: each exactly ctest-disposable.log (6962 bytes), ctest-disruptive.log (626), ctest-integration.log (3281). No failure mode seen (Docker Hub, the Alpine mirror, the Ubuntu archive and api.encedo.com all answered)."
  notes: "User decision after the implementation (2026-11-29, the user's question 'Can we accelerate test run on virtual hem?'): the lead's measurement on fresh local modules (scratchpad perf/, three sessions 14:55-15:25Z, an LD_PRELOAD timing shim): of the 667 s integration label at pace 150, ~270 s are the 150 ms pace before each of 1813 requests (src/proto_common.c:363), 196 s the client's PBKDF2 (600 000 rounds, 0.56 s × 348 sign-ins), 184 s the module's 500 ms sign-in delay (hem-playground server/sim/auth.mjs:16-24), ~30 s the rest; unpaced the 35 live tests passed (integration 410 s, disruptive 41 s, disposable 18 s), no 409-busy or 429 reply (the module's limit: 3000 requests / min, hem-playground server/registry.mjs:10). Asked, the user chose 'Pace 0 before the dispatch (Recommended)': the live job's EHEM_TEST_PACE_MS is '0' (a ci.yml comment says why), tests/README's replay recipe likewise; REQ-NET-006 and REQ-BUILD-012 do not pin the value (no REQ change); ./dev and physical runs keep 150 (REQ-NET-006 rev 2: the 1.3.1 re-check is STEP-M14-310's). Implementation (2026-11-29). tests/support/disposable_env.h (the guard, header-only, public API + <curl/curl.h>, not in integration_env.h): ehem_test_url_host (curl_url_set(CURLUPART_URL, url, 0) + curl_url_get(CURLUPART_HOST), the host copied or refused when longer than 255), ehem_test_host_is_loopback, ehem_test_disposable_refusal(url, opt_in) (reasons 'EHEM_TEST_DISPOSABLE is not exactly 1', 'EHEM_TEST_URL is not set', 'EHEM_TEST_URL does not parse', 'the host of EHEM_TEST_URL is not a loopback host'), ehem_test_no_proxy_covers + ehem_test_proxy_refusal(host, vars[8]) + ehem_test_proxy_vars, ehem_test_disposable_guard() (the whole guard on the environment — the one call the tests and the helper share), ehem_test_fw_is_sim, ehem_test_disposable_sim_check(fwv_out, cap, &read_failed) under ehem_test_disposable_sim_refusal(&read_failed), ehem_require_disposable() (guard → 77; -sim → 77, read failure → 1; then ehem_require_test_url()). tests/unit/test_disposable_guard.c (+ CURL::libcurl). tests/disposable/: disposable_init.h (ehem_disposable_init: mnemonic generated and freed at once, the secret in the caller's buffer and wiped on every path, ip 192.168.7.1/24, storage 81, 8388608 sectors, then the format wait paced by request_pace_ms 500 — the SDK sleeps the pace before every request, so a fresh context per probe needs no sleep primitive — bounded 120 s), disposable_wipe.h (the shared sequence: the preflight as cmocka group setup, then four cmocka tests — wipe + wait, probes, check-in + re-init, verify — so a failed probe does not stop the re-init), test_wipe_classic_disposable.c / test_wipe_factory_disposable.c, playground_init.c, CMakeLists.txt (LABELS disposable, SKIP_RETURN_CODE 77, TIMEOUT, RUN_SERIAL; playground_init built, not a CTest). tests/unit/check_ci_workflow.cmake (CTest ci_workflow, registered when .github/workflows/ci.yml exists). EHEM_LIVE_TEST_TIMEOUT (cache STRING 300, validated) on ehem_add_integration_test and the 19 + 4 direct declarations. ci.yml: header, concurrency ci-${{ github.event_name }}-${{ github.ref }}, the live job (17 steps). Docs: tests/README.md (label + variable tables, 'Running disposable tests', 'Live tests in CI', 'Live-test timeouts', the disruptive section, the build-switch paragraph), README.md :43 and the label bullets, docs/COVERAGE.md :73 / :167, docs/API-GUIDE.md :805 / :898, include/ehem/auth.h :203-208 and system.h :609-611 (comments only), test_random_live.c :21-24, ARCHITECTURE.md TLDR (the Test-suites, Build, CI and dangerous-operations sentences; record-only), docs/FW-1.3.1-DIFFERENCES.md (two rows + the 2026-11-29 run). Deviations from the Notes (done the right way, recorded): (1) Notes 5 step 4 — Compose 2.40 has `--progress` only as a top-level flag: `docker compose --progress plain build app`; the app base digest comes from the plain build log's FROM line (BuildKit prints `FROM docker.io/library/node:24-alpine@sha256:…` for a cached build too); the dev host warns that buildx is missing (bake fallback), the runner has it. (2) Notes 5 step 5 — the node:24-alpine base has apk-tools 3.0.9, whose `apk info -v openssl` prints the description; `apk info -e -v openssl` prints `openssl-3.5.9-r1`. (3) Notes 5 step 10 — the disposable ctest call runs with -V, so the probes' findings (and a difference NOTE, should one appear) reach the uploaded log; the leak check covers it. (4) Notes 1 / REQ-TEST-010 'Proxies' — libcurl's own matching (lib/noproxy.c Curl_check_noproxy) differs from the bullet's wording and the guard takes the stricter side: `*` covers only as the WHOLE no-proxy value (libcurl strcmp(\"*\", no_proxy) — 'example.com, *' is refused), an address host is matched exactly, never as a suffix or CIDR ('0.0.1' and '127.0.0.0/8' do not cover 127.0.0.1), no_proxy is read before NO_PROXY (a set but empty no_proxy hides NO_PROXY, as in libcurl), and an entry with a blank inside ends the list uncovered — found by the review: libcurl 8.9 and later (the CI runner's, MSYS2's 8.23.0; the repo's built 8.10.1) stop reading the list at a blank that is not followed by a comma, so with a proxy set 'foo bar,localhost' sends every request, the wipe included, to the proxy, while 8.5.0 splits there; the first version split at commas only and accepted that value (fixed, see 'Review fixes'). Every vector of the criterion holds. The bullet ('split at commas with spaces trimmed, an entry is `*`, or an entry … equals the host or is a domain suffix of it … — libcurl's own matching'; 'NO_PROXY / no_proxy') sits in REQ-TEST-010's statement block (REQUIREMENTS-MANAGEMENT §6.1), so bringing it in line is a statement edit, not a record-only clarification: the lead puts a §6.2 addendum to the user (whole-value `*`; address hosts exact, not suffix / CIDR; no_proxy before NO_PROXY; an entry with a blank inside ends the list). Resolved 2026-11-29: the user approved the addendum (\"Approve rev 2 (Recommended)\") — REQ-TEST-010 rev 2 states this rule and criterion 1 lists its vectors, all already in test_disposable_guard.c; tests/README.md (this step's doc) states the same rule. (5) Notes 1 — the unset URL has its own reason ('EHEM_TEST_URL is not set'); ehem_test_disposable_guard() and ehem_test_disposable_sim_check() are added so that the helper reads fwv once for the -sim and the 1.3.x checks. (6) Notes 2 — the helper also refuses (exit 2) an empty passphrase and a host longer than cfg.hostname's 55 bytes; exit 1 on a failed version read. (7) Notes 3 — the RTC probe runs only while the status reports the RTC unset (with a clock the probe would initialise the module); each phase is its own cmocka test. (8) Notes 6 — rules beyond the list: persist-credentials false, the helper before the first ctest, the upload behind the leak step, no CTest through the build tool, permissions exactly contents: read, the EHEM_TEST_URL value, the ctest rule applied to release.yml too; the comment rule cuts a `#` after a blank also inside a quoted value (documented in the script and in ci.yml's header). (9) Notes 7 — also the ARCHITECTURE TLDR 'Build' bullet ('unit / integration / disruptive / disposable suites', record-only). (10) Notes 8 — instead of editing a copy of replay.sh by hand, replay290.py executes the committed ci.yml's live steps (PyYAML), so the replay cannot drift from the file; the original step-m14-280/ci/replay.sh is untouched. Review fixes (2026-11-29, the review of the uncommitted implementation; evidence.tests[0], [1], [2], [7], [9], [11]): (i) tests/support/disposable_env.h, ehem_test_no_proxy_covers — an entry that still holds a space or tab after the trim ends the scan, uncovered (libcurl >= 8.9 ends the list there and proxies the request; the first version accepted 'foo bar,localhost'), the header comment corrected (it claimed the guard matches less than libcurl for space-separated entries — true on 8.5.0 only); tests/unit/test_disposable_guard.c — 'foo bar,localhost', '.corp.example .internal,localhost', 'foo<TAB>bar,localhost', 'localhost bar', 'example.com, a b, localhost' must not cover test.localhost, 'a b,::1' not [::1], 'a b,127.0.0.1' not 127.0.0.1; 'example.com ,localhost' and '<TAB>localhost<TAB>,example.com' cover; tests/README.md's proxy bullet states the rule. (ii) tests/unit/check_ci_workflow.cmake — the matrix: the live job's `strategy:` must be a block whose one `matrix:` block holds only the `policy:` line (an `include:` / `exclude:` passed the first version, which matched only `^ +policy:`); the secrets rule matches the word `secrets` in any form and case, not only `secrets.` (`secrets['X']` and `toJSON(secrets)` passed); and a new rule (iii). (iii) ci.yml — each of the three live ctest steps fails when its --output-log shows CTest's '***Skipped' / '(Skipped)' mark (ctest exits 0 on a skip, so a guard or -sim skip of both disposable tests left the step green with no wipe or init — REQ-TEST-010 criterion 4); the check requires that grep in each step; tests/README.md says so. (iv) REQ-TEST-002 criterion 3's evidence reworded (the URL-unset skip lives in the shared test-support headers: integration_env.h's helper and, for the disposable tests, the guard, which checks the URL itself before any request). (v) The replay records a tree identity (replay290.py, the first version kept as replay290-v1.py): the sha256 of the sorted sha256sum lines of every non-Markdown file of the replayed tree, checked again on each policy's workspace copy — the lead checks the commit against it in a checkout with `git ls-files -z | grep -zv '\\.md$' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum` (Markdown = the records written after the replay), or re-runs the replay if a code or workflow file changed. (vi) Finding (a) and the push box: the Windows OpenSSL leg's `DLL Name: libcrypto-3` assertion. Not changed (the lead's): the REQ-TEST-010 'Proxies' bullet (deviation 4), ci.yml:195-196 (finding a) — both since done by the lead (REQ-TEST-010 rev 2; STEP-M14-288). Evidence for the REQs of Notes 3 (live on local disposable modules, 2026-11-29; whether the lead also cites it there is the §4.3 run's decision): REQ-SYS-014 — classic wipe 200 → EHEM_OK → uninitialised at the first probe, RTC unset, check-in, re-init, verify, policy 0x0 and 0x7 (+ ASan 0x7); REQ-SYS-022 — the same for {\"wipeout\":\"factory\"}, https false after the wipe / true after the re-init (a difference-log row: a PPA needs ehem_tls_recover first); its 'Attended run' criterion stays open as worded; REQ-AUTH-011 — init with policy 0x0 / 0x7 and the read-back, the second-init 409 'device already initialised', and the RTC 403 → EHEM_ERR_DEVICE 'device RTC not set - run a check-in first' live for the first time; REQ-OPS-010 — random without a token on an uninitialised module, automated; REQ-OPS-015 — the pubkey seal on an uninitialised module → 409 → EHEM_ERR_STATE, live for the first time (a difference-log row, as the OAS); REQ-SYS-003 — the check-in of a freshly wiped module; from the policy 0x0 leg's integration label: test_keymgmt_list_pubkey_live (REQ-KEY-010), test_keymgmt_search_live (REQ-KEY-011) and test_ecdh_live (REQ-OPS-004) passed on a policy-0x0 module (each reads the policy and asserts its branch). Findings for the lead: (a) MSYS2 UCRT64 moved to OpenSSL 4.1.0 (built 2026-11-15): src/crypto_shim_openssl.c:246 (ASN1_STRING_length, deprecated in 4.1 → ASN1_STRING_get_length) and :250 (X509_NAME_get_text_by_NID, deprecated in 4.0) fail -Werror on the Windows OpenSSL leg — pre-existing, outside this step's files (src/ is not changed here), and it will turn the push run's 'Windows (MinGW, OpenSSL)' leg red unless fixed first; fixing the source is not enough (found by the review): the leg's link assertion (ci.yml:195-196, pre-existing, outside this step's edits) greps `DLL Name: libcrypto-3`, but MSYS2's openssl 4.1.0 ships ucrt64/bin/libcrypto-4-x64.dll and libssl-4-x64.dll (`tar --zstd -tf` of the package) and the cross-built libencedo-hem.dll imports libcrypto-4-x64.dll (`objdump -p`, mingw/build-openssl-probe and mingw/fix/build-openssl-probe), so the step would then fail with 'libencedo-hem.dll does not import OpenSSL's libcrypto' — one option is a version-agnostic pattern such as `DLL Name: libcrypto-[0-9]`; both are the lead's decision — done by STEP-M14-288 (REQ-BUILD-007 rev 6, approved by the user 2026-11-29: the two calls replaced, the assertion `libcrypto-[0-9]`); MSYS2 cmocka is 2.0.2 (built 2026-10-30) — the whole test tree compiles and links against it. (b) Another session's hem-playground (Compose project hem-js, ~/repo/encedo-hem-js-api) ran on this host meanwhile, published on 127.0.0.1:18443 / [::1]:18443 — no overlap with 443; every SDK request of these runs verified TLS against the run's own Caddy root, so none could have reached another module. (c) The project 'hem-playground' (the STEP-M14-280 volumes) was not touched; the shared image tag hem-playground:latest was rebuilt from the same commit. Not done here: the push / dispatch and the records after them (the user, then the lead); GCC 16 over the compile commands (no GCC 16 on the host); the CI-dependent criteria (REQ-TEST-010 criteria 1 and 4, REQ-BUILD-002 rev 2, REQ-BUILD-012 push / dispatch / rc1, REQ-SYS-022 'Disposable') carry the local evidence in a note and stay open; REQ-TEST-007's REQ-SYS-022 criterion is the §4.3 run's; no REQ status, revision or TRACE change (the lead's). The hosted virtual HEM and the physical device were not contacted by any run of this step. REQ-BUILD-012 rev 3, the KDF count (implemented 2026-11-29 after the user's 'Approve as written'; Notes, 'Speed decisions'; evidence.tests, the five rev-3 entries). tests/support/integration_env.h — under EHEM_TEST_KDF_SEAM only: proto_auth.h (src/) and <stdint.h>; EHEM_TEST_KDF_DEFAULT 600000u (REQ-AUTH-001, src/proto_auth.c:34); the pure ehem_test_kdf_parse (EHEM_TEST_KDF_UNSET / _VALID / _MALFORMED: ASCII digits only, 1..4294967295, overflow-checked) and ehem_test_kdf_effective (the value, or the default when unset); ehem_test_kdf_state (reads the variable once per TU; calls ehem_auth_test_set_kdf_iters only when it is set, with one '[kdf-count]' stderr line naming the count; malformed → the reason on stderr and exit 1) behind ehem_test_kdf_apply and ehem_test_kdf_iters; applied from ehem_require_test_url (after the URL skip, before the gate) and from ehem_test_options (every harness context). The firmware gate gains check_13x / check_sim: with the variable set, the -sim test on the same version read, first (exit 1, 'nothing signed in'), and EHEM_TEST_ANY_FIRMWARE=1 then switches off only the 1.3.x test. Unconditional: ehem_test_fw_is_sim moved here from disposable_env.h (one definition, shared by the guard's -sim read and the gate). disposable_env.h: ehem_require_disposable applies the count right after the guard (macro only); the placement comment. tests/disposable/playground_init.c: the count applied after the guard and the host checks, before the passphrase and the first request (step 1a; malformed → exit 1), an #error without the macro, the variable in the header comment. tests/integration/test_auth_live.c raw_login: ehem_test_kdf_iters() instead of the literal 600000, with the reason. tests/unit/test_kdf_env.c (new; ehem_add_unit_test + EHEM_TEST_KDF_SEAM; verifies: REQ-BUILD-012): the parser, the effective count, the -sim rule. .github/workflows/ci.yml: `EHEM_TEST_KDF_ITERS: '1000'` in the live job's env with a comment (what it does, why init and sign-ins agree, the -sim refusal, where 600 000 stays covered, the saving), the header sentence. tests/unit/check_ci_workflow.cmake: the rule and the summary line. tests/README.md: the variable row, the integration_env paragraph, the firmware-gate paragraph, the 'Live tests in CI' bullet 'The KDF count', the check paragraph, the replay recipe (EHEM_TEST_KDF_ITERS=1000) and its closing paragraph. CMake: tests/CMakeLists.txt (ehem_add_integration_test), tests/integration, tests/disruptive and tests/disposable CMakeLists.txt, tests/unit/CMakeLists.txt. Deviations from the lead's design, each with its reason: (a) the seam is hidden in the shared library (`nm -D --defined-only libencedo-hem.so` lists no ehem_auth_test_* symbol), and the design's 'src/ already on those targets' include path via ehem_test_support — check' did not hold for 13 of the 36 live targets: the 10 of ehem_add_integration_test (test_system_live, test_checkin_live, test_config_live, test_defrag_live, test_keymgmt_live, test_keymgmt_search_live, test_keymgmt_list_pubkey_live, test_logger_live, test_verify_live, test_random_live), the two disposable tests and playground_init linked the shared SDK; a shared-linked test cannot call the seam and would sign in at 600 000 against a module initialised at 1000 (a wrong key). They now link the static SDK target itself (${EHEM_STATIC_TARGET}: its PUBLIC include path is include/ only, src/ PRIVATE), not the shared one; the other 23 live targets link ehem_test_support as before. (The first rev-3 version linked the 13 through ehem_test_support too, whose PUBLIC include path holds src/ — the compile-time guard that kept them on the public API was gone, and the record said 'src/ reaches them only through integration_env.h's guarded include', which was not so; fixed by the review fix (R4) below.) Consequence: no live test runs against the shared library any more — its exports stay checked by export_symbols and consumer_interface (which runs a consumer on the installed shared variant), and its code is the static one's; the lead names this to the user before the commit (finding (C) below). (b) EHEM_TEST_KDF_SEAM=1 is a directory-level add_compile_definitions in tests/integration, tests/disruptive and tests/disposable (every target there, playground_init and future tests included) instead of a target_compile_definitions per target: the same effect without a list a new test could miss; seam_scan.py shows all 36 live TUs with it, none without, and only test_kdf_env.c outside those directories. (c) With the variable set and a firmware without -sim, the disposable tests exit 77 and playground_init exits 2, not 1: their own -sim reads (REQ-TEST-010 criterion; REQ-BUILD-012 criterion 2's refusal exit) answer before the harness gate — no sign-in either way, and the job's skip check turns the 77 red. (d) ehem_test_fw_is_sim sits outside the macro, so encedo-hem-tool's view gains that one unused pure function; the gate's flags are constants there — the preprocessed diff and the differential stub run show the same behaviour byte for byte. (e) The -sim and 1.3.x tests share the gate's one version read (no extra request). (f) The ci.yml rule takes the harness's rule (leading zeros are digits) and also refuses the name under another job-level key and a second entry. Not changed: src/ code (one comment, the seam's in src/proto_auth.h, corrected by review fix R8), include/, REQ-AUTH-001's 600 000 pin (test_auth.c's fixture test sets 600000 itself), ./dev (see finding (B)), release.yml, REQ-TEST-008 (see finding (A)), docs/FW-1.3.1-DIFFERENCES.md (no new virtual-HEM finding). Local modules only (replay290.py, project pg-ci-290, 127.0.0.1:443, under pg-local.lock): two replays — rev 3 (17:46-17:56Z) and its review fix (18:35-18:44Z) — each creating two fresh modules, initialised at 1000 rounds, wiped and re-initialised by the disposable label, and removed; the hosted virtual HEM and the physical device were not contacted. Review fixes of rev 3 (2026-11-29, the review of the uncommitted rev-3 diff, eight findings; evidence.tests, the 'rev 3 review fix' entries): (R4, finding 4) tests/CMakeLists.txt ehem_add_integration_test and tests/disposable/CMakeLists.txt ehem_disposable_target link ${EHEM_STATIC_TARGET} directly instead of ehem_test_support, so the 13 public-API live TUs compile with include/ + tests/support (+ tests/disposable) and no src/ again (seam_scan2.py), and the review's probe that includes json.h / transport.h fails with their flags ('json.h: No such file', internal_probe.py); integration_env.h declares 'void ehem_auth_test_set_kdf_iters(uint32_t iters);' under the macro instead of including src/proto_auth.h — a deviation from the design's include, for the same reason — and tests/unit/test_kdf_env.c includes both declarations, so a mismatch is a compile error (a probe with the harness prototype changed to int: 'conflicting types', rev3-fix/protocheck); the tool's view now also compiles with the macro and no src/. (R7, finding 7) tests/unit/check_ci_workflow.cmake read CMAKE_MATCH_<n> after ehem_step_flush(), whose own MATCHES (run for a pending live step) reset them: a job-level key after the live job's steps was read as '' (an env: block there was not taken for the job's env, and the KDF rule refused a valid ci.yml) and a job or top-level key after the live job as '' (pre-existing for HEAD's rules, which then named job ''); each branch now copies the groups before the flush; ci_check/negatives4.py (a copy of negatives3.py, which stays) adds 7 cases — the live env: after its steps passes, with '0' or without the KDF entry fails with the KDF messages, a job 'extra' after live with the KDF env or a -L integration call fails naming job 'extra', a top-level env: after jobs: fails naming 'env', a unit-only job after live passes — 60 as meant; the same 7 on the pre-fix rule: 5 misread (negatives4-prefix-control.log). (R3, finding 3) tests/README.md: the replay recipe runs in a subshell (none of its exports outlives it, EHEM_TEST_KDF_ITERS above all), and 'It is safe because nothing else uses it' is reworded — only the job sets it; the -sim condition keeps a physical device safe but cannot tell the job's module from the hosted virtual HEM, and ./dev passes an exported value through (REQ-BUILD-004), so it must never stay exported in a shell used for ./dev test it --virtual; the variable row says the same; the integration_env paragraph names the new link split. (R2, finding 2) the DoD push box re-opened for the rev-3 tree. (R8, finding 8) comments: test_system_live.c, test_config_live.c, test_random_live.c, test_verify_live.c and ehem_test_keys.h no longer say 'the shared library'; integration_env.h (the EHEM_TEST_ANY_FIRMWARE line, the KDF paragraph, the seam's declaration); disposable_env.h (the placement note); the three CMakeLists.txt comments; src/proto_auth.h (comment only: the seam applies to every passphrase sign-in and to ehem_device_init, and the live harness uses it under EHEM_TEST_KDF_SEAM — no longer 'unit-test use only'); ci.yml's KDF comment (the helper's -sim refusal is exit 2). Findings for the lead (rev 3; the reviewers' fix is a lead decision, not made here): (A) findings 1 and 6 — REQ-TEST-008's statement (the Override bullet: EHEM_TEST_ANY_FIRMWARE=1 prints '[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE' and continues without the probe; criterion 3: the gate 'sends nothing'; 'header-only, public API only') does not match the gate when EHEM_TEST_KDF_ITERS is set: the version read is still sent, the note differs ('the 1.3.x check is disabled … so the -sim check still runs') and a non-sim target exits 1 (stub run SA). The design (lead note 'EHEM_TEST_ANY_FIRMWARE does not switch this off') and tests/README state that rule, no REQ statement does — REQ-BUILD-012 rev 3 says only that with the variable set the gate 'also requires' -sim. Both are approved statements (REQUIREMENTS-MANAGEMENT §6.1), so the code keeps the design's safer reading and the lead puts a §6.2 addendum to the user — e.g. REQ-TEST-008's Override: 'with EHEM_TEST_KDF_ITERS set (REQ-BUILD-012 rev 3) the override disables only the 1.3.x part; the version read and the -sim check still run', or the same rule in REQ-BUILD-012's KDF-count bullet. The 'public API only' wording holds for the gate's own parse (ehem_system_version); the KDF hook beside it calls one hidden seam, declared in the header, no src/ header (R4). Without the variable — and for encedo-hem-tool, which never defines the macro — the gate is REQ-TEST-008's, unchanged (stub runs U and T). (B) finding 5, and the optional part of 3 — ./dev passes a set EHEM_TEST_KDF_ITERS through to ./dev test it --virtual without a word; the hosted virtual HEM is a -sim build initialised at 600 000, so such a run signs in with wrong keys throughout (~350 sign-ins, times ./dev's until-pass repeat; the module raises its sign-in delay for every user after repeated failures). Not changed here: REQ-BUILD-004 (implemented) states 'Every other EHEM_TEST_* variable passes through unchanged', so a die or an unset in ./dev changes that statement (§6.1), and this step's Files list ./dev as not changed; the README now tells developers not to export it (R3). Proposal: REQ-BUILD-004 rev 8 — ./dev test it|all refuses a set EHEM_TEST_KDF_ITERS before any build, on both targets ('the reduced KDF count is the live CI job's only, REQ-BUILD-012'); a warning like the CACERT / INSECURE / HOSTNAME one would fit the current statement but would not stop the run. (C) finding 4's second half — no live test exercises libencedo-hem.so any more (deviation (a)); its exports stay checked by export_symbols and consumer_interface; to be named to the user before the commit. THE USER'S DECISIONS (2026-11-29, asked by the lead): (A) 'ANY_FIRMWARE wins' — EHEM_TEST_ANY_FIRMWARE=1 switches the whole gate off, the -sim check of a set EHEM_TEST_KDF_ITERS included; REQ-TEST-008 stays as it is, REQ-BUILD-012 rev 4 says so in its KDF-count bullet and the rev-3 criterion; the gate (integration_env.h ehem_test_require_firmware) now returns at the override with REQ-TEST-008's note before any request — a malformed EHEM_TEST_KDF_ITERS still exits 1 first; the gate's own diff against HEAD is only the KDF additions; the disposable tests' and playground_init's own -sim reads (REQ-TEST-010) are unchanged and not switched off by the override. (B) 'No need to add README warning' — no ./dev guard (REQ-BUILD-004 unchanged), and the README warnings the review fix had added (the variable table row, the CI section, the replay recipe's paragraph) are removed; the recipe's subshell stays. (C) 'Accept, all static (Recommended)' — the 13 live targets stay on the static SDK. Re-proof of rev 4: scratchpad step-m14-290/rev4/ (verify.sh, stub/run_stubs5.sh — case SA now expects no gate version read)."
reopened: []
cancelled: null
---

**Goal:** GitHub CI runs the SDK's live suite against a virtual HEM that the
job itself creates (ARCHITECTURE §11 M14 phase 6, decided 2026-11-29). A job
`live` in `.github/workflows/ci.yml` — Linux, gcc / wolfSSL, one leg per
device policy 0x0 and 0x7, only on `workflow_dispatch` and `v*` tag pushes —
starts a fresh hem-playground module on the runner's loopback interface,
initialises it with a passphrase generated in the job, runs the
`integration`, `disruptive` and `disposable` labels against it, uploads only
the ctest logs after a passphrase-leak check, and removes the module
(REQ-BUILD-012). Device init and wipe have live tests of the new disposable
class (`tests/disposable/`, label `disposable`), which, like the init helper,
pass the REQ-TEST-010 guard (`EHEM_TEST_DISPOSABLE=1` and a loopback host
parsed with libcurl's `curl_url`) before any request (REQ-TEST-007 rev 3).
An offline check of ci.yml, run as a `unit` CTest on every leg, proves that
only the live job runs live labels or sets `EHEM_TEST_URL` (REQ-BUILD-002
rev 2, REQ-TEST-002 rev 2). Every live test carries a CTest `TIMEOUT` of
300 s. The lead commits on a branch; the user pushes it and dispatches the
workflow; that run is the CI evidence STEP-M14-300 cites.

**Notes:**

*Provenance* (kept from the placeholder):

- **Input from STEP-M14-280** (moved here by the user, 2026-11-27): the
  lead's CI prototype in the scratch space — `playground-experiment.yml`
  (`workflow_dispatch`, a matrix over policy 0x0 / 0x7, a fresh playground
  per job, the in-job init, the integration and — the user's choice —
  disruptive labels, ctest logs only), `playground_init.c` and the local
  replay `replay.sh`. Open for the detailing: the trigger — GitHub documents
  `workflow_dispatch` as needing the workflow on the default branch (the
  web UI's Run button); `gh workflow run … --ref <branch>` reportedly works
  from another branch.

- **User decisions 2026-11-29** (the four STEP-M14-290 questions, asked after
  STEP-M14-270 closed, i.e. "just before RC1" as the user asked on
  2026-11-26):
  - *Shape:* a self-hosted hem-playground module per CI job (Linux; matrix
    policy 0x0 / 0x7; an in-job init with a loopback guard; Windows stays
    `unit` only). The hosted module stays the developers' target; no pool.
  - *api.encedo.com:* all of it — the init's check-in and every
    cloud-contacting test, the `disruptive` ones included.
  - *REQ-TEST-007:* option (b) — a new class: live init / wipe tests are
    allowed only against a disposable module the run itself created (a
    parsed loopback host plus an explicit opt-in variable); attended-only
    stays for hosted and physical modules.
  - *Trigger:* `workflow_dispatch` and release-candidate / release tags;
    ordinary pushes stay `unit` only.
  - Before the question, the local replay of the prototype job ran on
    development d40cb3d (2026-11-28/29, a fresh local module per policy):
    policy 0x0 integration 29 / 29 + disruptive 4 / 4, policy 0x7 29 / 29 +
    4 / 4, about 12.5 min per policy job, no passphrase in the ctest logs.
  - Next: the §6.2 impact analysis of the REQ / ARCHITECTURE changes these
    decisions need, the user's approval of it, then this step's detail.

- **Approved 2026-11-29:** the user approved the §6.2 impact report of these
  decisions with "OK", as written. Applied the same day, before this step
  starts (not this step's work, listed so the step builds on it): REQ-TEST-002
  rev 2 and REQ-BUILD-002 rev 2 (statements unchanged; criteria and
  rationale), REQ-TEST-007 rev 3 (meaning change: the disposable class), new
  REQ-TEST-010 and REQ-BUILD-012 (approved); ARCHITECTURE.md §1 (the CI rule,
  the `disposable` label, the dangerous-operations bullet), §9 (the CI
  sub-bullet, the disruptive bullet, the "Disposable-module class" and the
  narrowed "Attended-only" bullets) and §11 M14 phase 6 (the experiment
  record became the decision record); BACKLOG.md "Candidates" (`./dev
  playground up|down`, a pool of hosted modules). The three revised REQs are
  `needs-reverify` until this step is done. The lead regenerates
  requirements/TRACE.md.

- **Speed decisions after the implementation (user, 2026-11-29)** — after
  the lead's measurement of the live suite's time (evidence.notes, first
  paragraph): "Pace 0 before the dispatch (Recommended)" — the live job's
  `EHEM_TEST_PACE_MS` is `'0'` (done, 08087d7); and, asked about a low
  client-side PBKDF2 count on the job's own module, "Now, before the
  dispatch", then the §6.2 report "Approve as written (Recommended)":
  REQ-BUILD-012 rev 3 — the job sets `EHEM_TEST_KDF_ITERS: '1000'`
  job-wide; `tests/support/integration_env.h` applies it to every live-test
  context through `ehem_auth_test_set_kdf_iters` (src/proto_auth.c:94),
  compiled only under a guard macro the SDK's own test targets define (so
  encedo-hem-tool's suites are unchanged); a malformed value fails before
  any request; with the variable set the firmware gate refuses a firmware
  not ending in `-sim` (exit 1) before any sign-in; `playground_init`
  applies the same count after its guard; test_auth_live's raw derivation
  (test_auth_live.c:341) uses the harness count; ci.yml, the offline check
  and tests/README follow. REQ-AUTH-001's 600 000 pin is unchanged.
- **The detail approved 2026-11-29** (the user's answers to four questions
  on this Goal / Notes / DoD, asked after the review of these edits):
  - "Approve both (Recommended)" — this detail, the bullets and criteria of
    REQ-TEST-010 and REQ-BUILD-012, and the §6.2 addendum for REQ-SYS-022
    (rev 3, applied by the lead before the step starts: the attended-only
    bullet narrowed to "no live CTest except the disposable class; attended
    on hosted and physical modules", implemented → needs-reverify);
    REQ-SYS-014 (rev 5) and REQ-AUTH-011 (rev 6) got a dated rationale-only
    note instead of an edit of their revision history.
  - "Guard refuses on proxy (Recommended)" — the guard refuses when a proxy
    variable is set and `NO_PROXY` does not cover the host (REQ-TEST-010,
    the "Proxies" bullet; Notes 1).
  - "ubuntu-latest" — the `live` job runs on `ubuntu-latest`, like the
    `unit` legs (Notes 5, 6).
  - "RC gate checks it (Recommended)" — release.yml stays unchanged; the RC
    gate (STEP-M14-300) and the release gate (STEP-M14-320) require the
    tag's `live` legs green before the candidate / release is declared good
    (Notes 10).

*Files* — new: `tests/support/disposable_env.h` (the guard),
`tests/unit/test_disposable_guard.c`, `tests/unit/check_ci_workflow.cmake`,
`tests/disposable/CMakeLists.txt`, `tests/disposable/disposable_init.h` (the
init routine shared by the helper and the tests),
`tests/disposable/playground_init.c` (the helper),
`tests/disposable/test_wipe_classic_disposable.c`,
`tests/disposable/test_wipe_factory_disposable.c` (names may change; keep
"disposable" in them). Changed: `.github/workflows/ci.yml`,
`tests/CMakeLists.txt` (also the `EHEM_LIVE_TEST_TIMEOUT` cache variable,
Notes 4), `tests/unit/CMakeLists.txt`,
`tests/integration/CMakeLists.txt`, `tests/disruptive/CMakeLists.txt`,
`tests/README.md`, the attended-only texts listed in Notes 7 (README.md,
docs/COVERAGE.md, docs/API-GUIDE.md, two comments in `include/`, one in
`tests/integration/test_random_live.c`), ARCHITECTURE.md TLDR (record-only,
below). Not changed: `release.yml`, `src/`, the API in `include/` (comment
lines only — no SDK behaviour change; the `docs_coverage` gate is
unaffected), `./dev` (REQ-BUILD-004; `./dev playground` is a BACKLOG
candidate).

*1. The guard (REQ-TEST-010)* — `tests/support/disposable_env.h`,
header-only (`static inline`, `-std=c99`, the `EHEM_WARNING_FLAGS`),
including the public SDK headers, `integration_env.h` and `<curl/curl.h>`;
binaries that include it link `CURL::libcurl`. Not in `integration_env.h`:
encedo-hem-tool's live suites include that header from the SDK submodule and
would then need libcurl headers and a libcurl link for nothing.
`tests_backend_free` stays green (no wolfSSL / OpenSSL header).
- `const char *ehem_test_disposable_refusal(const char *url, const char
  *opt_in)` — pure: NULL when the run may proceed, else a static reason
  ("EHEM_TEST_DISPOSABLE is not exactly 1", "EHEM_TEST_URL does not parse",
  "the host of EHEM_TEST_URL is not a loopback host"). `curl_url()` +
  `curl_url_set(CURLUPART_URL, url, 0)` + `curl_url_get(CURLUPART_HOST)`,
  then REQ-TEST-010's host rule: ASCII case-insensitive `127.0.0.1`,
  `[::1]`, `localhost`, or longer than `.localhost` and ending with it;
  everything else refused. `curl_url` makes no request.
- `const char *ehem_test_proxy_refusal(const char *host, const char
  *const vars[8])` — pure (the user's decision 2026-11-29, REQ-TEST-010
  "Proxies"): `vars` are the values of `http_proxy`, `HTTP_PROXY`,
  `https_proxy`, `HTTPS_PROXY`, `ALL_PROXY`, `all_proxy`, `NO_PROXY`,
  `no_proxy` (NULL = unset); NULL when none of the six proxy values is
  non-empty or `NO_PROXY` / `no_proxy` covers `host` by REQ-TEST-010's rule,
  else "a proxy variable applies to the host of EHEM_TEST_URL". The wrapper
  `ehem_require_disposable` (below) and the helper fill `vars` with
  `getenv` and call it right after the host check.
- `int ehem_test_fw_is_sim(const char *fwv)` — pure: 1 when `fwv` ends in
  `-sim` and has something before it, else 0 (NULL included).
- `const char *ehem_test_disposable_sim_refusal(int *read_failed)` — the
  defence in depth after the guard (REQ-TEST-010, "Why not the firmware
  string"): one `ehem_system_version` without a token on a context with
  `ehem_test_options()` and `no_auto_checkin` (the shape of
  `ehem_test_require_firmware`, which keeps no `fwv` to reuse); NULL when
  `ehem_test_fw_is_sim(fwv)`, else a static reason ("the target's firmware
  is not a -sim build", or, with `*read_failed` set, "the version read
  failed"). Not switched off by `EHEM_TEST_ANY_FIRMWARE`. It keeps out a
  physical device forwarded to a loopback port (plain `http://` through
  the forward avoids the TLS name check, and a wipe works over HTTP,
  system.h:589-594); a hosted module forwarded that way is `-sim` too and
  is kept out by the opt-in alone.
- `void ehem_require_disposable(void)` — for tests: reads
  `EHEM_TEST_URL` / `EHEM_TEST_DISPOSABLE`; on a guard refusal prints
  `[disposable-guard] skipped: <reason>` on stderr and exits 77 (no
  request); then the `-sim` check — not `-sim` → the same skip line and
  exit 77, a failed read → exit 1 (the configured target is unusable, as
  the firmware gate); then `ehem_require_test_url()` (the REQ-TEST-002
  skip, the REQ-TEST-008 firmware gate). The helper calls the same two
  functions itself (Notes 2) and exits 2 on a refusal, 1 on a failed read,
  so tests and helper cannot drift.
- Unit test `tests/unit/test_disposable_guard.c` (`ehem_add_unit_test`, plus
  `CURL::libcurl`): the accept / refuse vectors and the pinned libcurl facts
  of REQ-TEST-010's first criterion, plus `ehem_test_fw_is_sim` (`1.3.2-sim`
  and `1.3.1-sim` yes; `1.3.1`, `1.3.1-simx`, `-sim`, `""`, NULL no);
  `verifies: REQ-TEST-010`. It runs on
  every CI leg, so a libcurl parser change (ubuntu-latest's and MSYS2's
  libcurl are newer than the dev host's 8.5.0) turns the leg red.
- libcurl 8.5.0 behaviour (dev host, Ubuntu 24.04, scratch probe
  2026-11-29 — step-m14-290-detail/urlprobe.c in the session scratchpad):
  `[::1]` comes back bracketed and `[0:0:0:0:0:0:0:1]` as `[::1]`;
  userinfo is split off (`https://localhost:x@evil/` → `evil`,
  `https://[::1]@evil/` → `evil`); `?` / `#` end the authority
  (`https://evil?.localhost` → `evil`); case and a trailing dot are kept
  (`LOCALHOST`, `localhost.`); `127.1`, `0x7f.0.0.1`, `2130706433` and
  `127.0.0.01` become `127.0.0.1`; `%6cocalhost` is decoded to `localhost`;
  a zone id is split off (`[fe80::1%25eth0]` → host `[fe80::1]`); a
  backslash or `%2f` in the host is `CURLUE_BAD_HOSTNAME`; `.localhost` and
  `a..localhost` parse (the rule refuses the first, accepts the second —
  still under `.localhost`); port 65536 is refused, port 0 parses.

*2. The init routine and the helper (REQ-BUILD-012)* —
- `tests/disposable/disposable_init.h` (`static inline`, public API):
  generate a master mnemonic (`ehem_mnemonic_generate`), derive the master
  secret, free / scrub the words, fill `ehem_init_params` (the given
  passphrase, policy, user, email, hostname — the parsed host of
  `EHEM_TEST_URL` for a first init —, `ip` 192.168.7.1/24, `storage_mode`
  81, `storage_disk0size` 8388608 sectors, as the prototype and the hosted
  module), `ehem_device_init`, scrub the secret on every path, then wait
  until `ehem_system_status` reports `format` done (bounded 120 s, paced by
  `request_pace_ms` like `integration_env.h`'s reboot wait — no sleep
  primitive, so it builds on every leg incl. MinGW). The mnemonic is never
  printed or written: nobody needs the master persona of a module that dies
  with the job.
- `tests/disposable/playground_init.c` → executable `playground_init`,
  built with the tests on every leg, not a CTest (like `tests/release`'s
  `tls-probe`). From the scratch prototype (step-m14-280/ci/playground_init.c)
  with these changes: the target is `EHEM_TEST_URL` with `EHEM_TEST_CACERT`
  (the variables the tests use) and the passphrase `EHEM_TEST_PASSPHRASE`;
  the policy is `--policy <n>` (base 0; any bit outside the `EHEM_POLICY_*`
  set → exit 2); the exact allow-list is replaced by the REQ-TEST-010 guard
  (`EHEM_TEST_DISPOSABLE` must be `1`); the prototype's `-sim` check
  (defence in depth against a physical device behind a loopback forward)
  becomes `ehem_test_disposable_sim_refusal()` of Notes 1, the function
  the tests call, and the version read also requires a 1.3.x `fwv`
  (`ehem_test_fw_is_13x`); an already initialised module → exit 1 "not a fresh module", no
  init (the prototype left a seeded module alone and exited 0); RTC unset →
  `ehem_system_checkin` first; then the shared init routine; then a login and
  `ehem_system_config` — policy read back equal to `--policy`, else exit 1.
  Exit 0 done, 1 failure, 2 usage or refused target; one `atexit` cleanup
  scrubs the passphrase copy and the master secret on every exit path;
  output: findings only (no passphrase, mnemonic or token). The prototype's
  `cc … -lencedo-hem` line in the workflow goes: CMake builds the helper.

*3. The disposable tests (REQ-TEST-007 rev 3, REQ-TEST-010)* —
`tests/disposable/CMakeLists.txt`, added by `tests/CMakeLists.txt` after
`disruptive`; each declared like an integration test (public API on the
shared SDK — the static one when `EHEM_BUILD_SHARED=OFF` —, cmocka,
`CURL::libcurl` for the guard) with `LABELS disposable`,
`SKIP_RETURN_CODE 77`, `TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT}` and
`RUN_SERIAL TRUE`. Both run the same sequence, one with
`EHEM_WIPE_CLASSIC`, one with `EHEM_WIPE_FACTORY`, and leave the module
initialised with the leg's passphrase and policy, so their order does not
matter as long as they never overlap — `RUN_SERIAL` keeps each of them from
running beside any other test under `ctest -j` / `CTEST_PARALLEL_LEVEL`
(CTest keeps declaration order only in a serial run; nothing in the tree
sets `RUN_SERIAL` or `RESOURCE_LOCK` today). Both must run after every
other label: the job guarantees that with separate `ctest -L` steps
(Notes 5); a serial plain `ctest` (./dev, the job) runs them last by
declaration order; under `-j` that order is not guaranteed — tests/README
says so:
1. `ehem_require_disposable()` (Notes 1: the guard — no request before
   it —, the `-sim` check, `ehem_require_test_url()`); then
   `EHEM_TEST_PASSPHRASE` required (unset → 77 with the reason);
2. preflight: login, `ehem_system_config` → policy, user, email, hostname
   kept in memory (the leg's personalisation);
3. `ehem_system_wipeout(ctx, mode)` → `EHEM_OK` (REQ-SYS-014 /
   REQ-SYS-022);
4. wait until `ehem_system_status` reports `inited` false (bounded, paced);
   the factory test also reads the status over `http://<same host>` and
   prints the `https` member (the playground reported `https: false` until
   the re-init on 2026-11-27) — printed, not asserted: a PPA has no HTTPS
   then, the playground's Caddy keeps serving it;
5. uninitialised-device probes, each on a context that never logged in:
   `ehem_random(32)` twice → `EHEM_OK`, the draws differ (REQ-OPS-010);
   `ehem_hpke_seal` to a `pubkey` recipient (`DHKEM-X25519`, a fixed valid
   public key such as RFC 9180 A.1's pkRm) → `EHEM_ERR_STATE` / 409, the
   OAS rule that an uninitialised device answers 409 before it looks at the
   token (REQ-OPS-015) — if the playground answers otherwise, that is a
   docs/FW-1.3.1-DIFFERENCES.md row and the test prints a note naming it
   instead of failing (the `attestation_or_skip` pattern), not an SDK
   change; `ehem_device_init` before the check-in → `EHEM_ERR_DEVICE` / 403
   with "device RTC not set - run a check-in first" (REQ-AUTH-011; the wiped
   playground module has its RTC unset — observed 2026-11-27);
6. `ehem_system_checkin` → `EHEM_OK` (`api.encedo.com`; REQ-SYS-003);
7. re-init through `disposable_init.h` with the saved personalisation and
   policy and the same passphrase → `EHEM_OK`, format done;
8. verify: login, `ehem_system_config` → the saved policy, user and
   hostname; a second `ehem_device_init` → `EHEM_ERR_STATE` / 409 with the
   "already initialised" detail (REQ-AUTH-011).
Tags: `verifies: REQ-TEST-007, REQ-TEST-010, REQ-AUTH-011, REQ-SYS-003,
REQ-OPS-010, REQ-OPS-015` on both, plus `REQ-SYS-014` (classic) and
`REQ-SYS-022` (factory). No other REQ changes status (the §6.2 report: the
disposable tests add CI evidence; REQ-AUTH-011 / REQ-SYS-014 / REQ-SYS-022
keep their attended-run criteria).

**REQ-SYS-022's statement bullet** (found by the review, 2026-11-29): its
statement block (heading :15, Rationale from :49) has, at :45-47,
"**Attended-only** (REQ-TEST-007): the factory wipe is a device wipe, so no
live CTest calls it, not even under `disruptive`; its live evidence is an
attended run recorded below" — false once `test_wipe_factory_disposable`
exists. The approved report listed REQ-SYS-022 as "Affected, NO action";
editing a statement bullet is a §6.1 change, not a record, so the lead puts
a §6.2 addendum to the user: REQ-SYS-022 rev 3 narrows the bullet to "no
live CTest except the disposable class (REQ-TEST-007 rev 3, REQ-TEST-010);
an attended run for hosted and physical modules" (status per §6.2 step 5);
REQ-SYS-014 (:84, the Revision 3 paragraph, "attended-only like the classic
one") and REQ-AUTH-011 (:154, "Verification stays **attended-only**") are
revision history and stay as written — each gets a dated rationale-only
"Revision" note instead. Approved by the user and applied 2026-11-29
(Notes, "The detail approved 2026-11-29"); the factory test is committed
only after that (REQ-SYS-014's and
REQ-AUTH-011's "no live CTest" criteria are under their History lists and
need no change).

What the disposable tests and the 0x0 leg prove for criteria that were
unit-only or deferred because they need an uninitialised or policy-off
module goes into this step's evidence, criterion by criterion; whether the
lead also cites it under those REQs (a record-only revision of their
evidence notes, not of a statement) is decided at the §4.3 run:
- REQ-SYS-014 — the classic-wipe sequence (200 → back uninitialised, RTC
  unset, check-in, re-init); REQ-SYS-022 — the same for the factory mode
  (its "Attended run" criterion stays open as worded); REQ-AUTH-011 — init
  with a policy, the read-back, the second-init 409, and the RTC 403 →
  `EHEM_ERR_DEVICE` live for the first time (unit-only so far:
  `test_init_device_errors`); REQ-OPS-010 — random without a token on an
  uninitialised module, automated (the lead's attended run of 2026-11-27
  recorded it once); REQ-OPS-015 — the pubkey seal on an uninitialised
  module → 409 (unit-only so far: `test_seal_pubkey_any_token`);
- from the policy 0x0 leg's `integration` label (no new test): the
  policy-off branches of REQ-KEY-010 (`/pubkey` without `pubkey_in_list`),
  REQ-KEY-011 (`with_pubkey` without `pubkey_in_search`) and REQ-OPS-004
  (the raw-ECDH 403 with the hint) — so far run only on the lead's local
  module.
The RC-gate grep of STEP-M14-300 (`ehem_system_wipeout` / `EHEM_WIPE_FACTORY`
absent from `tests/integration` and `tests/disruptive`) stays valid: the
disposable tests live in `tests/disposable/`. It does not search for
`ehem_device_init` (REQ-TEST-007's first criterion names both); this step's
grep (DoD) does, and the lead may add the name to STEP-M14-300's grep.

*4. CTest `TIMEOUT` 300 s* — a cache variable `EHEM_LIVE_TEST_TIMEOUT`
(STRING, default `300`, seconds; in `tests/CMakeLists.txt` beside
`ehem_add_integration_test`), used in `ehem_add_integration_test` and on
every directly declared test of `tests/integration/` (the internal-linking
ones), `tests/disruptive/` and `tests/disposable/`; unit tests keep the
default. Checked with `ctest --test-dir <build> --show-only=json-v1` (every
test whose labels include `integration`, `disruptive` or `disposable` has a
`TIMEOUT` property equal to the configured value — 300 in a default
configure). The job passes no `--timeout` and keeps the default (the
prototype's `--timeout 900` goes: CTest applies the command-line value only
to tests without the property, so the limit cannot be raised from the
`ctest` command line — hence the cache variable). Basis: the slowest
binary took 101 s hosted / 72 s local (`test_derive_live`); `./dev test
it`'s `until-pass` retries get 300 s per attempt. The basis is the virtual
HEM only: STEP-M14-310 runs the same tests on the physical 1.3.1 device,
where `test_keygen_matrix_live` (24 key types incl. ML-KEM / ML-DSA; it
reproducibly stalled the fw-1.2.2 unit) may be slower — that step may
configure `-DEHEM_LIVE_TEST_TIMEOUT=<n>`; tests/README says so.

*5. The workflow (REQ-BUILD-012)* — **placement: a job `live` in
`.github/workflows/ci.yml`** (decided with this detail; the alternative, a
`live.yml` of its own, rejected). Checked 2026-11-29: ci.yml is on `main`
(the default branch) with `workflow_dispatch`, so Actions lists it and "Run
workflow" / `gh workflow run ci.yml --ref <branch>` dispatch it on any branch
with that branch's copy of the file — the new job runs from the branch
before it reaches `main`; ci.yml's `push:` has no filter, so it fires on tag
pushes too (the `v1.2.1` tag push ran CI 41693666571); a new `live.yml`
could not be dispatched before it is on `main`.
- **Concurrency:** ci.yml's workflow-level group is `ci-${{ github.ref }}`
  with `cancel-in-progress`, so a later push to a branch cancels a dispatched
  run on it — the whole run: a job-level `concurrency` on `live` cannot
  exempt the job from the workflow-level cancellation. This step's choice
  (REQ-BUILD-012 fixes only the outcome; not a user decision): change the
  workflow-level group to `ci-${{ github.event_name }}-${{ github.ref }}`:
  pushes and pull requests still supersede their own earlier runs per ref, a
  dispatch is superseded only by a later dispatch of the same ref, a tag is
  its own ref.
- **Header comment** (ci.yml:16-18, "integration tests need the dev-machine
  HEM and stay local … which CI never sets; dangerous tests never run
  automatically") rewritten: the `unit` legs run `-L unit` only; the `live`
  job (REQ-BUILD-012) runs the live labels against its own module, on
  dispatch and `v*` tags; Windows unit only; `implements: REQ-BUILD-002,
  REQ-BUILD-012` (+ the existing BUILD-006 / 007).
- **The job:** `name: Live suite on a fresh hem-playground (policy …)`;
  `if: github.event_name == 'workflow_dispatch' || startsWith(github.ref,
  'refs/tags/v')`; `runs-on: ubuntu-latest` (the user's choice 2026-11-29 —
  like the `unit` legs; the local replay runs on the dev host's Ubuntu
  24.04, so a difference between the two shows up only in CI, and the
  guard's unit test pins the libcurl facts on every leg); `timeout-minutes: 45`; `strategy: {fail-fast: false, matrix:
  {policy: ['0x0', '0x7']}}`; job-level `permissions: contents: read`
  (ci.yml has no top-level `permissions` block today); job env
  `EHEM_TEST_URL: https://test.localhost`, `EHEM_TEST_PACE_MS: '150'` (→ `'0'`, user decision 2026-11-29 after the speed measurement — evidence.notes); no
  `secrets.` reference; no workflow input (the playground commit is pinned
  in the file; a change is a commit).
- **Steps** (from the prototype, replayed on the dev host at d40cb3d):
  1. start the clock (`$RUNNER_TEMP/pg`, 0700);
  2. `actions/checkout@v5` (the SDK); `actions/checkout@v5` of
     `encedo/hem-playground` at `f475f49f0d85c915977a7e0544720f994b75ea17`
     into `hem-playground/`, `persist-credentials: false`; its `manager`
     submodule (and nested `sdk`) over HTTPS (`url.insteadOf` — the
     `.gitmodules` name SSH URLs), `protocol.file.allow=never`; the commit
     to the job summary;
  3. `.env` with `umask 077`: `SESSION_SECRET` (`openssl rand -hex 32`),
     `PG_DATA_KEY` (`openssl rand -base64 32`), a P-256 key and a 2-day
     self-signed certificate as `PG_ATT_KEY` / `PG_ATT_CERT`; then stop
     unless the resolved Compose model publishes on loopback only:
     `docker compose config --format json` (it needs the `.env`, hence
     after it) — every `ports` entry of every service has `host_ip`
     `127.0.0.1`, only `caddy` has `ports`, no service has `network_mode:
     host` (at f475f49: caddy `127.0.0.1:80` and `127.0.0.1:443`, app and
     redis none — probed 2026-11-29). The prototype's text grep for
     `"127.0.0.1:443:443"` proved presence, not "only": an added `"443:443"`
     or a `ports:` on `app` / `redis` passed it;
  4. `docker compose build --progress plain app`, `docker compose pull
     redis caddy` (timed); the commit pins the playground's code only — the
     base images (`node:24-alpine` in the Dockerfile's `FROM`,
     `redis:7.4-alpine`, `caddy:2.10-alpine` at f475f49) and the Alpine
     `openssl` package float — so the resolved digests go to the job
     summary: `docker image inspect --format '{{json .RepoDigests}}'` for
     redis and caddy, and for the app's base the `FROM …@sha256:` line the
     plain build log prints (the step checks which source shows it on the
     runner and records that);
  5. no `/etc/hosts` edit (the prototype's `127.0.0.1 test.localhost` line
     goes): libcurl — the SDK's and the curl CLI's — resolves `localhost`
     and `*.localhost` to `::1` and `127.0.0.1` itself, without reading
     /etc/hosts or DNS, tries `::1` (refused at once, Caddy listens on
     IPv4) and connects to `127.0.0.1` (strace and `curl -v`, libcurl
     8.5.0, 2026-11-29); `docker compose up -d`; poll `GET
     /api/system/version` until 200 (bounded); the app container's
     `openssl` package version (`apk info -v openssl`) to the job summary;
     `docker compose cp` Caddy's
     `/data/caddy/pki/authorities/local/root.crt` to `$RUNNER_TEMP/pg`,
     exported as `EHEM_TEST_CACERT` through `$GITHUB_ENV`; `fwv` and
     `inited` / RTC to the log (no body);
  6. `./scripts/install-deps-linux.sh --yes`; configure + build (gcc, Ninja,
     the default wolfSSL backend, tests on — the helper is a target);
  7. passphrase: `openssl rand -base64 24` into `$RUNNER_TEMP/pg/pass`
     (`umask 077`), `::add-mask::`; the helper with `EHEM_TEST_DISPOSABLE=1`,
     `EHEM_TEST_PASSPHRASE` read from the file in that step only, `--policy
     ${{ matrix.policy }}` (timed);
  8. `ctest --test-dir build -L integration --output-on-failure
     --no-tests=error --output-log $RUNNER_TEMP/ctest-integration.log` (one
     attempt per test — the `EHEM_TEST_REPEAT=1` shape: a flake turns the
     leg red);
  9. `if: ${{ !cancelled() }}` — the same for `-L disruptive` with
     `EHEM_ALLOW_DISRUPTIVE=1`;
  10. `if: ${{ !cancelled() }}` — the same for `-L disposable` with
     `EHEM_TEST_DISPOSABLE=1`;
  11. `if: ${{ !cancelled() }}`, `id: leak` — leak check: `grep -F -f pass`
     over every `ctest-*.log`; a hit fails the job and the upload step does
     not run (`if: ${{ !cancelled() && steps.leak.outcome == 'success' }}`);
     the line "no passphrase in <file>" per log. Every `if:` that starts
     with `!` is written inside `${{ }}`: a plain YAML scalar starting with
     `!` is a tag, so `if: !cancelled()` does not load and `if: !cancelled()
     && …` does not even parse (PyYAML, 2026-11-29; the prototype had it
     right);
  12. `actions/upload-artifact@v6`, name `ctest-logs-policy-<policy>`, path
     `${{ runner.temp }}/ctest-*.log` only, `retention-days: 7`;
  13. `if: always()` — timings, the playground commit, the image digests and
     the `openssl` package version to `$GITHUB_STEP_SUMMARY`;
  14. `if: always()` — `docker compose down -v -t 1` (the Node server
     ignores SIGTERM), remove `pass`, `att.key` and `.env`.
- Each ctest step reads `EHEM_TEST_PASSPHRASE` from the 0600 file inside its
  own `run:`; nothing writes it to `$GITHUB_ENV` or a log.

*6. The offline ci.yml check (REQ-BUILD-002 rev 2, REQ-BUILD-012,
REQ-TEST-002 rev 2)* — `tests/unit/check_ci_workflow.cmake`, CTest
`ci_workflow` (label `unit`, `cmake -P`, so it runs on every leg, Windows
included; no Python or YAML library): reads `.github/workflows/ci.yml` and
`release.yml` as text and removes comments before any rule is applied (a
`#` at the start of a line or after whitespace starts a comment to the end
of the line — YAML's rule; inside a `run:` block it is the shell's, which
executes nothing either — so the rewritten header comment may name labels
and variables); then it splits ci.yml into its jobs at the two-space keys
under `jobs:`, and fails with a message naming the rule unless: every `ctest`
call outside `live` carries `-L unit` and no other `-L`; `live`'s `ctest`
calls are `-L integration`, `-L disruptive`, `-L disposable` in that order;
`EHEM_TEST_URL` appears only inside `live`, and not at all in release.yml;
`EHEM_ALLOW_DISRUPTIVE` only in the disruptive step, `EHEM_TEST_DISPOSABLE`
only in the helper and disposable steps; `live`'s `if:` is exactly the
dispatch-or-`v*`-tag expression; `runs-on: ubuntu-latest` (Notes 5,
the user's choice); the matrix
`policy: ['0x0', '0x7']`; the hem-playground `ref:` is 40 hex digits; no
`secrets.` inside `live`; `permissions` with `contents: read`; the upload
`path:` names `ctest-*.log` only; the workflow-level concurrency group
contains `github.event_name` (Notes 5's choice); no Windows job runs a live
label; no `if:` value in either file starts with an unquoted `!`.
`verifies: REQ-BUILD-002, REQ-BUILD-012, REQ-TEST-002`. Negative checks on
scratch copies (each must fail with its message): `-L integration` added to
a `linux` step; `EHEM_TEST_URL` in a Windows step; the `live` steps
reordered; `secrets.X` in `live`; the concurrency group without the event
name; `if: !cancelled()` in `live`. And one copy that must pass: the same
`-L integration` in a `linux` step, but commented out (full-line and
trailing comment).

*7. Docs* — tests/README.md: the label table (a `disposable` row: "live
init / wipe on a module the run created; needs `EHEM_TEST_DISPOSABLE=1` and
a loopback `EHEM_TEST_URL` (REQ-TEST-010); in CI last in the live job"; the
`disruptive` row: "never automatically against a real device; in CI only in
the live job, against its own module"; the attended-only row narrowed to
hosted and physical modules); `EHEM_TEST_DISPOSABLE` in the variable table;
a "Live tests in CI" section (what the job runs and when, how to dispatch,
what it contacts — `api.encedo.com`, Docker Hub, the Alpine mirror,
github.com —, what it uploads, the leak check, how to replay it locally, the
timeouts); the TIMEOUT note (`EHEM_LIVE_TEST_TIMEOUT`, raised by a
configure for a slower device, e.g. STEP-M14-310); the disruptive
section's "Device wipe and initialisation have no live test at all
(attended-only, REQ-TEST-007), not even here" (tests/README.md:267-268);
that `disposable` tests are `RUN_SERIAL` and run last only in a serial run
or in their own `ctest -L disposable`.
Every other tracked text that says init and wipe have no live test or are
verified attended only — false once this step lands — is reworded to
"attended on hosted and physical modules; disposable-class tests on a
module the run created (REQ-TEST-007 rev 3)": README.md:43-44 ("device
initialisation and wipe are verified in attended runs only") and :233-236
(the `disruptive` bullet: "attended, never in unattended CI" — CI's live
job runs it against its own module — and "Device **wipe and
initialisation have no test at all** … attended runs only"); docs/COVERAGE.md:73
(the `auth/init` row, "attended-only verification") and :167-168 (the
wipe, "verified attended only"); docs/API-GUIDE.md:805 and :898 (the
`ehem_device_init` and `ehem_system_wipeout` index rows, "attended-only
verification"); include/ehem/auth.h:204-205 ("Both are verified
ATTENDED-ONLY … no live test exists for them") and
include/ehem/system.h:609 ("Verified attended-only (REQ-TEST-007): no live
test calls it") — comment lines only; tests/integration/test_random_live.c:21-23
(the uninitialised-device case "needs a wiped module — an attended run,
REQ-TEST-007" → covered by the disposable tests). Dated run records
(docs/FW-1.3.1-DIFFERENCES.md) stay as written. ARCHITECTURE.md: §1 / §9 / §11 M14 phase 6 were
written on 2026-11-29; two TLDR sentences still say otherwise — "a virtual
HEM in CI is M14 phase 6, not yet decided" (Test suites bullet, with "a
*disruptive* suite … that is never run automatically") and "integration
tests run locally … until CI gets device access … M14 phase 6 plans a
virtual HEM in CI" (CI bullet), plus "never in the default suite or CI" in
the dangerous-operations decision — corrected here to match §1 / §9
(record-only, no decision changes).

*8. Local replay before the push* — update the scratch `replay.sh`
(step-m14-280/ci/) to the committed files (the helper built by CMake, the
guard's variables, the three labels, the resolved-port check, no
/etc/hosts line, the digest lines, the leak check before the "upload") and
run it on the dev host on the step's commit: a fresh playground clone and
module per policy, `COMPOSE_PROJECT_NAME` of its own (the experiment
module's volumes survive), every `EHEM_*` / `VIRTUAL_*` variable cleared
first, so the hosted module and the physical device are never reached.
Recorded: per policy the timings, per label pass / fail / skip, the leak-check
lines.

*9. The CI run* — the lead commits on a branch cut from `development` (for
example `ci-live`), commit subjects `[STEP-M14-290] …`; the **user** pushes
it — that push run must show `live` skipped and every `unit` leg green — and
**dispatches** ci.yml on it (Actions → CI → Run workflow → the branch, or
`gh workflow run ci.yml --ref <branch>`). Recorded from the run: run id,
per leg the job time and the timing lines, per label the results, the
leak-check lines, the artifact listing (ctest logs only), every failure mode
seen (Docker Hub rate limit, the Alpine mirror, `api.encedo.com`
unreachable, a test timeout). After a green run the branch goes into
`development` (the user pushes). A red leg is fixed on the branch and
dispatched again.

*10. release.yml and the RC gate* — checked 2026-11-29: release.yml runs on
pushes to `main` and of `v*` tags (`on.push.tags: ['v*']`) and on dispatch,
independently of ci.yml (no `workflow_run`, no `needs` across workflows), and
its package.sh runs `ctest -L unit` only (scripts/release/package.sh:120).
So a `v*` tag push runs both workflows side by side — after this step ci.yml's
run of the tag includes the two `live` legs. STEP-M14-300 records the ci.yml
run of the `v2.0.0-rc1` push (its `live` legs) next to the release run;
release.yml stays unchanged, and the release does not wait for the live
job — the user's decision 2026-11-29 ("RC gate checks it"): STEP-M14-300 and
STEP-M14-320 each require the ci.yml run of their tag push to show both
`live` legs green before the candidate / release is declared good. REQ-BUILD-012's
`v2.0.0-rc1` criterion belongs to STEP-M14-300, which does not list
REQ-BUILD-012 today: the lead adds it to that step's `implements` and a DoD
box ("the ci.yml run of the `v2.0.0-rc1` tag push shows both `live` legs
green; run id recorded under REQ-BUILD-012"), so the REQ cannot become
`implemented` with that criterion orphaned (§3.2).

*Safety* — no CI target but the job's own module: the guard and the `-sim`
check in the helper and the disposable tests; `EHEM_TEST_URL` fixed in the job; no hem.env value,
hosted URL or repository secret in the workflow; no test or helper prints the
passphrase, the mnemonic or a token, the job's leak check proves the first;
the hosted module is reached by no step of this work (the local replay
clears the variables first); the physical device is not contacted.

*Not in scope* — `./dev playground up|down` and a hosted pool (BACKLOG.md
candidates); live tests on Windows; `EHEM_TEST_REBOOT_EACH` in CI; a switch
that skips the cloud-contacting tests (decision 2: all of them run); release.yml
changes.

*Size:* L (workflow, guard, helper, two disposable tests, the ci.yml check,
timeouts, docs, the local replay and the user's CI run; if it overruns a
day, the CI run and its records may close in a second session — not a split
step).

**Definition of done**
- [x] Before the step moves to `doing/`: the user's approval of this
      detail and of the bullets and criteria of REQ-TEST-010 and
      REQ-BUILD-012 recorded in the provenance (date, words); the
      REQ-SYS-022 addendum approved by the user and applied by the lead
      (REQ-SYS-022 rev 3; dated rationale-only notes in REQ-SYS-014 rev 5
      and REQ-AUTH-011 rev 6) before the factory test is committed. —
      2026-11-29: Notes, "The detail approved 2026-11-29" (four answers,
      verbatim); applied in the commit that moves this step to `doing/`.
- [x] The guard (`tests/support/disposable_env.h`) and
      `tests/unit/test_disposable_guard.c` green with every REQ-TEST-010
      vector, the pinned libcurl facts and the `ehem_test_fw_is_sim`
      vectors on `./dev ci` (gcc, clang),
      `./dev ci --openssl` (gcc, clang) and `./dev test asan`;
      `tests_backend_free` green; the MinGW cross build of the four ci.yml
      Windows legs (default, shared-only, static-only, OpenSSL) links the
      unit test against MSYS2's libcurl. — 2026-11-29: all of it except one
      leg: 8/8 cmocka tests green on the five local legs, tests_backend_free
      green; the MinGW cross build links test_disposable_guard.exe against
      MSYS2's libcurl-4.dll on the default, shared-only and static-only
      legs; the OpenSSL leg stops before linking, in pre-existing
      src/crypto_shim_openssl.c:246 / :250 (MSYS2's OpenSSL 4.1.0
      deprecations under -Werror; outside this step's files) — with
      -Wno-error=deprecated-declarations it links the unit test too.
      After the review fixes (the no-proxy blank rule and its vectors) the
      same on every leg, re-run (evidence.tests[0], [1]).
      Finding (a) fixed by STEP-M14-288 (REQ-BUILD-007 rev 6, approved by
      the user 2026-11-29): the cross build's OpenSSL leg now links every
      executable, test_disposable_guard.exe included, under `-Werror`
      against MSYS2's OpenSSL 4.1.0. **Open** until the CI legs of the
      pushed branch run the test. — 2026-11-30: CI run 46328045560 (the
      user's push of 7676cc6) and the dispatch 46328263578:
      `test_disposable_guard` Passed on all ten `unit` legs of each, the
      four Windows MSYS2 legs (libcurl 8.23.0; default, shared-only,
      static-only, OpenSSL) included (evidence.tests, the CI entries).
- [x] Refusal before any request (REQ-TEST-010 criterion 2): the stub runs on
      `127.0.0.2:<port>` (plain and with userinfo) and on `127.0.0.1:<port>`
      with the opt-in unset — every disposable test exits 77, the helper
      exits non-zero, the stub logs no request (scratch log in the
      evidence). — 2026-11-29: evidence.tests[3] — and the proxy case
      (http_proxy = the stub) the same; 0 requests logged.
- [x] The `-sim` check (Notes 1): a stub on `127.0.0.1:<port>` answering
      `GET /api/system/version` with a 1.3.1 `fwv` without `-sim`, opt-in
      `1` — every disposable test exits 77 and the helper exits 2, with the
      reason; the stub logs the version request and nothing after it; with
      `EHEM_TEST_ANY_FIRMWARE=1` the same (scratch log in the evidence). —
      2026-11-29: evidence.tests[4] (one version GET per binary, nothing
      after, with and without EHEM_TEST_ANY_FIRMWARE=1).
- [x] The helper `playground_init`: on a fresh local hem-playground module,
      check-in, init with `--policy 0x0` and (another fresh module) `0x7`,
      format done, policy read back, exit 0; on the now-initialised module
      exit 1 with no init; usage and guard refusals exit 2; ASan / LSan
      clean on each path; no passphrase or mnemonic in its output. —
      2026-11-29: the replays' init step for 0x0 and 0x7 (evidence.tests[9])
      and the ASan run (evidence.tests[5]: exit 0, then exit 1 'not a fresh
      module', usage / guard / -sim refusals exit 2, a failed read exit 1, no
      sanitizer report); its output names the firmware, the steps and the
      policy only; the passphrase in none of the logs.
- [x] Both disposable tests green on a fresh local module for policy 0x0 and
      0x7, each leaving the module initialised with the same passphrase and
      policy (read back afterwards); the probes' outcomes (random, the
      pubkey seal, the RTC 403, the second-init 409, the factory test's
      `https` member) recorded. — 2026-11-29: the final replay, 2/2 on both
      legs (and 2/2 under ASan, 0x7); the probes in evidence.tests[10]; each
      test's verify phase read back the saved policy, user and host name
      with the same passphrase, and after the label the helper still found
      the module initialised (ASan run).
- [x] REQ-TEST-007 rev 3: `git grep -n
      'ehem_device_init\|ehem_system_wipeout\|EHEM_WIPE_FACTORY' --
      'tests/*.c' 'tests/*.h' 'tests/*CMakeLists.txt' 'tests/*.cmake'
      ':!tests/unit'` (sources only — tests/README.md keeps naming the two
      functions in its label table) lists only files under
      `tests/disposable/`, each calling the guard before its first request
      (REQ-TEST-010 criterion 3); `ctest --show-only=json-v1`: every test of
      `tests/disposable/` labelled `disposable` only, `SKIP_RETURN_CODE` 77,
      `RUN_SERIAL` true. — 2026-11-29: evidence.tests[8] (grep, with
      `--untracked` before the commit) and [6] (the properties).
- [x] `ctest --show-only=json-v1`: `TIMEOUT` 300 (the default of
      `EHEM_LIVE_TEST_TIMEOUT`) on every `integration`, `disruptive` and
      `disposable` test, none added to `unit` tests; a configure with
      `-DEHEM_LIVE_TEST_TIMEOUT=600` shows 600 on the same tests. —
      2026-11-29: evidence.tests[6] (35 live tests at 300, then at 600; no
      unit test with the property).
- [x] ci.yml: the header comment, the concurrency group with
      `github.event_name`, the `live` job as in Notes 5 (every `!`-led
      `if:` inside `${{ }}`); the file parses (`python3 -I -c 'import
      yaml…'`); `ci_workflow` green on every local leg, its six negative
      copies fail with their messages and the commented-out copy passes. —
      2026-11-29: evidence.tests[0] and [7]; the deviations of Notes 5 in
      evidence.notes (1)-(3). After the review fixes: the matrix and
      secrets rules tightened, each live ctest step fails on a skipped test
      (ci.yml and the check); 30 negative copies fail, 3 pass
      (evidence.tests[7], [11]; evidence.notes, "Review fixes").
- [x] REQ-TEST-002's rev-1 criteria re-proven with evidence: `ctest` (all
      labels) with `EHEM_TEST_URL` unset exits green with the integration
      tests skipped; `ctest -L integration` with it set runs
      `test_system_live` (the local replay's log); the one helper named
      (`ehem_require_test_url`, integration_env.h). — 2026-11-29: 88/88
      with the 35 live tests Skipped (evidence.tests[0]); test_system_live
      Passed on both replay legs (evidence.tests[9]); every integration
      main() calls ehem_require_test_url(), every disruptive one
      ehem_require_disruptive(), the disposable ones ehem_require_disposable()
      (REQ-TEST-002's criteria, ticked there).
- [x] The local replay of the committed job: both policies, `integration`,
      `disruptive` and `disposable` green, the leak check clean; timings
      and per-label results recorded. — 2026-11-29: evidence.tests[9] (run
      on the working tree the lead commits; the records written after it —
      the step file, the REQ files, the difference log — are text only).
      Re-run after the review fixes, 11:05-11:32Z, both legs green, on the
      tree identity 0bb82db8…72b3d (every non-Markdown file; ci.yml sha256
      69dbfaf6…57aa; evidence.tests[9]): the tick holds for a commit whose
      `git ls-files -z | grep -zv '\.md$' | LC_ALL=C sort -z | xargs -0
      sha256sum | sha256sum` gives that digest — else the replay is re-run.
      Re-run on the final tree after STEP-M14-288 and STEP-M14-289 changed
      code, 13:00-13:27Z, both legs green (795 s / 788 s): identity
      94d2be73…e2b15 (ci.yml aa01eb5d…ce8a5e) = the tree of the STEP-M14-289
      fix commit. Again after STEP-M14-287 changed code, 14:19-14:46Z, both
      legs green (791 s / 793 s): identity c07c2def…a174f = the tree of the
      STEP-M14-287 fix commit — the replay of record; the commits after it
      change Markdown and scripts/trace/trace_cfg.py's prose only
      (evidence.tests). Since superseded twice: at pace 0 (16:43Z, identity
      4024030b…d1f6, 483 s / 473 s) and, for REQ-BUILD-012 rev 3, at the KDF
      count `'1000'` (17:46-17:56Z, identity 3db9ca12…270e6d, 264 s / 275 s,
      every label green, no skip, the leak check clean) — and again after
      the review fixes of the rev-3 diff (18:35-18:44Z, identity
      05b7cb10…24a6, 274 s / 265 s, every label green, no skip, the leak
      check clean), the replay of record now (evidence.tests, the 'rev 3
      review fix' replay entry).
      The replay of record is now the rev-4 tree's (2026-11-29
      19:09-19:19Z, identity d8ef25af…f2fe, EHEM_TEST_PACE_MS '0' and
      EHEM_TEST_KDF_ITERS '1000'): 262 s / 262 s per leg (evidence.tests,
      last entry); the commits after it change Markdown and the trace
      generator's prose only.
- [x] tests/README.md updated (Notes 7: the label and variable tables, the
      "Live tests in CI" section, the TIMEOUT note, the disruptive
      section's :267-268); the other attended-only texts of Notes 7
      reworded — README.md:43-44 and :233-236, docs/COVERAGE.md:73 and
      :167-168, docs/API-GUIDE.md:805 and :898, include/ehem/auth.h:204-205,
      include/ehem/system.h:609 (comments only), the
      tests/integration/test_random_live.c comment; the ARCHITECTURE.md TLDR
      sentences corrected (record-only); `docs_coverage` and
      `public_headers_dep_free` still green. — 2026-11-29: all of these
      (the list in evidence.notes), plus the new "Running disposable tests"
      section and the TLDR's Build bullet; both gates green on every local
      leg (evidence.tests[0]).
- [x] REQ-BUILD-012 rev 3, the KDF count (Notes, "Speed decisions"; rev 4: the override wins, evidence.notes): the
      harness hook, the helper, test_auth_live, ci.yml, the offline check
      and tests/README as there; its new criterion proven (malformed values,
      the `-sim` refusal with a stub, no change without the variable, the
      header without the guard macro compiling as encedo-hem-tool sees it);
      the local replay at `'1000'` green on both legs with the time per leg.
      — 2026-11-29: all of it (evidence.tests, the five rev-3 entries;
      evidence.notes, 'REQ-BUILD-012 rev 3' with the deviations — (a): the
      13 live targets that linked the shared SDK now link the static one,
      the seam being hidden in the shared library): `test_kdf_env` green on
      every local leg; the stubs — malformed → exit 1 with 0 requests (48
      runs), `1000` + a non-`-sim` 1.3.1 firmware → exit 1 after one
      version GET (also with `EHEM_TEST_ANY_FIRMWARE=1`), unset → unchanged;
      the tool's view compiling without `src/` and behaving byte for byte
      as HEAD's header; ci_workflow with 53 copies as meant; the replay at
      `'1000'`, tree identity 3db9ca12…270e6d: 0x0 green in 264 s, 0x7 in
      275 s (pace-0 replay at 600 000 rounds: 483 s / 473 s). REQ-BUILD-012's
      rev-3 criterion ticked there. Re-proven 2026-11-29 after the review
      fixes of the rev-3 diff (evidence.notes, R2-R8; evidence.tests, the
      three 'rev 3 review fix' entries): the 13 public-API live targets
      link the static SDK target itself (include/ only — no src/ on their
      path, the review's internal-header probe refused again) and the harness
      declares the seam instead of including proto_auth.h (test_kdf_env.c
      checks the two prototypes agree); the stubs give the same results
      (48 malformed runs exit 1 with 0 requests; `1000` + a non-`-sim`
      firmware exit 1 after one version GET, also with
      `EHEM_TEST_ANY_FIRMWARE=1`; unset unchanged; the tool's view byte for
      byte as before); ci_workflow 60 copies as meant; the replay of record
      at `'1000'`, tree identity 05b7cb10…24a6: 0x0 green in 274 s, 0x7 in
      265 s. Open for the lead, not for this box: REQ-TEST-008's Override
      wording against the `EHEM_TEST_ANY_FIRMWARE` + `EHEM_TEST_KDF_ITERS`
      case (finding (A), a §6.2 addendum) and `./dev`'s pass-through of
      the variable (finding (B), REQ-BUILD-004).
      Re-proven on the rev-4 tree (identity d8ef25af…f2fe): the last
      evidence.tests entry (262 s / 262 s per leg).
- [x] Verification matrix on the step's last commit (re-opened 2026-11-29
      for the rev-3 change; the earlier runs below): `./dev ci` (gcc, clang)
      and `./dev ci --openssl`, `./dev test asan`, every gate (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer, ci_workflow);
      the MinGW cross build of the four Windows legs; the newer-compiler
      pre-checks (the clang AST scan, GCC 16 over the compile commands) clean
      for the new C files. — 2026-11-29, on the final working tree (the
      lead commits it): `./dev ci`, `--openssl`, ASan and every gate green;
      the clang AST scan clean; **open**: the MinGW OpenSSL leg (finding a)
      and GCC 16 (not on the host) — evidence.tests[0]-[2]; all of it
      re-run on the tree after the review fixes, the same results. Closed
      by the lead on the final tree: the MinGW OpenSSL leg links (finding
      a, STEP-M14-288), GCC 16.2.0 over every compile command clean in
      Debug and Release (after STEP-M14-289), the four Windows legs also
      in Release; `./dev ci`, `--openssl`, ASan green (evidence.tests, the
      pre-check item). Re-run 2026-11-29 17:39-17:46Z on the rev-3 working
      tree (identity 3db9ca12…270e6d, the tree the replay of record ran;
      evidence.tests, the rev-3 matrix entry): `./dev ci` gcc + clang 54/54
      each, `./dev ci --openssl` 54/54 each, `./dev test asan` and
      `./dev test asan --openssl` 54/54, every gate and ci_workflow green;
      package.sh dynamic and static green; GCC 16.2.0 over every compile
      command 0 warnings (Release 135, Debug 270 per backend); the MinGW
      cross build of the four Windows legs in Debug and Release, 85
      executables each, 0 warnings; MinGW -fsyntax-only of the touched
      sources clean; the clang AST scan 0 findings. Re-run 2026-11-29
      18:27-18:35Z after the review fixes of the rev-3 diff, on the final
      working tree (identity 05b7cb10…24a6, the tree the replay of record
      ran; evidence.tests, the 'rev 3 review fix' matrix entry): `./dev ci`
      gcc + clang 54/54 each, `./dev ci --openssl` 54/54 each, `./dev test
      asan` and `./dev test asan --openssl` 54/54, every gate and
      ci_workflow green; package.sh dynamic and static green; GCC 16.2.0
      over every compile command 0 warnings (Release 135, Debug 270 per
      backend); the MinGW cross build of the four Windows legs in Debug and
      Release, 85 executables each, 0 warnings; MinGW -fsyntax-only of the
      touched sources (the public-API live ones without src/) clean; the
      clang AST scan 0 findings. The lead commits that tree (or re-runs the
      matrix and the replay if a non-Markdown file changes first).
- [x] The lead commits on a branch; **the user pushes it**: that push's
      ci.yml run shows `live` skipped and every `unit` leg green (run id).
      Re-opened 2026-11-29 for the rev-3 change (REQ-BUILD-012 rev 3; the
      review of the rev-3 implementation, finding 2): the rev-3 tree changes
      ci.yml and what the unit legs build — the new `test_kdf_env`, the
      `ci_workflow` rule, and the 13 public-API live executables now linked
      against the static SDK instead of the shared one, the Windows legs
      included — so the two pushes below (64e3411, 7a3cf34) predate it and
      stay as history; waiting for the user's push of the commit that
      carries rev 3 (REQ-BUILD-012's push criterion is open likewise). —
      Earlier: waiting for the user's push (expect the Windows OpenSSL leg red
      until finding a is fixed — both parts: the OpenSSL 4.x deprecations in
      src/crypto_shim_openssl.c and the leg's `DLL Name: libcrypto-3` link
      assertion, ci.yml:195-196, against MSYS2's libcrypto-4-x64.dll; both
      fixed by STEP-M14-288 on the same branch, 2026-11-29). — First push,
      2026-11-29 13:43Z, run 46268968538 (64e3411): `live` skipped; the six
      Linux legs and 'Windows (MinGW, OpenSSL)' green (52/52; STEP-M14-288
      closed on it); the three wolfSSL Windows legs red — test_hpke_ref
      (no wolfCrypt global init) and test_crypto (no secp256k1 in MSYS2's
      wolfSSL 5.9.4), both earlier M14 tests, fixed by STEP-M14-287. Second
      push, 15:14Z, run 46277243834 (7a3cf34): `live` skipped, every `unit`
      leg green — the four Windows legs (GCC 16.2.0; MSYS2 wolfSSL 5.9.4 /
      OpenSSL 4.1.0) and the six Linux legs (ubuntu-latest: gcc 15.2.0,
      clang 21.1.8). Third push, the one of record, 2026-11-30 00:17Z, run
      46328045560 (7676cc6, the rev-3 / rev-4 tree): `live` skipped, all
      ten `unit` legs green (Linux 53-54 tests, Windows 52-53),
      `test_kdf_env`, `test_disposable_guard` and `ci_workflow` Passed on
      every leg.
- [x] **The user dispatches ci.yml on the branch**: both `live` legs green
      on all three labels; per leg the job time, the per-label results, the
      leak-check lines, the playground commit with the three image digests
      and the `openssl` package version, and the artifact listing recorded
      (run id) — the CI evidence for STEP-M14-300. — First dispatch,
      2026-11-29 15:21Z, run 46277961234 (7a3cf34, the job at
      `EHEM_TEST_PACE_MS: '150'`): both legs green — 0x0 (job
      141393416647) 13 min 07 s: integration 29/29 641 s, disruptive 4/4
      75 s, disposable 2/2 25 s; 0x7 (job 141393416668) 14 min 12 s:
      29/29 684 s, 4/4 80 s, 2/2 27 s; no skip; 'no passphrase in'
      ctest-integration.log (66 lines), -disruptive (16), -disposable (90)
      on both legs; hem-playground f475f49f0d85c915977a7e0544720f994b75ea17,
      redis@sha256:7f7d30b7…7fbe, caddy@sha256:4c6e91c6…530d,
      node:24-alpine@sha256:116b800c…85f5, openssl-3.5.9-r1; fwv v1.3.1-sim,
      the fresh module `inited: False rtc: unset`; the disposable probes as
      in the local runs; artifacts ctest-logs-policy-0x0 / -0x7 (2899 /
      2896 bytes, 7 days) each exactly the three ctest logs (downloaded and
      listed); runner ubuntu-latest, image build 7 / 10 s, SDK deps 15 /
      17 s, build 6 / 10 s, init 8 / 9 s. Then the user chose pace 0 for the
      run of record (evidence.notes): open until the dispatch of the
      pace-0 commit. — The run of record, 2026-11-30 00:20Z, run
      46328263578 (7676cc6: pace '0', KDF count '1000'), every job green:
      0x0 (job 141551949801) 4 min 59 s — integration 29/29 208.18 s,
      disruptive 4/4 23.27 s, disposable 2/2 14.24 s; 0x7 (job
      141551950086) 4 min 54 s — 29/29 208.52 s, 4/4 23.75 s, 2/2 14.48 s;
      no skip; 'no passphrase in' ctest-integration.log (66 lines),
      -disruptive (16), -disposable (92) on both legs; hem-playground
      f475f49f0d85c915977a7e0544720f994b75ea17, the same three image digests as the first dispatch,
      openssl-3.5.9-r1; fwv v1.3.1-sim, the fresh module `inited: False
      rtc: unset`; the disposable probes as in the local runs; artifacts
      ctest-logs-policy-0x0 / -0x7 (2977 / 2991 bytes, expire 2026-12-07),
      each exactly the three ctest logs (downloaded and listed); step times
      image build 8 / 6 s, SDK deps 19 / 16 s, build 11 / 7 s, init 6 / 6 s.
- [x] Records: the criteria of REQ-TEST-002, REQ-BUILD-002, REQ-TEST-007,
      REQ-TEST-010 and REQ-BUILD-012 ticked with evidence, except REQ-BUILD-012's
      `v2.0.0-rc1` criterion (STEP-M14-300, Notes 10); REQ-TEST-007's
      REQ-SYS-022 criterion ticked by the §4.3 run that leaves REQ-SYS-022 at
      `implemented` while its attended-run record is open (STEP-M14-310);
      the evidence for the affected REQs listed in Notes 3 in
      `evidence.notes`; TRACE regenerated. — 2026-11-29, partly: the
      locally provable criteria ticked (REQ-TEST-002 all four, REQ-TEST-007
      rev-3 placement / labels / docs, REQ-TEST-010 criteria 2, 3, 5,
      REQ-BUILD-012 the check, the helper, the replay, the docs); the
      CI-dependent ones carry the local evidence in a note; the Notes 3
      evidence is in evidence.notes; TRACE is the lead's — waiting for the
      user's push / dispatch. — 2026-11-30, the rest: the CI-dependent criteria
      ticked from the user's push run 46328045560 and dispatch 46328263578
      (REQ-BUILD-002 rev 2; REQ-TEST-010 criteria 1 and 4; REQ-BUILD-012's
      push and dispatch criteria; REQ-SYS-022's disposable criterion);
      REQ-TEST-007's REQ-SYS-022 criterion ticked by this done run, which
      leaves REQ-SYS-022 at `implemented`; REQ-BUILD-012's `v2.0.0-rc1`
      criterion stays with STEP-M14-300 (its DoD box). Statuses at done:
      REQ-TEST-002, REQ-BUILD-002, REQ-TEST-007 needs-reverify → verified;
      REQ-SYS-022 needs-reverify → implemented; REQ-TEST-010 and
      REQ-BUILD-012 approved → implemented (as for the new REQs of the
      earlier M14 steps, `verified` at a later §4.3 run); TRACE regenerated.
