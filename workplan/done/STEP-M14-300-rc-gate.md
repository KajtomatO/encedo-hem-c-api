---
id: STEP-M14-300
title: "RC gate — every suite green on the virtual HEM (local and CI), tests/unit/exports_baseline_2.0.txt frozen, the docs checklist, a local release dry run with the .so.2 assets, then the user's v2.0.0-rc1 and its release run"
milestone: M14
implements: ["REQ-API-012", "REQ-BUILD-010", "REQ-BUILD-004", "REQ-SYS-014", "REQ-SYS-022", "REQ-SYS-005", "REQ-API-007", "REQ-BUILD-012"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#4-public-api--conventions"]
depends_on: ["STEP-M14-270", "STEP-M14-290"]
evidence:
  commits: ["2492a97", "c2d19ad", "1e34d19", "acd7494", "53ce6b1", "d86d5ef", "dfb48a7", "3d4d281"]   # start; the records sweep and the reboot error-row unit cases; the user's decisions of 2026-12-03 (REQ-API-002 rev 5, REQ-NET-003 rev 4, REQ-SYS-005 rev 5 with test_reboot_live) and the wolfSSL small-order X25519 refusal; test_hpke_live's init; ./dev clean --all; records; TRACE; records of the push run and the release dispatch. The candidate: v2.0.0-rc1 on 3d4d281 (ci.yml 47450597333, release.yml 47450597009, pre-release 469867834); the done commit (statuses + TRACE) follows
  tests:
    - "2026-12-02/03, the records sweep (workflow m14-300-records; scratchpad step-m14-300/sweep-a, sweep-b, verify-0): every `- [ ]` between **Acceptance criteria** and **History** of the twelve verified REQs found at STEP-M14-195 re-checked against this tree; 33 boxes ticked with current evidence in eleven REQs (REQ-API-001 4, API-002 2, API-004 3, API-005 3, API-006 1, AUTH-001 5, BUILD-003 3, NET-001 3, NET-003 2, NET-004 3, TEST-001 3; each a record-only revision): unit tests named by file:line and run green in scratch gcc and ASan/LSan builds (54/54, LSan proven active), objdump / nm scans of the libraries, the eJWT fixture regenerated with encedo-hem-python-api build_ejwt (identical), connect / total timeouts provoked against 192.0.2.1 and a silent listener, the TLS modes probed with scratch CA and self-signed leaves, the Windows unit legs read from CI run 46328045560. An independent verifier re-ran every tick: all hold; its five minor findings (an evidence over-statement in BUILD-003, a 'no change since' qualifier, a context.c line cite, citations moved by the new context tests) fixed. Four boxes could not be ticked as worded: REQ-API-002 criterion 1 and REQ-NET-003 criterion 3 (the code has sanctioned exceptions the wording omits), REQ-AUTH-001's X25519 criterion (RFC 7748 section 5.2 vectors not in the test), REQ-SYS-005 criterion 3 (stale) — see the next entries. Commit c2d19ad."
    - "2026-12-02, REQ-SYS-005 records gap, criterion 2 (scratchpad step-m14-300/sys005): three new reboot-route cases in tests/unit/test_config.c under the 2.0 device table: test_reboot_error_rows (409 / 503 -> EHEM_ERR_STATE, 403 -> EHEM_ERR_SCOPE_DENIED naming system:config, 404 -> EHEM_ERR_NOT_FOUND, 500 / 502 -> EHEM_ERR_DEVICE, the cache kept), test_reboot_401_reacquire (one re-login and fresh resend, a second 401 -> EHEM_ERR_AUTH_FAILED, a 2xx to the resend drops the cache), test_reboot_transport_and_busy_login (UNREACHABLE / NETWORK pass through with the cache kept; a busy login 409 -> EHEM_ERR_STATE, the reboot never sent); verifies REQ-SYS-005 / REQ-API-013; green on gcc, clang and ASan scratch builds; the box ticked (c2d19ad)."
    - "2026-12-02, the export baseline (REQ-API-012; scratchpad step-m14-300/exports): the library's list (the gate's own nm -D --defined-only listing) = tests/unit/exports_baseline_2.0.txt, 133 names, empty diff — the file is unchanged; equal to the headers' EHEM_API set both ways (two independent scripts; an OpenSSL shared-only library exports the same 133); against v1.2.1 (110 names): 0 removed, 23 new, each with an API-GUIDE Module-index row; the STEP-M14-270 header-diff script re-run, identical output, 83/83 rows covered by 'Migrating from 1.x' (and a stricter one-row check 83/83, 116/116 added names indexed) — API-GUIDE unchanged; frozen: tests/unit/check_exports.cmake says 'frozen 2.0 baseline' in its comments and FATAL_ERROR / STATUS messages, no 'working list' wording left (tests/unit/CMakeLists.txt's comment likewise); export_symbols, docs_coverage (320 symbols) and ascii_strings green; the negative check twice — a relinked library without ehem_kdf and the nm view without ehem_xwing_decaps — both exit 1 with the REQ-API-012 message; include/ehem/ehem.h's 2.x promise (lines 50-84) re-read and accurate. REQ-API-012's RC criterion keeps the local evidence, unticked until the RC push's CI legs (c2d19ad)."
    - "2026-12-02, the docs checklist (scratchpad step-m14-300/docs): README Status 2.0.0-rc1 (2026-12-02; scope, firmware 1.3.x, verified on the virtual HEM only, next STEP-M14-310 then 2.0.0), the new-in-2.0 list (ECDH_RAW / HPKE key modes, the init policy), the Documentation list and the Layout (tests/disposable, the support references, the live CI job, dev), the -shared row (.so.2); docs/COVERAGE.md re-checked against src and the OAS (95 rows for 94 ops + the MFW DELETE, every src request on a BOUND row, every backticked name exists — no wrong row, a dated note); KNOWN-ISSUES.md: a new 'SDK 2.0.0 release candidates' section (verified on the virtual HEM only; where a physical device may differ, from the difference log), every current entry re-checked; docs/RELEASING.md: <label>, the pre-rc release dispatch, the tag's live legs, the .so.<major> SONAME check; docs/FW-1.3.1-DIFFERENCES.md: all 99 rows have a virtual-HEM cell (the sub-cases never provoked are listed under 'Open probes', not blocking — each SDK mapping is unit-proven); include/ehem/system.h's wipe comment corrected; docs_coverage and ascii_strings green. A verifier found two wording nits, fixed (c2d19ad)."
    - "2026-12-02, greps and CI logs (scratchpad step-m14-300/greps-ci): REQ-API-014 coverage — all 21 bindings of REQ-API-014 (18 in its statement + hmac, hmac_verify, otp_verify) go through the secret request path (ehem_proto_request_json_status / _json_flags with EHEM_PROTO_SECRET, src/proto_common.c:639/:681, or a secret-printed body freed with ehem_json_free_secret where the reply is public by design) and each has a test_secret_wire case (27/27 green): the binding -> src file:line -> case table is in the agent report (no gap). The attended-only grep `git grep -n 'ehem_system_wipeout\\|EHEM_WIPE_FACTORY\\|ehem_device_init' tests/integration tests/disruptive` -> no output, exit 1 (the calls live only in tests/disposable); REQ-SYS-014's and REQ-SYS-022's 'Attended-only' criteria ticked. REQ-API-007: no ci.yml leg sets EHEM_BUILD_EXAMPLES and it defaults ON at top level; the user's development push run 46442880276 (af696e0) compiled and linked examples/status and examples/sign on all ten unit legs (job ids in the REQ), examples/ unchanged since the STEP-M14-270 virtual-HEM run — the criterion ticked. The Windows link check, CI half: on the three wolfSSL Windows legs of 46442880276 (MSYS2 wolfSSL 5.9.4, GCC 16.2.0) the shim calling wc_ecc_rs_raw_to_sig (src/crypto_shim_wolfssl.c) compiled, libencedo-hem.a / .dll linked and test_sign / test_verify / test_crypto linked and passed; the pinned wolfSSL 5.7.2 half waits for the release run (c2d19ad)."
    - "2026-12-03, the user's decisions applied (workflow m14-300-decisions; scratchpad step-m14-300/reboot, amend-api002-net003, tests; two reviewers): REQ-API-002 rev 5 (statement and criterion 1 name the sanctioned exceptions: the global-init guard, test-only hooks with fixed defaults, hidden in the .so, and the vendored cJSON's write-only parse-error record / unused hooks and version buffer — every mutable file-scope object listed by objdump -t + grep with file:line; criterion ticked; src/context.c's stale comment corrected; ehem.h and API-GUIDE gained one sentence on the two exceptions, a thread sanitizer may report the cJSON one; BACKLOG candidate to remove them, cJSON's hidden-global functions noted too); REQ-NET-003 rev 4 (criterion 3 names the check-in device legs as the only other relaxation: explicit ehem_system_checkin and REQ-AUTH-005's opt-in checkin_on_login, and the automatic recoveries — expired device certificate REQ-NET-005, RTC-unset 403 REQ-AUTH-001 / REQ-AUTH-007, drift 401 REQ-AUTH-004 / REQ-AUTH-009 — switched off by no_auto_checkin; the cloud leg always verified; every VERIFYPEER / VERIFYHOST site and RELAX use cited, test_checkin's leg assertions run; ticked); REQ-SYS-005 rev 5 (criterion 3 reworded to the new test and the 2026-11-29 CI rule, left open until the live runs). All three set verified -> needs-reverify (§6.2 step 5). Commit 1e34d19."
    - "2026-12-03, tests/disruptive/test_reboot_live.c (REQ-SYS-005; label disruptive, SKIP 77, TIMEOUT 300, RUN_SERIAL): log in, system:config, uptime settled to >= 10 s, ehem_system_reboot -> EHEM_OK, wait for the new instance (a down gap or an uptime reset; 180 s / 180 probes), system:config on the same context through the transparent re-login, then the uptime read must be no longer than the time since the reboot request (the call came from the new boot — added by the lead after the quality review: a mutant without the wait passed before). Offline against a stand-in HEM stub (scratchpad step-m14-300/reboot/stub/hemstub.py — not a real auth check): sim mode (new boot inside the request) PASS in ~1 s by the uptime reset; phys mode (old boot answers ~2 s, then down ~5 s) PASS after a down gap in ~7 s; a reboot that never restarts FAILS after the 180 s bound; the no-wait mutant FAILS on the new-boot check ('answered by the OLD instance: uptime 121 s, but the reboot was requested 1 s ago'); exits 77 without EHEM_TEST_URL or EHEM_ALLOW_DISRUPTIVE=1 with 0 connections; gcc / clang / ASan / GCC 16 / MinGW -fsyntax-only clean. KNOWN-ISSUES: `--reboot-each` aborts on the virtual HEM (shown against the stub in sim mode; not run against a virtual HEM); BACKLOG: the hook's uptime fallback. ARCHITECTURE §9 / §11 name the new test. Live proofs: the replay and the hosted runs below."
    - "2026-12-03, X25519 (REQ-AUTH-001; scratchpad step-m14-300/tests, x25519): test_x25519_shared now carries the two RFC 7748 section 5.2 single-iteration vectors (the stale 'skipped' comment removed; cross-checked with python cryptography) and a small-order peer (u = 0, u = 1) case. That case found a backend divergence: the OpenSSL shim refuses an all-zero shared secret (EVP_PKEY_derive), the wolfSSL shim returned EHEM_OK with zeros — wc_curve25519_generic does not check u, though the shim's comment said it did. Fixed (src/crypto_shim_wolfssl.c: a constant-time all-zero check -> EHEM_ERR_PROTOCOL, output zeroed; comment corrected); test_crypto green on wolfSSL 5.6.6, OpenSSL 3.0.13 and the release prefix's wolfSSL 5.7.2; the unfixed shim fails it (test_crypto.c:196). The criterion ticked. Also: tracked test_context cases for two contexts on two fake transports and fail-then-success reset replace the scratch probe REQ-API-001 / REQ-API-004 cited; test_auth.c's stale 'exp = min(...)' comments corrected (1e34d19)."
    - "2026-12-05, the RC commit's CI and release dispatch (scratchpad step-m14-300/ci; read with gh, read-only): the user pushed development at dfb48a7. ci.yml push run 47445687566: all ten unit legs green (Linux 54 / static-only 53, Windows 53 / static-only 52), export_symbols Passed on the 8 legs that build the shared library, the only 'warning:' lines MSYS2's pacman notices; the live job skipped by design (dispatch / v* tags only). The user's release dispatch 47445770646 on development: both platforms green, artifacts downloaded and checked (7 archives labelled 2.0.0+gdfb48a7 + per-platform SHA256SUMS, sha256sum -c OK, no program, version files 2.0.0, SONAME libencedo-hem.so.2, wolfSSL 5.7.2 dynamic / OpenSSL 3.5.9 static, classifier OK) — REQ-BUILD-010's dispatch criterion, REQ-API-012's RC criterion (record-only revisions) and the Windows link check ticked. One transient pacman mirror error ('Maximum file size exceeded' for pacman-mirrors) in the Windows setup step, retried by pacman; the step green."
    - "2026-12-05, the candidate (scratchpad step-m14-300/ci, rc1-assets; gh read-only): the user's ci.yml dispatch 47449524044 on dfb48a7 — both live legs green (0x0 / 0x7: 29/29 + 5/5 + 2/2, test_reboot_live Passed, none skipped, the leak check clean) and all ten unit legs; the user pushed 3d4d281 (records only, non-Markdown tree identical to dfb48a7: the tree-identity hash 2dbd6e42… both) and the annotated v2.0.0-rc1 on it: ci.yml 47450597333 (both live legs green, the same counts) and release.yml 47450597009 → pre-release 469867834, 8 assets; the public assets checked (sha256sum -c, listings, version files, SONAME, the package-mode consumer gate on both Linux packages, examples/status.c against the plain package on the virtual HEM). The live job's floating base images changed since STEP-M14-290 (node:24-alpine digest, Alpine openssl 3.5.10-r0) — recorded under REQ-BUILD-012; STEP-M14-320 pins them."
  notes: "User decisions 2026-12-03 (AskUserQuestion, after the records sweep): REQ-API-002 — 'Amend wording (Recommended)': \"§6.1: the REQ names the sanctioned exceptions (test-only hooks whose defaults production code never changes; cJSON's write-only error record). No code change at the RC gate. I add a BACKLOG item: move the hooks into a test-only library variant and patch cJSON's global.\"; REQ-NET-003 — 'Amend wording (Recommended)': \"§6.1, no behaviour change: the criterion names the check-in device legs as the only other relaxation, with no_auto_checkin switching the automatic ones off. Ticked with a grep of every VERIFYPEER/VERIFYHOST site and test_checkin's leg assertions.\"; REQ-SYS-005 — 'New disruptive reboot test (Recommended)': \"Add tests/disruptive/test_reboot_live.c: log in, reboot, wait for the new instance (uptime fallback, as the defrag test does), then an authenticated call through re-login. It runs under the disruptive gate, so in CI only in the live job on its own module; the 'never in CI' part is reworded to that rule. Proven on a local module, then by your CI dispatch.\" Lead decisions: the wolfSSL shim's small-order X25519 refusal fixed at the gate (a parity bug against the documented behaviour, test-first; no REQ meaning change); REQ-OPS-001's historical test_crypto line cites (STEP-M14-050's mutant runs) left as history; ARCHITECTURE §9 / §11 updated to name test_reboot_live (a consequence of the user's decision); the M1-era 'no global state' design principle in ARCHITECTURE kept (no per-connection global state still holds). Found and not fixed (BACKLOG / records): the reboot-each hook's missing uptime fallback (cross-repo header); REQ-AUTH-009's no_auto_checkin gate has no unit opt-out case; STEP-M14-195's 'reboot live tests are disruptive' sentence was false since M13 (done step, left as history)."
reopened: []
cancelled: null
---

**Goal:** the release candidate of 2.0.0 (ARCHITECTURE §11 M14 phase 7): all
M14 code is in, every unit, gate and live suite is green on the virtual HEM
locally and in CI, the 2.0 export baseline is frozen (REQ-API-012), the
user-facing docs pass the checklist (REQUIREMENTS-MANAGEMENT §5.3 step 3,
docs/RELEASING.md "Final release"), a local release dry run produces the
2.0.0 assets with `libencedo-hem.so.2`, and the user's annotated
`v2.0.0-rc1` produces the pre-release with the asset table of REQ-BUILD-010.

**Notes:** gate step. GitHub CI evidence is collected here at the latest
(D27): Claude commits, the user pushes and tags.

*Local matrix on the RC commit* — `./dev ci` (gcc + clang), `./dev ci
--openssl`, `./dev test asan`, a shared-only (`EHEM_BUILD_STATIC=OFF`) and a
static-only (`EHEM_BUILD_SHARED=OFF`) build, all gates (export_symbols,
public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free,
consumer_interface, subdir_consumer). Windows: the MinGW cross build of the
four ci.yml Windows legs (default, shared-only, static-only, OpenSSL) (as STEP-M12-010 did), not only `-fsyntax-only`.
The runners compile with newer compilers than the dev host (MSYS2 GCC 16 on
the Windows legs; clang 21+ / GCC 15 on ubuntu-latest = Ubuntu 26.04): new
warnings show only there — pre-check with GCC 16 over the compile commands and
the clang warning scan before the push.

*Live on the virtual HEM* — `EHEM_TEST_REPEAT=1 ./dev test it --virtual`
(serialised) on the wolfSSL and the `--openssl` builds: every integration
binary green; the build against the `deps-openssl` prefix (OpenSSL 3.5.9) for
the ML-KEM / ML-DSA / HPKE external checks (STEP-M14-220 / 230); the
`disruptive` label run explicitly (`./dev test it --virtual -d`: keygen
matrix — 24 types, REQ-TEST-004 —, storage, defrag start, the broker
registration per REQ-TEST-006's gating), run explicitly at the gate and
reported (D20; no wipe or init without the session's grant, L14). The CI job
of STEP-M14-290 (as detailed there) green on the RC commit.

*Export baseline (REQ-API-012)* — `tests/unit/exports_baseline_2.0.txt`
regenerated from the built shared library with the gate's own listing,
checked equal to every `EHEM_API` symbol declared in `include/ehem/*.h`, and
diffed against the working list and the "Migrating from 1.x" section (every
new name has an API-GUIDE row, every removal a migration row); the
STEP-M14-270 header-diff script (`v1.2.1` headers → the candidate's: symbols,
prototypes, struct members, macros, enum values) re-run and its output fully
covered by the section (recorded); then frozen:
`tests/unit/check_exports.cmake`'s messages say "frozen 2.0 baseline" (no more
"working list"); the negative check (a scratch copy with one name removed
from the library's view fails the gate with the REQ-API-012 message) re-run.
`include/ehem/ehem.h`'s 2.x promise re-read.

*REQ-API-014 coverage* — `git grep` over `src/` for the secret request path:
every binding on REQ-API-014's list uses it (STEP-M14-190's list plus the
bindings STEP-M14-200 … 230 added), and `test_secret_wire` has a case per
listed binding.

*Attended-only greps (REQ-SYS-014, REQ-SYS-022, REQ-TEST-007)* — `git grep -n
'ehem_system_wipeout\|EHEM_WIPE_FACTORY\|ehem_device_init' tests/integration tests/disruptive`
finds nothing (since REQ-TEST-007 rev 3 such calls live only in
`tests/disposable/`, behind the REQ-TEST-010 guard); output in the evidence and the two REQs' criteria ticked.

*Docs checklist* — README Status block (version 2.0.0-rc1 and date, scope,
supported firmware 1.3.x, the next step: physical validation), new APIs in
their sections, the Documentation list, the Layout; `docs/COVERAGE.md` (the
STEP-M14-270 rebuild re-checked against the final code); `KNOWN-ISSUES.md`
(anything a 2.0.0-rc user will hit); `docs/RELEASING.md` current;
`docs/FW-1.3.1-DIFFERENCES.md` rows complete for the virtual HEM.

*Release dry run (REQ-BUILD-010)* — `scripts/release/package.sh deps linux
<scratch dist>` and `package.sh deps-openssl linux <scratch dist> static`
against the pinned prefixes: the unit suite, the classifier (`tls-probe`),
`package-lib.sh`'s link asserts with the derived SONAME
(`libencedo-hem.so.2`), the consumer gates; asset names carry 2.0.0;
`shellcheck scripts/release/*.sh` clean. Then, after the push and before the
first tag, the user dispatches the release workflow on `development`: the 8
assets as artifacts labelled `2.0.0+g<sha>`, every assert, the unit suites,
the consumer gates and the classifier checks green on both platforms (run
id, REQ-BUILD-010).

*The candidate* — the user pushes `development`; ci.yml all legs green (run
id); the user creates the annotated `v2.0.0-rc1` on `development` and pushes
it (docs/RELEASING.md "1. Release candidate"); the release run green (run id);
the pre-release has the REQ-BUILD-010 asset set (8: per platform the static
SDK package, the `-shared` package and the wolfSSL archive; the wolfSSL
source tarball; `SHA256SUMS`), its text = the annotation + checksums,
`SHA256SUMS` re-verified in the publishing job; here, from the public
assets: `sha256sum -c SHA256SUMS --ignore-missing`, the Linux archive
listings (libraries, headers, CMake config, `.pc`, README, LICENSES, no
program; `libencedo-hem.so.2.0.0` with SONAME `libencedo-hem.so.2` in the
-shared package), the version files 2.0.0, the consumer gate in package mode
against both Linux packages, and `examples/status.c` built against the
unpacked plain Linux package and run against the virtual HEM. A broken
candidate is fixed on `development` and replaced by `-rc2` (the procedure
repeats).

*Records* — REQ-API-012 / REQ-BUILD-010 criteria ticked (frozen baseline;
rc tag, run and release ids); TRACE: no M14 REQ in `needs-reverify` or
`approved` except those whose remaining criteria are physical (REQ-SYS-013,
REQ-NET-005, every "physical validation (STEP-M14-310)" criterion, and the
attended / policy-on criteria a step deferred to STEP-M14-310 under L14 —
wipe, init, the uninitialised-device random, the policy-on list / search —
listed in the evidence), no orphan tag, no live tag on REQ-API-008 / REQ-OPS-002, no
broken anchor; ARCHITECTURE §11 M14 RC-gate record.

*Cross-repo* — the rc's plain package is what encedo-hem-tool's 2.x pin bump
and encedo-pkcs11 build against; their own steps, after 2.0.0. Record the
API-change list for them (it is the "Migrating from 1.x" section).

*Size:* M.

*Watch item — RESOLVED 2026-11-27 by STEP-M14-285 (a test defect: the tamper
changed only the padding bits of the HS256 tag's last base64url character, one
run in 16; it now tampers a full-data character):* `test_ext_login_live`'s
tampered-authreply leg (`tests/integration/test_ext_login_live.c:331`) failed
once inside a full serialised wolfSSL `./dev test it --virtual` run and passed
alone twice; the cause was not established. If it fails again in the RC-gate
runs, investigate before the RC (timing of the token window vs the tamper
check, or the sim's answer to a tampered signature) and record it in the
difference log or KNOWN-ISSUES.

**Definition of done**
- [x] All M14 steps 010 … 290 in `done/` (or cancelled with a reason); the
      local matrix green on the RC commit (both compilers, both backends,
      ASan, shared-only, static-only, all gates); the MinGW cross build of the
      Windows legs links; the newer-compiler pre-checks clean. — 2026-12-03: 34 step files of 010 … 290 in done/ (no cancellation); the local matrix on the RC tree acd7494 (identity a1d1f26e…d7827; scratchpad step-m14-300/rc/verify.out, verify-tail.out): `./dev ci` gcc + clang 54/54, `./dev ci --openssl` 54/54 each, `./dev test asan` and `--openssl` 54/54, shared-only 54/54, static-only 53/53, every gate inside ./dev ci; the MinGW cross build of the four Windows legs in Debug and Release — 86 executables each, 0 warnings, test_reboot_live.exe among them; GCC 16.2.0 over every compile command 0 warnings (Release 136, Debug 272 per backend); the clang const-pointer scan over all 133 TUs 0 findings (it found one conditional case in test_hpke_live.c first — fixed in acd7494, though CI's clang 21 had compiled it green). 53ce6b1 after it changes `dev` only (clean --all), re-proven by the fresh-clone run (`./dev ci`, `--openssl` there).
- [x] `EHEM_TEST_REPEAT=1 ./dev test it --virtual` green on the wolfSSL and
      OpenSSL builds; the `deps-openssl` build's external checks green; the
      disruptive label green on the virtual HEM; the STEP-M14-290 CI job green
      (run id). — 2026-12-03, local half (scratchpad step-m14-300/rc/live.out, the hosted virtual HEM, fwv v1.3.1-sim, under hem.lock; tree acd7494): wolfSSL `EHEM_TEST_REPEAT=1 ./dev test it --virtual -d` integration 29/29 (1150 s) + disruptive 5/5 (83 s; test_reboot_live Passed in 5.4 s — the hosted module rebooted once, the session grant); OpenSSL 3.0.13 `--openssl` 29/29 (866 s); the deps-openssl build (OpenSSL 3.5.9 + libcurl 8.10.1, static; unit 54/54) integration 29/29 (890 s) with the external checks run (ML-KEM device encaps -> local decaps and back: same ss; ML-DSA flipped-bit / other-ctx verify failures); no Skipped / Not Run / Failed mark in any log; test_ext_login_live (the watch item) green in all three. The CI job on a fresh module: the local replay of ci.yml's live job on acd7494 (23:23:53-23:32:44Z, replay290.py) green — 0x0 269 s, 0x7 262 s; integration 29/29, disruptive 5/5 (test_reboot_live 2.1 s), disposable 2/2, none skipped; 'no passphrase in' each log; each artifact the three ctest logs. Open for the user's ci.yml dispatch on the RC commit (run id). — 2026-12-05: the RC commit dfb48a7's push run 47445687566 is green on all ten unit legs; its live job shows skipped, by design (it runs on workflow_dispatch and v* tags only) — still open for the dispatch. — 2026-12-05: the user's ci.yml dispatch 47449524044 on dfb48a7 (23:47-23:52Z): both live legs green — policy 0x0 and 0x7: integration 29/29, disruptive 5/5 (test_reboot_live 2.73 s / 2.67 s), disposable 2/2, none skipped, 'no passphrase in' each ctest log — and all ten unit legs; the tag run 47450597333 repeated it on 3d4d281 (the REQ-BUILD-012 box).
- [x] `exports_baseline_2.0.txt` regenerated, equal to the headers'
      `EHEM_API` set, reviewed against the migration notes and frozen;
      `check_exports.cmake` says frozen; the negative check fails as
      expected; the header-diff script re-run and covered (`verifies:
      REQ-API-012` evidence). — 2026-12-02: evidence.tests, 'the export baseline' (133 = the headers' EHEM_API set; unchanged file; frozen messages; the negative check twice; the header diff 83/83 covered).
- [x] REQ-API-014 coverage grep clean (every listed binding on the secret
      path, each with a `test_secret_wire` case); the attended-only grep
      (`ehem_system_wipeout` / `EHEM_WIPE_FACTORY` / `ehem_device_init`
      absent from tests/integration and tests/disruptive) clean. — 2026-12-02: evidence.tests, 'greps and CI logs' (21 bindings, each on the secret path with a test_secret_wire case; the attended-only grep empty).
- [x] Docs checklist: README Status (2.0.0-rc1, date), new APIs,
      Documentation list, Layout; COVERAGE; KNOWN-ISSUES; RELEASING; the
      difference log's virtual-HEM column complete. — 2026-12-02: evidence.tests, 'the docs checklist' (the difference log's never-provoked sub-cases listed under 'Open probes', not blocking).
- [x] Release dry run green for both variants with 2.0.0 asset names and the
      `.so.2` SONAME; `shellcheck scripts/release/*.sh` clean; the
      release dispatch on `development` green with the 8 `2.0.0+g<sha>`
      artifacts (run id). — 2026-12-03, local half: package.sh dynamic (deps/, wolfSSL 5.7.2) and static (deps-openssl/) on acd7494, the unit suites 54/54 and 53/53 in Release, the link asserts and consumer gates inside package.sh green; assets encedo-hem-2.0.0+gacd7494-linux-x86_64(.tar.gz), -shared(.tar.gz), wolfssl-5.7.2-linux-x86_64.tar.gz, wolfssl-5.7.2-stable-src.tar.gz, SHA256SUMS; the scratch builds' SONAME libencedo-hem.so.2 (docs agent, readelf); `shellcheck scripts/release/*.sh` clean. Open for the user's release dispatch on development (run id). — 2026-12-05: the user's release dispatch on development at dfb48a7, run 47445770646 (2026-12-04 23:19–23:29Z), green on both platforms (Linux 3:29, Windows 10:09; publishing job skipped, no tag): 7 archives labelled 2.0.0+gdfb48a7 + each platform's SHA256SUMS, checksums OK, no program in any SDK archive, version files 2.0.0, the -shared Linux SONAME libencedo-hem.so.2, the classifier and consumer gates green — REQ-BUILD-010's rev-5 dispatch criterion ticked with the detail (scratchpad step-m14-300/ci).
- [x] The user's `v2.0.0-rc1` → release run green, pre-release with the 8
      assets and the annotation + checksums text; `SHA256SUMS` verified,
      archive listings and version files checked, the package-mode consumer
      gate green against both Linux packages, the status example built
      against the package and run against the virtual HEM (run id, release
      id recorded under REQ-BUILD-010). — 2026-12-05: the user's annotated v2.0.0-rc1 on 3d4d281 (2026-12-04 23:56Z): release run 47450597009 green (Linux 2:50, Windows 8:06, publishing 0:16) → pre-release 469867834 with the 8 assets, its text the annotation + the checksum block; from the public assets (scratchpad step-m14-300/rc1-assets): sha256sum -c OK for all 7 archives, the listings libraries / headers / CMake / .pc / README / LICENSES only, every version file 2.0.0, libencedo-hem.so.2.0.0 with SONAME libencedo-hem.so.2, the package-mode consumer gate green against both Linux packages, examples/status.c built against the plain package (pkg-config --static; ldd: libc only) and run against the virtual HEM, exit 0 — REQ-BUILD-010's tag-path criterion ticked with the detail.
- [x] REQ-API-012 / REQ-BUILD-010 criteria ticked; TRACE regenerated with
      only the physical and STEP-M14-310-deferred criteria open (listed);
      ARCHITECTURE §11 M14 RC record written. — 2026-12-05: REQ-API-012 criterion 4 and REQ-BUILD-010's dispatch and tag-path criteria ticked (REQ-BUILD-010's main-push criterion is STEP-M14-320's); ARCHITECTURE §11 M14 phase 7 carries the RC record. Open after this step (the scripted scan of every non-verified REQ, 2026-12-05): 45 criteria in 43 REQs, each a 'physical validation (STEP-M14-310)', attended or STEP-M14-310-deferred criterion — REQ-API-013, AUTH-009, AUTH-010, AUTH-011, AUTH-014, NET-005, NET-007, OPS-001, OPS-003 … OPS-016, SYS-001 … SYS-004, SYS-007, SYS-009, SYS-010, SYS-011, SYS-013, SYS-015 … SYS-022 (SYS-014 none), TEST-004, TEST-008, TEST-009 — plus REQ-BUILD-010's main push (STEP-M14-320); REQ-SYS-013 stays needs-reverify (STEP-M14-310 implements it; besides its physical criterion its rev-2 unit and docs criteria are open — carried to STEP-M14-310's DoD by name). No other M14 REQ in needs-reverify or approved.
- [x] REQ-BUILD-004 (carried from STEP-M14-010): every `./dev` command run once from a fresh clone of the release candidate on the dev host (the original 2026-07-16 criterion; `install-dependencies` only up to its prompt), recorded in the criterion. — 2026-12-03: REQ-BUILD-004 criterion 1 ticked: 31 invocations from a fresh clone, each as expected (scratchpad step-m14-300/rc/devcmds.out); the run on acd7494 found `./dev clean --all` exiting 1 after a successful clean — fixed in 53ce6b1, the whole run repeated on 53ce6b1, 31/31.
- [x] Windows link check (from STEP-M14-050): the wolfSSL crypto shim now calls `wc_ecc_rs_raw_to_sig`; the Windows CI legs (MSYS2 wolfSSL) and the release job's pinned wolfSSL 5.7.2 must link it — confirmed from the CI / release run logs of the candidate. — 2026-12-02, CI half: evidence.tests, 'greps and CI logs' (the three wolfSSL Windows legs of 46442880276 compiled the shim and linked the library and tests against MSYS2's wolfSSL 5.9.4). Open for the release run (the pinned 5.7.2 on both platforms). — 2026-12-05: the RC commit's push run 47445687566 repeats it on the three wolfSSL Windows legs; release run 47445770646 (dfb48a7): both dynamic builds configure `Found wolfssl, version 5.7.2` / `crypto wolfSSL 5.7.2 (dynamic)`, link libencedo-hem (.dll / .so.2.0.0) and the unit tests against it, and test_sign, test_verify and test_crypto Passed (Windows 53/53, Linux 54/54) — the shim links against the pinned 5.7.2 on both platforms.
- [x] REQ-SYS-014 / REQ-SYS-022 (carried from STEP-M14-250): the RC-gate grep — no file under tests/integration or tests/disruptive calls ehem_system_wipeout or uses EHEM_WIPE_FACTORY (attended-only, REQ-TEST-007). — 2026-12-02: both 'Attended-only' criteria ticked with the empty grep (evidence.tests, 'greps and CI logs').
- [x] REQ-SYS-005 records gap (found at STEP-M14-195): criteria 2 (the reboot error rows under the 2.0 table — a reboot 409 / 401 / 403 unit case) and 3 (the disruptive-gated live leg, e.g. EHEM_TEST_REBOOT_EACH / the disruptive reboot path on the virtual HEM) were never ticked although the REQ has been verified since M7 — closed with evidence at the RC gate (or the REQ set to needs-reverify if they cannot be). — 2026-12-02/03: criterion 2 ticked (three reboot-route unit cases); criterion 3 reworded by the user's decision of 2026-12-03 (REQ-SYS-005 rev 5, needs-reverify) to the new disruptive test_reboot_live, green in the local replay of the CI job (both legs) and on the hosted virtual HEM; ticked after the user's ci.yml dispatch on the RC commit. — 2026-12-05: criterion 3 ticked — test_reboot_live green in both live legs of the user's dispatch 47449524044 and of the v2.0.0-rc1 tag run 47450597333; REQ-SYS-005 needs-reverify → verified at this step's close.
- [x] Records sweep (found at STEP-M14-195, 2026-11-27): every `verified` REQ has all its acceptance criteria ticked with evidence, or is set to needs-reverify with the reason. On 2026-11-27 thirteen verified REQs had unticked boxes, all from M1–M2 (statuses set without ticking): REQ-API-001 (4), API-002 (3), API-004 (3), API-005 (3), API-006 (1), AUTH-001 (6), BUILD-003 (3), NET-001 (3), NET-003 (3), NET-004 (3), SYS-005 (2), TEST-001 (3), TEST-002 (3). The scripted check (count `- [ ]` between **Acceptance criteria** and **History** in every verified REQ) prints nothing at the gate. — 2026-12-03: the scripted check prints nothing (no verified REQ with an open box): 33 boxes ticked with evidence (evidence.tests, 'the records sweep'); REQ-API-002, REQ-NET-003 and REQ-SYS-005 went to needs-reverify by the user's §6.1 decisions instead, REQ-SYS-005 the only one with a box still open (its live CI proof).
- [x] REQ-BUILD-012 (added 2026-11-29 with STEP-M14-290's detail): the ci.yml run of the
      user's `v2.0.0-rc1` tag push shows both live legs (policy 0x0 / 0x7)
      green — integration, disruptive and disposable — with the run id and
      the hem-playground commit recorded under REQ-BUILD-012's criterion. — 2026-12-05: ci.yml run 47450597333 of the v2.0.0-rc1 tag push: both live legs green on all three labels (29/29, 5/5, 2/2 each, none skipped); hem-playground f475f49; the base images' drift since STEP-M14-290 (node:24-alpine digest, Alpine openssl 3.5.10-r0) recorded in the criterion — the pin is STEP-M14-320's.
- [x] REQ-API-007 (carried from STEP-M14-270): examples/status.c and examples/sign.c build on every ci.yml leg (EHEM_BUILD_EXAMPLES) — the job logs of the push's CI run (D27); the virtual-HEM run and the local legs are already in the REQ's evidence. — 2026-12-02: ticked from the development push run 46442880276 — both examples compiled and linked on all ten unit legs (evidence.tests, 'greps and CI logs'); the RC commit's own push run will show the same.
