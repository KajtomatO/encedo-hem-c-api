---
id: STEP-M14-180
title: "Logger and storage 1.3.1 — the labelled logger-key proof and ehem_logger_key_verify (VERIFY_FAILED on mismatch), nonce[64] + nonce_len, ehem_logger_list with a limit and the page statistics, file id exactly 8 hex, open file 409 → STATE; storage disks 0..1, refusals 403"
milestone: M14
implements: ["REQ-SYS-009", "REQ-SYS-010", "REQ-SYS-021"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["6cad577", "413dd6b"]   # start; the implementation (logger and storage on 1.3.1; cherry-picked from m14/180); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), tests/unit/test_logger_storage.c 15/15 (was 9) on both crypto backends (`verifies:` REQ-SYS-009, REQ-SYS-010, REQ-SYS-021): test_logger_key_ok (bytes decoded, nonce_len 32, sizeof nonce == EHEM_LOGGER_NONCE_MAX == 64, path + scope logger:get); NEW test_logger_key_statuses (403 → SCOPE_DENIED / 403, 409 → STATE / 409, *out NULL, one token for both); test_logger_key_bad_size extended in review (a 3-byte key, a 64-, a 33- and a 16-byte nonce, no nonce, a 32- and a 63-byte nonce_signed → PROTOCOL / 200 '…32/32/64 bytes', *out NULL although set before the call, one request each — the 1.x test checked the key size only); NEW test_logger_key_verify_label — RFC 8032 §7.1 TEST 1 key, signatures made offline with `openssl pkeyutl -sign -rawin` (OpenSSL 3.0.13) and cross-checked with python cryptography (recipe in the test source): label ‖ the OAS example device nonce and label ‖ bytes 0x00..0x3f (nonce_len 64) → OK with a clean detail; VERIFY_FAILED / 0 'logger key proof does not verify' / no payload for the raw-nonce (1.x) proof, key[0] bit 1 (still a curve point) and bit 0 (not a curve point), nonce[5] bit 4, nonce_signed bit 0 of R, bit 0 of S and the top bit of S (S above the group order), nonce_len 31 of a 32-byte proof, and the 64-byte proof read with nonce_len 32; NULL ctx (bare ARG), NULL info (ARG / 0 naming logger/key_verify), nonce_len 0 / 65 / SIZE_MAX → ARG; the label macro is the 21 bytes by sizeof and strlen; zero transport calls; NEW test_logger_key_then_verify (a 1.3.1 reply with the fixture triple decodes and verifies, 3 requests); test_logger_list_page_and_empty rewritten — the OAS example (OAS 8130-8136) via (0, 0) → /api/logger/list/0 with offset 0 / total 3 / listed 3 / oldest / newest / current / 3 ids; (5, 10) → /api/logger/list/5/10 without the optional members → -1 / -1 / NULL x3; (20, 200) → /api/logger/list/20/200 (sent as given), the empty page with current kept; (999999999, 999999999) sent; offset or limit 1000000000 → ARG / 0, nothing sent; NEW test_logger_list_bad_file_ids (an oldest of 7 digits, a non-hex newest, a 9-digit and a numeric current → PROTOCOL / 200 naming the member, no page); test_logger_list_404 extended (404 → NOT_FOUND, 409 → STATE, 400 → ARG, each with its status); test_logger_get_raw_and_guards rewritten (62324f10 and 62324F10 → /api/logger/<id>, the CRLF v2 sample of OAS 8321-8324 verbatim with its length; 62324f1, 62324f100, 62324g10, '62324f1 ', list, ../cfg, '' → ARG 'logger/get: id must be exactly 8 hex digits' / 0 with *data NULL and *len 0; NULL id / data / len → ARG; 4 requests in all); NEW test_logger_get_statuses (the route's 409 → STATE / 409 with '/api/logger/6232a1d0: HTTP 409 (log file in use by the current session, …)', 404 → NOT_FOUND / 404; a login-challenge 409 → STATE without 'in use', 1 request); test_storage_scope_composition unchanged; test_storage_errors_and_guards rewritten (disks 2, 3, -1 through unlock ro / rw and lock → ARG / 0 with the two messages, zero requests; 403 → SCOPE_DENIED naming storage:disk0, 409 → STATE, 404 → NOT_FOUND on one token, 5 requests; the 406 case removed); NEW test_storage_lock_statuses (lock(1) 403 / 409, path, scope storage:disk1); test_storage_success_is_route_2xx and test_free_null_safe unchanged. tests/unit/test_arg_refusal.c 8/8 (new refusals: key_verify NULL info / nonce_len 0 / 65; list NULL out, offset 1000000000, limit 1000000000; get with 7 hex digits; storage unlock -1 and lock 2 — each replaces a stale device 500, nothing sent). tests/unit/test_crypto.c 9/9 (test_ed25519_verify: TEST 1 with the key's bit 0 flipped and with S's top bit set → EHEM_OK, valid 0 on both backends). Mutations on a copy of the tree (scratchpad step-m14-180/mut/: tools/mutate.py, mut.log): proof over the raw nonce, the wolfSSL S >= L refusal kept as PROTOCOL, the 1.x 1..31-hex id check, a list that ignores limit, no 999999999 guard, unchecked oldest / newest / current, the 409 detail dropped, the 409 detail applied to the login's 409 too, nonce_len 65 accepted, nonce_len not set by ehem_logger_key, disk 2 accepted — 11 killed; the wolfSSL PUBLIC_KEY_E branch survives on the host's 5.6.6 (its import does not check the key, the verify branch catches it) and is shown taken on wolfSSL 5.7.2 by the probe (step-m14-180/probe/edprobe2.c: mutated → PROTOCOL, fixed → OK / 0); 'backend error read as VERIFY_FAILED' is not reachable from a unit test (no shim failure seam) — reviewed. Review fixes (2026-11-27, second mutation set on the same tree copy: tools/mutate2.py, mut/mut2.log, over test_logger_storage / test_ext / test_arg_refusal / test_status_map): ehem_logger_key accepting a 1..64-, a 32..64- or a 16..32-byte nonce or a 32..64-byte nonce_signed (the reviewer's mutation first) — 4 killed by test_logger_storage (all 4 survived before the extension); the shared ehem_proto_device_answered without its path check — killed by test_ext, test_status_map and test_logger_storage — and without its ': HTTP ' separator check — killed by test_status_map (it survived in both private copies before); the get 409 detail dropped or applied to every 409 after the move — killed: 8 / 8. tests/unit/test_status_map.c 10/10 (was 9; `verifies: REQ-API-013`): NEW test_device_answered — the route's own 409 recognised for its path; not for 404, a path that is a prefix of the recorded one, a longer path or another path; a login 409 on the way to a keymgmt route recognised for /api/auth/token, not for the route."
    - "2026-11-27, verification matrix on the final tree after the review fixes (scratchpad step-m14-180/matrix2/: ci.log, ci_openssl.log, asan.log, mingw.log, matrix.rc — ci=0 ci_openssl=0 asan=0, finished 19:03:36Z; the first pass on the pre-review tree, step-m14-180/matrix/, was green the same way): `./dev ci` gcc 47/47 and clang 47/47, `./dev ci --openssl` gcc 47/47 and clang 47/47, `./dev test asan` 47/47; export_symbols (ehem_logger_key_verify added to tests/unit/exports_baseline_2.0.txt, nothing removed), public_headers_dep_free, docs_coverage (EHEM_LOGGER_KEY_PROOF_LABEL, EHEM_LOGGER_NONCE_MAX and ehem_logger_key_verify indexed; it failed on exactly the two new macros before the API-GUIDE rows), ascii_strings, tests_backend_free (the unit fixtures are fixed bytes — no backend header), consumer_interface, subdir_consumer Passed on all five legs; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean, failures=0 (step-m14-180/tools/mingw2.sh): src/proto_common.c, src/proto_ext.c, src/proto_logger.c, src/proto_storage.c, src/crypto_shim_wolfssl.c (the host's wolfSSL 5.6.6 headers via -idirafter; it includes the changed src/crypto_shim.h), tests/unit/test_logger_storage.c, test_status_map.c, test_arg_refusal.c, test_crypto.c, test_ext.c, tests/integration/test_logger_live.c, tests/disruptive/test_storage_live.c (cmocka.h from step010/mingw-inc), and include/ehem/ehem.h and include/ehem/logger.h on their own."
    - "2026-11-27, live on the virtual HEM, FINAL TREE (after the review fixes; both libraries and every live binary rebuilt after the last src / include edit — find -newer empty): every run under the hem.lock, VIRTUAL_* mapped to EHEM_TEST_*, URL redacted (scratchpad step-m14-180/tools/run_virtual_final.sh, run_suite_final.sh, run_ext_login_final.sh; logs in step-m14-180/live/final/). test_logger_live alone 2/2 on the gcc / wolfSSL 5.6.6 build (19:04:09-19:04:17Z, logger_wolfssl.log) and on the OpenSSL 3.0.13 build (19:04:17-19:04:25Z, logger_openssl.log): the proof verifies, the flipped-nonce copy → EHEM_ERR_VERIFY_FAILED / 'logger key proof does not verify'; list(0, 1) → offset 0, listed 1, total 4, oldest 6af1d590 / newest 6b098ba0 / current 6b09bba9; 6af1d590 downloads 575 B, '# Encedo nGINE FW v1.3.2-sim' then a v2 header '0|6af1e3a0|0|0|v2|…'; list(4, 1) empty; the limit-0 listing 4 ids in 1 page, current not among them; get(current) → EHEM_ERR_STATE / 409 '/api/logger/6b09bba9: HTTP 409 (log file in use by the current session, …)'. test_storage_live once more with EHEM_ALLOW_DISRUPTIVE=1 (ctest -R '^test_storage_live$', gcc build, 19:04:25-19:04:32Z, storage_disruptive.log): 2/2, unlock disk 0 ro → EHEM_OK / 0, lock → EHEM_OK, unlock storage:disk0:rw → EHEM_OK, re-lock. EHEM_TEST_REPEAT=1 ./dev test it --virtual (gcc / wolfSSL, 19:04:48-19:16:25Z, suite_wolfssl.log): 23 / 26 — test_logger_live, test_ext_pair_live and test_sign_live green; failures test_wrap_live:129/153/246 and test_ecdh_live:171/207 (other steps', the same lines as at 18:15Z) and test_ext_login_live:331 — its tamper leg got EHEM_OK where the device should answer 401 (the device issued a token; ehem_proto_device_answered is consulted only after a failed request, so the refactor cannot turn a 401 into OK) — the tamper-leg flake the difference log already records ('passes alone'); alone twice on the same build 19:18:30-19:19:11Z (ext_login_alone_1.log, _2.log): 1/1 both times, the tampered reply → EHEM_ERR_AUTH_FAILED / 401. The OpenSSL suite was not repeated on the final tree (the review fixes touch no backend code: the OpenSSL leg's sources are those of the 18:27Z suite apart from the backend-free helper move, and test_logger_live alone on OpenSSL above is green)."
    - "2026-11-27, live on the virtual HEM BEFORE the review fixes (Encedo nGINE FW v1.3.1-sim, after the lead's 17:19Z wipe / re-init; every run under the hem.lock, VIRTUAL_* mapped to EHEM_TEST_*, pace 150 ms, URL redacted; scratchpad step-m14-180/tools/run_virtual.sh, run_suite.sh, logs in step-m14-180/live/; kept as history — the final-tree proof is the entry above). NOTE (review): the standalone wolfSSL runs at 18:02Z and 18:14:35Z and the disruptive storage run at 18:14:50Z used a libencedo-hem built before the last src/crypto_shim_wolfssl.c edit (the PUBLIC_KEY_E / BAD_FUNC_ARG fold, 18:10:51Z; the library was rebuilt at 18:15:18Z) — the storage code under test was already final there, only the unrelated Ed25519 shim object was older; the suite runs from 18:15:40Z on and the OpenSSL standalone run (its library of 18:08:03Z held every OpenSSL-side source) covered that code: test_logger_live 2/2 on the gcc / wolfSSL 5.6.6 build (18:02Z before the full-listing check was added, live_logger_gcc.log; 18:14:35-18:14:42Z, logger_wolfssl.log) and on the OpenSSL 3.0.13 build (18:14:42-18:14:50Z, logger_openssl.log) — the triple decodes 32 / 32 / 64 with nonce_len 32, ehem_logger_key_verify → EHEM_OK, a flipped-nonce copy → EHEM_ERR_VERIFY_FAILED / 0 'logger key proof does not verify'; ehem_logger_list(ctx, 0, 1) → offset 0, listed 1, count 1, total 4, oldest / newest / current present; the first listed id downloads 575 B starting '# Encedo nGINE FW v1.3.2-sim' (written by the earlier sim build) whose second line is a v2 header '0|…|0|0|v2|…'; list(4, 1) → empty, offset echoed; the full listing with limit 0 → 4 ids in one page, none equal to current; ehem_logger_get(current) → EHEM_ERR_STATE / 409 with the 'in use' detail. test_storage_live 2/2 once with EHEM_ALLOW_DISRUPTIVE=1 (ctest -R '^test_storage_live$' on the gcc build, 18:14:50-18:14:57Z, storage_disruptive.log): unlock disk 0 ro → EHEM_OK / 0, status served mid-unlock, lock → EHEM_OK; unlock with storage:disk0:rw → EHEM_OK, re-lock → EHEM_OK (no USB host on the sim — the API path only). EHEM_TEST_REPEAT=1 ./dev test it --virtual (gcc / wolfSSL, 18:15:40-18:27:26Z, suite_wolfssl.log): 24 / 26 — test_logger_live passed in the suite; the 2 failures are other steps' binaries: test_wrap_live:129/153/246 (STEP-M14-070, unchanged from every earlier run) and test_ecdh_live:171/207 (STEP-M14-170 — its failing lines moved from 124/161/195 because the module now has policy 0x7); test_sign_live (Ed25519 device signatures through the touched shim) green. EHEM_TEST_REPEAT=1 ./dev test it --virtual --openssl (18:27:26-18:38:21Z, suite_openssl.log): 24 / 26 — the same two foreign binaries at the same lines (test_wrap_live:129/153/246, test_ecdh_live:171/207); test_logger_live and test_sign_live green. No other disruptive binary ran; no wipe / init (lead decision L14)."
  notes: "Code. include/ehem/logger.h rewritten for 1.3.x (`implements: REQ-SYS-009, REQ-SYS-021`): EHEM_LOGGER_KEY_PROOF_LABEL \"encedo-logger-key:v1:\" and EHEM_LOGGER_NONCE_MAX 64 (EHEM_LOGGER_NONCE_SIZE 32 kept as the device-nonce size); ehem_logger_key_info { key[32]; nonce[64]; size_t nonce_len; nonce_signed[64] }; new EHEM_API ehem_logger_key_verify(ctx, const info *); ehem_logger_list(ctx, offset, limit, out); ehem_logger_page gains int64_t offset / listed (-1 when absent) and char *oldest / *newest / *current (NULL when absent, freed by ehem_logger_page_free) after the 1.x members; the file comment, the proof (label ‖ nonce, replayable device nonce, key = eid_sign, HKDF derivation), the listing (total = downloadable files, current never listed, limit 0 / cap 128, 400 / 404 / 409), the download (exactly 8 hex, format v2 with per-file keys certified by the device log key, no HMAC chain, 409 → STATE). include/ehem/storage.h (`implements: REQ-SYS-010`): disks 0..1 (2 DEBUG-only, refused before I/O), 403 → SCOPE_DENIED for scope / role M / disk digit, 409 → STATE (unlock: FLS / not initialised / busy; lock: not initialised / busy — allowed in FLS), not lasting, a locked disk reports no medium (READ(10) included); no 406 left. src/proto_logger.c (`implements: REQ-SYS-009, REQ-SYS-021, REQ-API-005`): ehem_logger_key sets nonce_len 32; ehem_logger_key_verify builds label ‖ nonce[0 .. nonce_len) (at most 85 B, no secret) and calls the shim's ehem_ed25519_verify — valid → OK, not valid → EHEM_ERR_VERIFY_FAILED / 0 \"logger key proof does not verify\", a backend failure → the shim's rc with its own detail; the refusal pattern (bare ARG for ctx NULL, clear, then ehem_ctx_fail) for NULL info and nonce_len 0 / > 64; ehem_logger_list: out NULL, then offset / limit > 999999999 → ARG before any I/O, path /list/<offset> (limit 0) or /list/<offset>/<limit> (%lu with an unsigned long cast — no %zu), the new members parsed, oldest / newest / current must be strings of exactly 8 hex digits else PROTOCOL / 200 naming the member; ehem_logger_get: NULL id / data / len → ARG, anything but exactly 8 hex digits → ARG \"logger/get: id must be exactly 8 hex digits\" (no I/O), the route's own 409 (checked by the detail prefix '<path>: HTTP ' through ehem_proto_device_answered — a login 409 keeps its own detail) re-described as \"log file in use by the current session, or the device is not initialised / busy\", rc STATE / 409, other statuses straight from the device table. No request of the group uses EHEM_PROTO_SECRET — decided per binding: logger/key carries a public key, a nonce and a signature, list carries file ids, get an audit log, storage an empty body; none is secret material (REQ-API-014). Review fixes (2026-11-27): the device-record test the logger's 409 detail and the auth/ext replies use is ONE internal helper now, ehem_proto_device_answered in src/proto_common.c / .h (next to fail_http_status, which writes the '<path>: HTTP ' records it reads; the prefix is the DEVICE_RECORD_SEP macro there), replacing the identical private device_answered copies in src/proto_ext.c (8 call sites, behaviour unchanged) and src/proto_logger.c; tests/unit/test_status_map.c test_device_answered pins it. The 2.x ABI rule for ehem_logger_key_info: ehem_logger_key() hands it back, but ehem_logger_key_verify() takes a struct the caller filled (REQ-SYS-021), so its size and layout are fixed for the whole 2.x line — said in its logger.h comment (with `= {0}` initialisation), in the ehem.h ABI-promise list and in the API-GUIDE 'The 2.x ABI promise' list, beside ehem_key_entry (REQ-API-012's 'every other caller-allocated public struct … keeps its size and layout' already covers it; its statement is not edited here). src/crypto_shim.h: the general verify contract and the Ed448 comment no longer say Ed448 shares the Ed25519 contract — Ed448's malformed input (a non-point key, S not below the order) stays EHEM_ERR_PROTOCOL on wolfSSL and a clean mismatch on OpenSSL, documented, not folded (re-checked with the reviewer's probe: wolfSSL 5.6.6 rc 10, OpenSSL 3.0.13 OK / 0). src/proto_storage.c: the uninitialised-`sub` caution replaced by the 1.3.1 refusal table; the 0..1 range check and the STEP-M14-195 empty-2xx path (ehem_proto_request_any_2xx) unchanged. Crypto shim (both backends, REQ-SYS-021): the shim already had ehem_ed25519_verify for wolfSSL and OpenSSL, so no new shim function; but the backends disagreed on malformed input — a probe (scratchpad step-m14-180/probe/edprobe.c) gave wolfSSL 5.6.6 EHEM_ERR_PROTOCOL and OpenSSL 3.0.13 EHEM_OK / valid 0 for a key that is not a curve point and for an S above the group order, so a flipped key bit would have been VERIFY_FAILED on one backend and PROTOCOL on the other. src/crypto_shim_wolfssl.c now reads both as clean mismatches (import PUBLIC_KEY_E — wolfSSL 5.7.x checks the key at import; verify BAD_FUNC_ARG — 5.6.x lets the key through and the verify refuses it, as it refuses S >= L; every other argument the verify checks is valid at that point); src/crypto_shim.h documents the rule, crypto_shim_openssl.c says why OpenSSL needs nothing; test_crypto test_ed25519_verify asserts both on each backend. Probes against the wolfSSL 5.7.2 build of the release deps (headers + lib read from the main repository's deps/, compiled in the scratchpad): the fixed shim → OK / 0 for both; with the PUBLIC_KEY_E branch mutated → PROTOCOL for the non-point key, so that branch is the one 5.7.x takes (5.6.6 takes the BAD_FUNC_ARG one). Windows link (for STEP-M14-300): ehem_logger_key_verify adds NO new wolfSSL import — ehem_ed25519_verify uses wc_ed25519_init, wc_ed25519_import_public, wc_ed25519_verify_msg and wc_ed25519_free, which libencedo-hem.dll already imports (the same shim function since 1.x and the REQ-API-010 backend probe, probe_ed25519); PUBLIC_KEY_E / BAD_FUNC_ARG are compile-time constants. The MSYS2 wolfSSL (a 5.8 line, newer than 5.7.2) is expected to take the PUBLIC_KEY_E branch like 5.7.2 — worth a glance at the Windows leg's test_logger_storage / test_crypto. Tests: tests/unit/test_logger_storage.c (`verifies: REQ-SYS-009, REQ-SYS-010, REQ-SYS-021`) 15 cases (was 9); tests/unit/test_status_map.c (test_device_answered, review fix); tests/unit/test_arg_refusal.c (key_verify NULL info / nonce_len 0 / 65; list NULL out and the two 999999999 guards; get with 7 hex digits; storage disk -1 / 2 for both calls); tests/unit/test_crypto.c (`verifies: REQ-SYS-021` added); tests/integration/test_logger_live.c rewritten (`verifies: REQ-SYS-009, REQ-SYS-021`; public API only, so tests/integration/CMakeLists.txt now declares it with ehem_add_integration_test — it links the shared library, which also shows ehem_logger_key_verify exported); tests/disruptive/test_storage_live.c and tests/disruptive/CMakeLists.txt comments (the UB reason is history, the USB-exposure reason keeps the label; logic unchanged). Exports: ehem_logger_key_verify appended to tests/unit/exports_baseline_2.0.txt (sorted). Docs: docs/API-GUIDE.md — the `<ehem/logger.h>` section (heading: the key on all builds, list / get on PPA builds; a lead paragraph on scope / 409 / 403 / no secret material; rows for key, key_verify + the label macro, list, get with format v2, the four size macros), the `<ehem/storage.h>` rows, and five 'Migrating from 1.x' rows (storage refusals 406 → 403 / 409 and not lasting — the existing disk-2 row kept; the ehem_logger_list signature (pass 0); ehem_logger_page members and total; ehem_logger_key_info + the labelled proof + ehem_logger_key_verify; ehem_logger_get ids / open-file 409 / format v2). Difference log (docs/FW-1.3.1-DIFFERENCES.md): rows for the labelled proof through the SDK (and the OAS example triple, which verifies neither way — illustrative only), the list statistics and limit, the open-file 409 and the v2 format of a file an older sim build wrote, the storage routes on the sim; a run section. Cross-repo (record for encedo-hem-tool's pin bump to 2.0): c/src/logs.c:73 calls ehem_logger_list(ctx, offset, &page) — it must pass limit 0 (ehem_logger_list(ctx, offset, 0, &page)); its `logs` command can offer the proof check (ehem_logger_key_verify after ehem_logger_key) and print current / oldest / newest. Not done here: docs/COVERAGE.md still names `GET /api/logger/list[/{offset}]` and the 1.2.2 storage caution, and KNOWN-ISSUES 'M7 firmware/doc divergences' items 5 (storage UB) and 6 (logger format) are unchanged — both are STEP-M14-270's (the step's Docs note); REQ statuses and the TRACE.md regeneration are the lead's; the ehem_ed448_verify backends have the same malformed-input disagreement as Ed25519 had (no library caller; now documented in src/crypto_shim.h, not folded — whether to fold it is the lead's call); the shim's 'backend failure → its own rc' path of ehem_logger_key_verify has no unit case — after the fold the shim cannot be made to fail with valid-sized inputs (no seam), so it is reviewed, not tested. DoD: boxes 1-7 ticked; box 8 left [ ] only for its last clause — every non-physical criterion of REQ-SYS-009 (6), REQ-SYS-010 (3 incl. the live disruptive one) and REQ-SYS-021 (5) is ticked with dated evidence, the 'Physical validation (STEP-M14-310)' ones stay open, and the difference-log rows and run section are written, but the TRACE.md regeneration is the lead's (not run here, as instructed); REQ statuses unchanged (REQ-SYS-009 / -010 needs-reverify, REQ-SYS-021 approved)."
reopened: []
cancelled: null
---

**Goal:** the logger and storage bindings follow firmware 1.3.1 (D17): the
logger-key proof is documented as an Ed25519 signature over
`encedo-logger-key:v1:` ‖ nonce and is checked by the new
`ehem_logger_key_verify` (EHEM_OK for a valid proof, EHEM_ERR_VERIFY_FAILED
otherwise, no I/O); `ehem_logger_key_info` holds a nonce of up to 64 bytes with
its length (the challenge form follows in STEP-M14-260);
`ehem_logger_list(ctx, offset, limit, out)` sends the 1.3.1 limit segment and
returns offset / listed / oldest / newest / current; `ehem_logger_get` takes
exactly 8 hex digits and reports the open session file (409) as
EHEM_ERR_STATE; the storage bindings accept disks 0..1 only and document the
1.3.1 refusals (403 → SCOPE_DENIED). Baseline: `test_logger_live` fails at
:51 because the proof is verified over the raw nonce (finding N1).

**Notes:**

*Device facts* —
- `GET /api/logger/key`: `nonce_signed` = Ed25519 by the device log key over
  the 21-byte ASCII label `encedo-logger-key:v1:` followed by the raw nonce
  (was the raw nonce; OAS 512-513, 7988-8046, LoggerKeyReply 12779-12807;
  firmware `api_logger.c:333, 441-443`, DEV-519 H6). The key certifies the
  per-file signing keys in the v2 log headers; it is the same key as config
  `eid_sign` (`api_system.c:1282` vs `api_logger.c:410`). Access: 409 (not
  initialised / busy) → 401 → 403 exact `logger:get`; all builds; TLS not
  required. The device nonce is replayable — the challenge form
  (`/key/{nonce}`, 32..64 B) is STEP-M14-260's.
- `GET /api/logger/list[/{offset}[/{limit}]]`: LoggerListReply {offset,
  total, listed, id[], oldest?, newest?, current?} (OAS 8087-8227,
  12809-12844; example 8130-8136); `total` counts downloadable `<8 hex>.log`
  files only (log.tmp and the open session file excluded); `limit` 1..999999999,
  0 → 400, > 128 capped at 128, extra segments → 400 (OAS 8195-8198, 8216);
  offset decimal ≤ 999999999; 404 = allocation failure or EPA; 409 = not
  initialised / busy (OAS 8216-8220).
- `GET /api/logger/{file}`: exactly 8 hex digits, else 400 (was 404); the
  current session file is open → 409 (was 406 FR_LOCKED); format v2: a
  `# <firmware name>` line, then
  `<seq>|<ts>|<type>|<result>|<subject>|<data>|<sig>`
  CRLF lines, each signed by the per-file key, the header line certified by
  the device log key, no HMAC chain (OAS 8229-8336; example 8322-8324).
- Storage: the disk comes from the token scope `storage:disk<N>[:ro|:rw]`;
  N = 0 or 1, 2 only on DEBUG builds; a scope, disk digit or role-M refusal
  is 403 (was 406); lock works in an FLS state, unlock does not (409); an FLS
  state or a USB reset locks disk 1 again, so an unlock is not lasting; a
  locked disk reports no medium (OAS 7802-7917; firmware
  `api_storage.c:54-131`).
  The 1.2.2 uninitialised-`sub` UB is fixed (`api_storage.c:54`, DEV-463).

*Public API (D17)* — `include/ehem/logger.h`:
- `#define EHEM_LOGGER_KEY_PROOF_LABEL "encedo-logger-key:v1:"`;
  `#define EHEM_LOGGER_NONCE_MAX 64`; `EHEM_LOGGER_NONCE_SIZE` (32) stays as
  the device-nonce size.
- `ehem_logger_key_info { uint8_t key[EHEM_LOGGER_KEY_SIZE]; uint8_t
  nonce[EHEM_LOGGER_NONCE_MAX]; size_t nonce_len; uint8_t
  nonce_signed[EHEM_LOGGER_SIG_SIZE]; }` — `ehem_logger_key` sets nonce_len 32.
- `EHEM_API ehem_rc ehem_logger_key_verify(ehem_ctx *ctx, const
  ehem_logger_key_info *info);` — message = label ‖ nonce[0..nonce_len),
  checked with the shim's `ehem_ed25519_verify` (`src/crypto_shim.h:189`)
  against `info->key`; valid → EHEM_OK; invalid → EHEM_ERR_VERIFY_FAILED,
  http_status 0, detail "logger key proof does not verify"; NULL ctx / info
  or nonce_len 0 or above 64 → ARG (a short nonce_len is checked, not
  refused: it fails as VERIFY_FAILED); a backend error → the shim's rc
  (never OK, never VERIFY_FAILED). No network I/O. The doc says what it
  proves: the party that signed
  holds the private half of `key` — not that `key` belongs to a genuine
  device (that is attestation, STEP-M14-260).
- `EHEM_API ehem_rc ehem_logger_list(ehem_ctx *ctx, size_t offset, size_t
  limit, ehem_logger_page **out);` — limit 0 → `/api/logger/list/<offset>`
  (device default, up to 128), otherwise `/api/logger/list/<offset>/<limit>`
  (values over 128 are sent; the device caps them); offset or limit over
  999999999 → ARG, no I/O.
- `ehem_logger_page` (library-allocated) keeps `total`, `count`, `ids` and
  gains `int64_t offset; int64_t listed; char *oldest; char *newest; char
  *current;` (REQ-SYS-009): `offset` / `listed` are the wire values, −1 when
  absent; `oldest` / `newest` / `current` are NUL-terminated 8-hex ids, NULL
  when absent, released by `ehem_logger_page_free`; `id` and `total` stay
  the required fields.

*Code* — `src/proto_logger.c`: `ehem_logger_key` (:52-90) fills nonce_len;
`ehem_logger_key_verify` (new; links the shim like the other client-side
checks); `ehem_logger_list` (:101-165) builds the path above and parses the new
fields (the oldest / newest / current strings must be 8 hex, else PROTOCOL);
`ehem_logger_get` (:184-231): the hex-only 1..31 check (:200-213) becomes
exactly 8 hex digits → ARG; statuses through the device table (409 → STATE,
404 → NOT_FOUND). `src/proto_storage.c` `ehem_storage_unlock` / `_lock`
(:47-79): disk outside 0..1 → ARG; the header comment (:10-14) about the
uninitialised `sub` goes. `implements: REQ-SYS-009` (logger bindings),
`REQ-SYS-021` (`ehem_logger_key_verify`), `REQ-SYS-010` (storage).

*Headers* — logger.h: the file comment (:5-15 "every record carries an
Ed25519 signature …", the fw v1.2.2 DELETE note), the proof (:36-47), the
listing (:60-83 — total =
downloadable files, the current file never listed, its id in `current`, bad
offset 400 → ARG), the file (:85-105 — format v2, per-file keys, header
certification, no HMAC chain; 409 → STATE for the open file; an offline v2
verifier is BACKLOG item 13). storage.h (:31-50): disks 0..1 (2 = DEBUG
builds, refused client-side), 403 → SCOPE_DENIED for disk / mode / role
refusals (no more 406), 409 → STATE, lock allowed in FLS, unlock refused in
FLS and not lasting, locked disk shows no medium (READ(10) fix).

*Unit tests* — `tests/unit/test_logger_storage.c` (`verifies: REQ-SYS-009,
REQ-SYS-010, REQ-SYS-021`):
- `test_logger_key_ok` (:126-): nonce_len 32; the label macro and
  `EHEM_LOGGER_NONCE_MAX` / `nonce_len` exist; 409 → STATE and 403 →
  SCOPE_DENIED for the key call.
- New `test_logger_key_verify_label` (REQ-SYS-021 criteria): fixed fixtures
  made offline with the RFC 8032 test-1 key (Ed25519 is deterministic; the
  recipe — e.g. `openssl pkeyutl -sign -rawin` on that key — in the test
  source as for the shim's probe vectors): label ‖ a 32-byte nonce and label
  ‖ a 64-byte challenge → OK; the same key's signature over the raw nonce →
  VERIFY_FAILED with the detail; one flipped bit in `key`, in `nonce` or in
  `nonce_signed` → VERIFY_FAILED; nonce_len 31 with a proof over 32 bytes →
  VERIFY_FAILED; NULL ctx, NULL info, nonce_len 0 and 65 → ARG;
  `EHEM_LOGGER_KEY_PROOF_LABEL` is exactly the 21 bytes; zero transport
  calls throughout.
- `test_logger_list_page_and_empty` (:181-215): the OAS example (OAS
  8130-8136) with offset / listed / oldest / newest / current; a reply
  without the optional members → −1 / NULL; an empty listing (total 0,
  listed 0, id [], current present); paths: limit 0 → `/api/logger/list/0`,
  offset 5 limit 10 → `/api/logger/list/5/10`, limit 200 sent; offset or
  limit 1000000000 → ARG with zero requests; a malformed `oldest` →
  PROTOCOL; 409 → STATE; 404 → NOT_FOUND (`test_logger_list_404`, :218-).
- `test_logger_get_raw_and_guards` (:241-274): "62324f10" and "62324F10"
  request `/api/logger/<id>` and return the v2 sample (OAS 8321-8324)
  verbatim; ids of 7 and 9 hex digits, a non-hex id and NULL → ARG with zero
  requests; 409 → STATE with the "in use" detail; 404 → NOT_FOUND.
- `test_storage_errors_and_guards` (:319-348): disk 2, 3 and −1 → ARG with
  zero requests (unlock and lock); 403 → SCOPE_DENIED; 409 → STATE; 404 →
  NOT_FOUND; the 406 case removed.
  `test_storage_scope_composition` (:281-) keeps disks 0 and 1.

*Live tests (virtual HEM)* — `tests/integration/test_logger_live.c`
(`verifies: REQ-SYS-009, REQ-SYS-021`): `test_logger_key_signature` (:29-) →
`ehem_logger_key_verify` OK; a copy with one nonce bit flipped →
VERIFY_FAILED (the shim call over the raw nonce goes);
`test_logger_list_and_get`
(:59-) → `ehem_logger_list(ctx, 0, 1, …)` gives count ≤ 1; offset / listed /
total / oldest / newest / current printed; when total > 0 the first listed
id is fetched and its first line starts `# Encedo nGINE FW`; when `current` is
present its download → STATE / 409
(replacing the 406 FR_LOCKED fallback, :93-101); the "dev device is PPA"
comments (:9-10, :72-74) updated. `tests/disruptive/test_storage_live.c`: the UB
comments (:9-15, :52-53) updated, logic unchanged; run once on the virtual HEM
with `EHEM_ALLOW_DISRUPTIVE=1 ctest -R test_storage_live` in the `--virtual`
environment (D20, D28; the USB exposure means nothing on a sim).

*Docs* — API-GUIDE `<ehem/logger.h>` rows: `ehem_logger_key_verify`,
`EHEM_LOGGER_KEY_PROOF_LABEL`, `EHEM_LOGGER_NONCE_MAX`;
the section heading "(PPA builds)" → logger/key on all builds, list / get on
PPA; the get row ("pipe-delimited records") → format v2; the storage rows.
"Migrating from 1.x": `ehem_logger_list` gains `limit` (pass 0);
`ehem_logger_key_info.nonce` is 64 bytes with `nonce_len`; the proof covers
the label; `ehem_logger_get` ids are exactly 8 hex; the open file 406 → 409
STATE; storage disk 2 refused client-side; storage refusals 406 → 403
SCOPE_DENIED. KNOWN-ISSUES "M7 firmware/doc divergences" items 5 (storage UB)
and 6 (logger format) move to history in STEP-M14-270.

*Exports* — append `ehem_logger_key_verify` to `exports_baseline_2.0.txt`.

*Difference log* — the labelled proof confirmed on `v1.3.1-sim` (the
`v1.3.2-sim` raw-nonce row from STEP-M14-010 stays as history); whether the sim
returns the list statistics and honours the limit; the open-file 409; the
storage routes on the sim (PPA-like, no USB host).

*Cross-repo* — encedo-hem-tool `c/src/logs.c:73` calls
`ehem_logger_list(ctx, offset, &page)` (gains `limit`); its `logs` command can
offer the proof check. Record for its pin bump.

*Size:* M.

**Definition of done**
- [x] `ehem_logger_key_verify` with `EHEM_LOGGER_KEY_PROOF_LABEL`; nonce[64] +
      nonce_len in `ehem_logger_key_info`; `test_logger_key_verify_label` green
      — RFC 8032 test-1 fixtures: label proofs (32- and 64-byte nonce) OK,
      raw-nonce proof and flipped key / nonce / signature VERIFY_FAILED,
      NULL / length guards ARG, zero transport calls (`verifies: REQ-SYS-021`).
- [x] `ehem_logger_list(ctx, offset, limit, out)`: paths for limit 0 / 10 /
      200, the 999999999 guards, the page statistics parsed (−1 / NULL when
      absent); `ehem_logger_get` exactly 8 hex, 409 → STATE; key / list / get
      status mapping (`verifies: REQ-SYS-009`).
- [x] Storage: disk 2 → ARG with zero requests, 403 → SCOPE_DENIED, 409 →
      STATE (`verifies: REQ-SYS-010`); the UB comments gone from
      `src/proto_storage.c` and `test_storage_live.c`.
- [x] logger.h and storage.h rewritten to 1.3.1 (proof label, format v2,
      list statistics, refusals); `implements: REQ-SYS-009 / REQ-SYS-010 /
      REQ-SYS-021` tags.
- [x] `exports_baseline_2.0.txt` lists `ehem_logger_key_verify`;
      `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_logger.c` and `src/proto_storage.c`.
- [x] `./dev test it --virtual` (serialised): `test_logger_live` green on both
      backends (proof verifies with the label, flipped copy VERIFY_FAILED,
      limit 1, current-file 409 when present); `test_storage_live` green once
      on the virtual HEM with `EHEM_ALLOW_DISRUPTIVE=1`.
- [x] API-GUIDE rows for the new symbols, the logger / storage rows corrected,
      the "Migrating from 1.x" rows written.
- [x] REQ-SYS-009 / REQ-SYS-010 / REQ-SYS-021 criteria ticked with evidence
      (their "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
