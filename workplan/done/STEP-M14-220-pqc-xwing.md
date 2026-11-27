---
id: STEP-M14-220
title: "PQC 1.3.1 — ML-KEM error table and reliable decaps alg, ML-DSA modes (HashML-DSA-SHA256/384/512, ML-DSA-mu) as a `mode` parameter with per-mode length checks, the 30 s lock 409 and the 7300 B body, and X-Wing encaps / decaps over a two-value scope set"
milestone: M14
implements: ["REQ-OPS-007", "REQ-OPS-008", "REQ-OPS-014", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-040", "STEP-M14-160"]
evidence:
  commits: ["80e4eff", "da5cdfa"]   # start; the implementation (ML-KEM / ML-DSA on 1.3.1, X-Wing; cherry-picked from m14/220); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), ML-KEM + ML-DSA (`verifies: REQ-OPS-007, REQ-OPS-008, REQ-NET-007`): tests/unit/test_pqc.c 13/13 — test_mlkem_encaps_decaps_roundtrip (the ct is now 1088 B; decaps without `alg` tolerated, with `alg` copied; encaps + two decaps on one token, bodies byte-exact), test_mlkem_bad_ss_is_protocol, new test_mlkem_decaps_ct_len_guard (0 / 1 / 767 / 769 / 1087 / 1089 / 1567 / 1569 → ARG / 0 with the detail; NULL ct → ARG / 0 with its own detail `kid, ct and out are required`; NULL ctx / kid / out and a 31-hex kid → ARG, zero requests, no acquisition; 768 / 1088 / 1568 sent byte-exact), test_mldsa_sign_and_verify_bodies (mode NULL: the four rev-2 bodies with and without ctx byte-exact), new test_mldsa_mode_bodies (sign + verify bodies with `mode` last: HashML-DSA-SHA256 / 32, -SHA384 / 48 with ctx, -SHA512 / 64, mu / 64, mu with a 0-length non-NULL ctx, PURE with ctx, `ML-DSA-X` / 100 B; the five literal values), new test_mldsa_mode_guards (SHA256 31 / 33, SHA384 47, SHA512 63, mu 63 / 65, mu + 1-byte ctx, empty mode, unknown mode with msg 0 — on sign AND verify, ARG / 0, whole detail; the rev-2 guards; zero requests, no acquisition), test_mldsa_verify_result_field, test_mldsa_verify_device_statuses, test_mldsa_sign_device_statuses (400 / 403 / 404 / 406 / 409 / 500), new test_mldsa_verify_body_limit (1000 B + 4627-B sig → ARG / 0 `request body 7569 B exceeds the device limit of 7300 B (use HashML-DSA or ML-DSA-mu for long messages)`, zero requests, no acquisition; 790 B sent (7289 B); 786 B with an 8 / 9 / 10-char unknown mode → 7299 / 7300 B sent, 7301 B refused; a mu verify fits), test_pqc_arg_guards, new test_pqc_null_args_reset_last_error (a device 400 left as the last error before each call: NULL kid / out on encaps, kid / ct / out on decaps, kid / msg / out on sign, kid / msg / sig on verify → ARG, http_status 0, no device payload, the call's own `… are required` detail, no request; 13 requests = login + the 11 primes, 1 acquisition), test_pqc_device_errors (encaps AND decaps 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE, http_status asserted). tests/unit/test_status_map.c 9/9 (its three ehem_mldsa_verify calls gain the NULL mode; the 798 / 799 pins unchanged)."
    - "2026-11-27, unit, X-Wing (`verifies: REQ-OPS-014`): new tests/unit/test_xwing.c 6/6 — test_xwing_bodies_and_one_login (kid upper case / ext_kid lower case sent as given; encaps `{kid, ext_kid}` and decaps `{kid, ext_kid, ct}` byte-exact; ss / 1120-B ct / alg `X-Wing`; the token POST's decoded eJWT `scope` claim is `[\"keymgmt:use:<kid>\",\"keymgmt:use:<ext_kid>\"]`; decaps, ehem_mlkem_encaps(kid) and ehem_key_get(ext_kid) on the same bearer, 6 requests, 1 acquisition), test_xwing_single_value_entry_acquires_pair (a string-claim keymgmt:use:<kid> entry first; the pair acquired once with the array claim; 2 acquisitions), test_xwing_401_reacquires_pair (the re-login's claim is the array, the retry fresh-connection with the new bearer, which then serves decaps), test_xwing_arg_guards (NULL ctx / kid / ext_kid / out / ct, 4 / 31 / 33-char and non-hex KIDs, kid == ext_kid and equal ignoring case, decaps ct_len 0 / 1 / 1088 / 1119 / 1121 → ARG / 0, `*out` NULL, zero requests and acquisitions), test_xwing_bad_replies_are_protocol (encaps ct 1119 / 1121 B, ss 31 / 33 B, bad base64 ss, no ct, no ss, bad base64 ct, a non-string ct; decaps ss 31 / 33 B, none, bad base64 → PROTOCOL / 200, `*out` NULL), test_xwing_device_statuses (both calls 400 / 403 / 404 / 406 / 409 / 500). tests/unit/test_mobile.c 7/7 — new test_xwing_one_confirmation (after ehem_login_mobile: one ext/request whose body is `{\"epk\":…,\"scope\":[\"keymgmt:use:<kid>\",\"keymgmt:use:<ext_kid>\"]}`, one event/new, one ext/token, then the X-Wing request with the bearer; 1 acquisition)."
    - "2026-11-27, mutation checks (scratch copy, scratchpad step-m14-220/mut/mutation.log; test_pqc / test_xwing / test_mobile rebuilt per mutant of src/proto_crypto.c): the 1.x decaps guard 1..1568 → test_mlkem_decaps_ct_len_guard fails; `mode` not sent → test_mldsa_mode_bodies and test_mldsa_verify_body_limit fail; a one-value X-Wing scope → test_xwing_bodies_and_one_login, _single_value_entry_acquires_pair, _401_reacquires_pair and test_mobile test_xwing_one_confirmation fail; no same-key check → test_xwing_arg_guards fails; mu with ctx allowed, and no per-mode length check → test_mldsa_mode_guards fails; an X-Wing ct of any length → test_xwing_bad_replies_are_protocol fails; no verify hint check → test_mldsa_verify_body_limit fails; the restored source passes all three. Review-fix round (in place on a backed-up copy, scratchpad step-m14-220/fix/mutation.log): the bare early return for a NULL ct in ehem_mlkem_decaps (last error not reset) → test_mlkem_decaps_ct_len_guard (stale length detail) and test_pqc_null_args_reset_last_error (http 400 ≠ 0) fail; the same in ehem_mldsa_verify → test_pqc_null_args_reset_last_error fails; the restored source (cmp-identical) passes 13/13."
    - "2026-11-27, review-fix round (four findings on the uncommitted step): (1) ehem_mlkem_encaps / _decaps / ehem_mldsa_sign / _verify returned a bare ARG for NULL kid / ct / msg / sig / out before ehem_ctx_clear_error, so ehem_last_error kept the previous call's http_status and message (reviewer probe: a device 400 then a NULL-ct decaps → ARG / 400 with the old message) — fixed (bare ARG for a NULL ctx only, then clear, then ehem_ctx_fail ARG / 0 with the call's detail), unit evidence above; (2) test_mldsa_mode_bodies' no-op `EHEM_MLDSA_MODE_HASH_SHA256[0] == 'H'` line and its comment removed (the body check is expect_mode_sent's whole-body compare); (3) test_xwing_live test_xwing_key_rules leaked the HPKE-mode encaps result (struct + 1496-B ct, ss unwiped) by reusing `&er` — freed after the HPKE-mode decaps check; (4) crypto.h ehem_mldsa_sign's ARG list said `any sig_ctx with the mu mode` — now `a non-empty sig_ctx (sig_ctx_len > 0)`, the behaviour (a non-NULL 0-length sig_ctx is no ctx). Re-run (scratchpad step-m14-220/fix/): `./dev ci` gcc 41/41, clang 41/41; `./dev ci --openssl` (OpenSSL 3.0.13) gcc 41/41, clang 41/41; `./dev test asan` 41/41, no LeakSanitizer / AddressSanitizer report; the seven gates Passed on every leg; 0 warning lines (ci.log, ci_openssl.log, asan.log). MinGW `-fsyntax-only` clean for src/proto_crypto.c, tests/unit/test_pqc.c, tests/integration/test_xwing_live.c and include/ehem/crypto.h alone (mingw.log). Live on the virtual HEM (`v1.3.1-sim`, each alone under the hem.lock): test_xwing_live 3/3 on the gcc / wolfSSL build (12:00-12:06Z) and on the ASan build (build-asan, LeakSanitizer on; 12:06-12:14Z; no leak report); test_pqc_live 6/6 on the gcc / wolfSSL build (12:15-12:16Z); the OpenSSL >= 3.5 skips printed (live_*.log). No disruptive test; no wipe / init."
    - "2026-11-27, crypto_ref (scratchpad step-m14-220/refcheck/refcheck.c, -Wall -Wextra -Wpedantic -Werror, gcc and clang): SHA3-256('abc'), SHAKE256('abc', 64 B) and the RFC 7748 §6.1 X25519 vectors (shared secret and the public key) match on wolfSSL 5.6.6, OpenSSL 3.0.13 and OpenSSL 3.5.9; a zero peer point → -1 on all three (the wolfSSL leg needed an all-zero-result check — wc_curve25519_generic computes it without complaint); OpenSSL 3.5.9: ML-KEM-512 / 768 / 1024 keygen (800 / 1184 / 1568-B pub, 1632 / 2400 / 3168-B priv) + encaps / decaps agree, ML-DSA-44 / 65 / 87 (1312 / 1952 / 2592-B pub; 2420 / 3309 / 4627-B sig) verify with the ctx, fail without it and when tampered, the X-Wing reference round trip agrees; wolfSSL and OpenSSL 3.0.13 report CRYPTO_REF_UNSUPPORTED for ML-KEM / ML-DSA / X-Wing. tests_backend_free gate green (xwing_ref.c includes no backend header)."
    - "2026-11-27, verification matrix (scratchpad step-m14-220/ci.log, ci_openssl.log, asan.log): `./dev ci` — gcc 41/41, clang 41/41; `./dev ci --openssl` (system OpenSSL 3.0.13) — gcc 41/41, clang 41/41; `./dev test asan` 41/41 (no LeakSanitizer / AddressSanitizer report); on every leg export_symbols (the baseline with ehem_xwing_decaps / ehem_xwing_encaps), public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed; 0 warning lines. A scratch build against the repository's deps-openssl prefix (OpenSSL 3.5.9 + libcurl 8.10.1, static: `-DCMAKE_PREFIX_PATH=… -DEHEM_CRYPTO_BACKEND=openssl -DEHEM_DEPS_LINK=static`, scratchpad step-m14-220/build-ossl35) — unit 41/41, 0 warnings. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_crypto.c, include/ehem/crypto.h on its own, tests/unit/test_pqc.c, test_xwing.c, test_mobile.c, test_status_map.c, tests/integration/test_pqc_live.c, test_xwing_live.c and tests/support/xwing_ref.c (cmocka.h from step010/mingw-inc; step-m14-220/mingw.log); crypto_ref_wolfssl.c / _openssl.c not cross-checked (no backend headers for MinGW on the host) — reviewed for the MinGW printf and clang-21 const-pointer gotchas instead (no `%zu` / `%lld` in a printf-style SDK call; every struct passed by const pointer written first; arrays not tracked)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, each binary alone under the hem.lock; scratchpad step-m14-220/live/): test_xwing_live 3/3 on the gcc / wolfSSL 5.6.6 build (11:17-11:18Z), the system-OpenSSL 3.0.13 build (11:31-11:32Z) and the deps-openssl OpenSSL 3.5.9 build (11:19-11:20Z) — test_xwing_roundtrip_one_login (EHEMTEST MLKEM768 + CURVE25519 default mode: encaps alg `X-Wing`, 32-B ss, 1120-B ct; decaps the same ss / `X-Wing`; ONE acquisition for encaps + decaps + ehem_key_get of each key; one ct_M byte changed → OK with another ss; ct_X all zero → DEVICE / 406), test_xwing_key_rules (ext_kid ED25519, ext_kid an HPKE-mode CURVE25519, kid MLKEM512 → ARG / 400; HPKE-mode MLKEM768 kid: encaps OK, decaps ARG / 400; a deleted ext_kid → NOT_FOUND / 404; an imported public-only MLKEM768 kid — the pubkey of a device key deleted first: encaps OK, decaps ARG / 400), test_xwing_external_crosscheck (OpenSSL 3.5.9: device encaps to an imported crypto_ref ML-KEM-768 + X25519 pair → local X-Wing decaps equal; decaps on the imported pair → ARG / 400; a local X-Wing encaps to pk_M ‖ pk_X from ehem_key_get of a device pair → device decaps equal; wolfSSL / OpenSSL 3.0.13: `SKIP … CRYPTO_REF_UNSUPPORTED (ML-KEM needs OpenSSL >= 3.5)` printed). test_pqc_live 6/6 on the same three builds (gcc / wolfSSL 11:18-11:19Z and again 11:34-11:36Z with the unknown-mode leg; OpenSSL 3.0.13 11:32-11:33Z; OpenSSL 3.5.9 11:20-11:21Z and 11:33-11:34Z) — test_mlkem_roundtrips_and_rules (MLKEM768 / 512 / 1024 round trips, ct 1088 / 768 / 1568, decaps alg asserted; a 1072 / 1087-B ct → ARG / 0; a 768-B ct on the MLKEM768 key → ARG / 400; one changed byte → OK, another ss; HPKE-mode MLKEM768 encaps OK, decaps ARG / 400; encaps on MLDSA44 → ARG / 400; a deleted kid → NOT_FOUND / 404), test_mlkem_external_crosscheck (3.5.9: imported crypto_ref ML-KEM-768 pubkey → device encaps → local decaps equal, decaps on it ARG / 400, local encaps to the device key pubkey → device decaps equal; skip printed elsewhere), test_mldsa_roundtrips_ctx_and_negatives (as STEP-M14-040, mode NULL), test_mldsa_modes_and_statuses (HashML-DSA-SHA256 over ref_sha256(MSG): same mode OK, as pure VERIFY_FAILED / 200; -SHA384 with ctx and -SHA512 round trips; the SHA-512 signature in mu mode VERIFY_FAILED; mu = SHAKE256(SHAKE256(pk, 64) ‖ 0 ‖ len ‖ ctx ‖ MSG) from the 1952-B key_get pubkey with crypto_ref SHAKE256 on every backend: mu-mode sign OK, pure verify of MSG with the ctx OK, mu-mode verify OK, pure without the ctx VERIFY_FAILED; unknown mode `ML-DSA-X` → ARG / 400; sign with an MLKEM768 kid → ARG / 400; sign and verify with a deleted kid → NOT_FOUND / 404), test_mldsa_external_crosscheck (3.5.9: imported crypto_ref ML-DSA-65 pubkey — local pure signature with ctx OK on the device, tampered VERIFY_FAILED / 200, sign on it ARG / 400; a device ML-DSA-65 signature verifies locally; skip printed elsewhere), test_mldsa87_long_verify_refused_locally (798-B message signs and verifies OK, 7297-B body; the 2048-B verify ARG / 0 `request body 8965 B exceeds the device limit of 7300 B (use HashML-DSA or ML-DSA-mu for long messages)`). Raw probe (scratchpad step-m14-220/probe/, curl without SDK or bearer, under the lock, 11:21Z): POST /api/crypto/pqc/mldsa/verify with JSON bodies of 7299 / 7300 B → 401, 7301 / 8965 B → 413. Full suite `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the lock (gcc, wolfSSL; 11:23-11:31Z, 460 s; live/it_full.log): 17 pass / 5 fail of 22 — the five failing binaries fail at exactly lines of the STEP-M14-160 run (keymgmt_get:116, update_import:151/164/193/268, wrap:129/153/246, logger:52, ecdh:124/161/195), test_sign_live (failing at :187 in that run) passes, test_pqc_live and the new test_xwing_live pass; no binary that passed before fails. No disruptive test was run (the DoD asks for none); no wipe / init."
  notes: "Code (src/proto_crypto.c, `implements: REQ-OPS-007 / REQ-OPS-008 / REQ-OPS-014` in the file header and per block): ML-KEM — ehem_mlkem_decaps refuses a ct_len other than 768 / 1088 / 1568 (ARG / 0, no I/O; was 1..1568); statuses through the device table; copy_alg stays tolerant (comment rewritten). All four PQC bindings (ehem_mlkem_encaps / _decaps, ehem_mldsa_sign / _verify) now return a bare ARG only for a NULL ctx and fail every other NULL argument (kid / ct / msg / sig / out) through ehem_ctx_fail after ehem_ctx_clear_error — http_status 0 and the call's own detail `<what>: kid, … are required`, as the X-Wing bindings do (review fix: the bare early return left the previous call's status and message in ehem_last_error, against REQ-OPS-007 / REQ-OPS-008 Pre-validation and the ehem.h last-call contract; ehem_sign and the other pre-M14 bindings keep the old pattern — not this step's). ML-DSA — `const char *mode` right after kid in ehem_mldsa_sign / ehem_mldsa_verify; mldsa_build appends `mode` last when non-NULL (NULL = the 1.x bytes); ARG / 0 with no I/O for an empty mode and, for the five known literals, a msg_len other than 32 / 48 / 64 (HashML-DSA) or 64 (mu), and a sig_ctx with mu (a non-NULL sig_ctx of length 0 is no ctx, as everywhere in the API); any other string is sent verbatim (live: `ML-DSA-X` → the device 400). ehem_mldsa_verify checks its finished body against EHEM_DEVICE_JSON_BODY_MAX itself so the refusal carries the hint: the shared REQ-NET-007 detail text plus ` (use HashML-DSA or ML-DSA-mu for long messages)`; the shared check in proto_common stays (it would refuse the same body). X-Wing — new ehem_xwing_encaps / ehem_xwing_decaps (helpers kid_equal_nocase, xwing_begin, xwing_send): both KIDs 32 hex and not equal ignoring case → ARG / 0 before any token lookup; body {kid, ext_kid[, ct]} with the KIDs as given; the scope set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` (kid first, the same strings) through the STEP-M14-160 set path of ehem_proto_request_json; encaps reply ct must decode to exactly 1120 B and ss to 32 B (decode_ss), else PROTOCOL / 200 with nothing in *out; decaps ct_len must be 1120 (ARG); alg via copy_alg. Header (include/ehem/crypto.h): the PQC section rewritten under one banner (`implements: REQ-OPS-007, REQ-OPS-014, REQ-OPS-008`; file header list gains REQ-OPS-014): EHEM_PQC_ALG_SIZE (reliable, holds `X-Wing`), the shared result types, ML-KEM encaps / decaps (keys, the 1.3.1 tables, the 768 / 1088 / 1568 rule, IMPLICIT REJECTION), EHEM_XWING_CT_LEN / EHEM_XWING_PUBKEY_LEN and the two X-Wing calls (key pair rules, the combiner — the label written as its six bytes, no trailing backslash in a comment —, the one-bearer scope set and ehem_auth_prefetch, pk_M ‖ pk_X assembled by the caller), EHEM_MLDSA_MODE_* (what msg is per mode, mu formula), ehem_mldsa_sign (hedged, keys, the sign table incl. the seed-load 404 and the signing-lock 409, THE ML-DSA LOCK with the ≥ 65 s total_timeout_ms advice) and ehem_mldsa_verify (modes, imported keys, the verified contract kept, per-set maxima 798 / 726 / 537 and 2048 / 2046 / 1857, PURE spelled out costs 16 B). Test support: crypto_ref.h / _openssl.c / _wolfssl.c gain ref_random, ref_sha3_256 and ref_shake256 (multi-part), ref_x25519_keygen / ref_x25519 (both backends; wolfSSL through wc_curve25519_generic as the shim, refusing an all-zero result), ref_mlkem_* and ref_mldsa_* (OpenSSL >= 3.5 via EVP ML-KEM / ML-DSA with the context string; OpenSSL < 3.5 and wolfSSL → CRYPTO_REF_UNSUPPORTED), CRYPTO_REF_INVALID; new backend-free tests/support/xwing_ref.c (ref_xwing_combine / _encaps / _decaps, for STEP-M14-230 to reuse) built into ehem_test_support with crypto_ref. Tests: test_pqc.c rewritten (13 functions), new test_xwing.c (registered in tests/unit/CMakeLists.txt), test_mobile.c + test_xwing_one_confirmation, test_status_map.c only the NULL mode in its three calls; test_pqc_live.c rewritten (6 functions; now internal-linking for crypto_ref, the SDK calls public API), new test_xwing_live.c (internal-linking: crypto_ref and ehem_auth_test_acquisitions); tests/integration/CMakeLists.txt registers both as explicit internal-linking executables. Docs: docs/API-GUIDE.md — module rows for ehem_mlkem_encaps / decaps (rewritten), ehem_xwing_encaps / ehem_xwing_decaps, EHEM_XWING_CT_LEN / EHEM_XWING_PUBKEY_LEN, ehem_mldsa_sign / ehem_mldsa_verify (rewritten), the five EHEM_MLDSA_MODE_* macros, EHEM_PQC_ALG_SIZE; the body-limit bullet names the hint; a new \"The ML-DSA lock and the request timeout\" paragraph under Error model; three Migrating-from-1.x rows (the two ML-DSA signatures — same names, so the export gate cannot see the break; ML-DSA statuses / keys incl. 409 → STATE; ML-KEM decaps length / statuses / alg / encaps keys). Exports: tests/unit/exports_baseline_2.0.txt + ehem_xwing_decaps, ehem_xwing_encaps (sorted). Difference log: four rows (X-Wing routes, ML-KEM 1.3.1 table, ML-DSA modes / statuses / imported keys, the 7300 B limit on mldsa/verify by raw curl) and the run section; nothing of the sim differs from the OAS. REQ-API-014 (lead decision 2026-11-27): STEP-M14-190 is not done, so the X-Wing bindings use the plain request path (their reply body and JSON tree, which hold `ss`, are freed unwiped, like ehem_mlkem_* today); both are added to an explicit \"Retrofit list\" in workplan/todo/STEP-M14-190-transport-hygiene.md (Notes, Mechanism / Bindings) with their test_secret_wire cases; tests/unit/test_secret_wire.c does not exist yet, so the REQ-API-014 criteria and this step's tracing DoD box stay open. Deviations from the Notes: (1) live function names — test_mlkem_roundtrips_and_rules (was _and_alg_probe), the ML-DSA modes / statuses in a new test_mldsa_modes_and_statuses beside the kept test_mldsa_roundtrips_ctx_and_negatives, the interop legs in their own functions; (2) the X-Wing imported-kid decaps leg imports the pubkey of a device MLKEM768 key deleted first (no KID collision, no OpenSSL needed); (3) the unit ehem_key_get(ext_kid) leg asserts the wire (path, bearer, request and acquisition counts) but not the get record, whose shape STEP-M14-100 is changing in parallel; (4) the ML-KEM decaps leg of test_pqc_device_errors sends 1088 B. Cross-repo record (from the step Notes, not re-read here): encedo-pkcs11 src/hem.c:1406 / :1480 call ehem_mldsa_sign / ehem_mldsa_verify — insert NULL after kid at the 2.0 pin bump (a HashML-DSA mode serves CKM_HASH_ML_DSA); encedo-hem-tool names them in help text only (c/src/keytypes.c:72). Left for other steps / the lead: TRACE regeneration, REQ status changes, commits; KNOWN-ISSUES \"PQC endpoint response bugs\" and docs/COVERAGE.md X-Wing rows (STEP-M14-270); the physical criteria (STEP-M14-310); REQ-API-014 (STEP-M14-190). Not probed live: the ML-DSA lock 409 / seed-load 404 and an X-Wing 403 / 409 (no route holds the lock; the SDK never sends a one-scope bearer) — unit-tested mappings only. scripts/trace/trace_gen.py summary on the finished tree (TRACE.md not written): broken anchors none, step anchors none, orphan tags none (83 distinct tagged IDs)."
reopened: []
cancelled: null
---

**Goal:** the post-quantum bindings match firmware 1.3.1. ML-KEM: the 1.3.1
error table (length mismatch / HPKE-flag key / public-only key → 400 → ARG,
404 → NOT_FOUND, 406 = decapsulation failure only, 409 → STATE), `alg`
reported reliably, encapsulation to imported and HPKE-mode keys documented,
a ciphertext length that fits no parameter set refused client-side. ML-DSA
(on top of STEP-M14-040's `verified` field): `ehem_mldsa_sign` /
`ehem_mldsa_verify` gain `const char *mode` right after `kid` (NULL = pure
ML-DSA) with the five device literals as macros and per-mode message
checks, the sign status table, the 30 s device lock (409 → STATE), verify on
imported ML-DSA public keys, and the 7300 B body limit documented per
parameter set (D14). X-Wing: `ehem_xwing_encaps` / `ehem_xwing_decaps` on an
MLKEM768 + CURVE25519 key pair, authenticated by one bearer for the scope set
`keymgmt:use:<kid> keymgmt:use:<ext_kid>` (STEP-M14-160), reusing the ML-KEM
result types with alg "X-Wing" (D23).

**Notes:**

*Device facts* —
- ML-KEM (OAS 7006-7169; schemas 12430-12491; firmware `crypto.c:3272-3467`):
  encaps takes any ML-KEM key with a public part — key pairs, public keys
  imported with `keymgmt/import` (800 / 1184 / 1568 B), HPKE-mode keys (OAS
  7021-7025); decaps needs an ATTESTED private key without the HPKE flag, and
  `ct` must match the key's set exactly (768 / 1088 / 1568), else 400 (OAS
  7145-7151); implicit rejection: a right-sized wrong `ct` → 200 with an
  unrelated `ss` (OAS 7108-7111); decaps `alg` is written correctly now
  (`api_crypto.c:3884`, DEV-481; OAS 12486-12491 required). Status tables
  OAS 7069-7091 (encaps), 7145-7169 (decaps).
- ML-DSA sign / verify (OAS 7590-7795; schemas 12703-12777): `mode` `ML-DSA`
  (default, msg 1..2048), `HashML-DSA-SHA256` / `-SHA384` / `-SHA512` (msg =
  the host's digest, exactly 32 / 48 / 64 B; verifies only in the same mode),
  `ML-DSA-mu` (msg = mu, exactly 64 B, no `ctx`); an unknown mode or a msg /
  ctx not fitting it → 400 (OAS 7600-7612, 12703-12711; `mldsa_mode_parse`
  `api_crypto.c:83-125`); ctx 1..255. Signatures are hedged (OAS 7596-7597).
  Sign: 400 bad input / not an ATTESTED ML-DSA key, 404 not found (also the
  seed-regeneration lock timeout), 406 signing failed, 409 lock not obtained
  at the signing step, 500 DRBG / memory (OAS 7614-7623, 7633-7635,
  7673-7703). Verify: 200 `{"verified": …}` (STEP-M14-040), any key with a
  public part incl. imported public keys (OAS 7715-7717), 409 when the 30 s
  lock is not obtained (OAS 7729-7730), body ≤ 7300 B — ML-DSA-87 leaves about
  780 B of msg (OAS 7732-7734; the study computes 798 / 726 / 537 B for ctx 0 /
  64 / 255 from the SDK's unformatted body, ML-DSA-65 with ctx 255: 1857 B).
  The device lock wait (30 s, `crypto.c:54`) equals the SDK's default total
  timeout (`EHEM_DEFAULT_TOTAL_TIMEOUT_MS`, `include/ehem/ehem.h:136`), so with
  defaults a contended lock surfaces as EHEM_ERR_NETWORK before the 409.
- X-Wing (OAS 395, 7171-7331; schemas 12493-12539; `api_crypto.c:3989-4270`,
  `crypto.c:3470-3637`): `kid` = MLKEM768 with a public part, `ext_kid` =
  CURVE25519 with the ECDH flag (ECDH_RAW keys qualify; ED25519 and
  HPKE-mode X25519 → 400); both may be public-only for encaps; decaps needs
  both private, no HPKE flag. ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖
  `\.//^\`), ct = ct_M ‖ ct_X = 1120 B, the X-Wing public key pk_M ‖ pk_X =
  1216 B assembled by the host (OAS 7176-7188). One token whose scopes contain
  exactly `keymgmt:use:<kid>` and `keymgmt:use:<ext_kid>`, role M refused (OAS
  7197-7199); check order OAS 7201-7205. Decaps: ct exactly 1120 B else 400;
  406 = decapsulation / X25519 (low-order ct_X) / combiner failure; implicit
  rejection for ct_M (OAS 7256-7331).

*Public API (D14, D23)* — `include/ehem/crypto.h`:
- `EHEM_API ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid, const
  char *mode, const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx,
  size_t sig_ctx_len, ehem_mldsa_signature **out);`
- `EHEM_API ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid, const
  char *mode, const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx,
  size_t sig_ctx_len, const uint8_t *sig, size_t sig_len);`
- `#define EHEM_MLDSA_MODE_PURE "ML-DSA"`, `EHEM_MLDSA_MODE_HASH_SHA256
  "HashML-DSA-SHA256"`, `EHEM_MLDSA_MODE_HASH_SHA384`,
  `EHEM_MLDSA_MODE_HASH_SHA512`, `EHEM_MLDSA_MODE_MU "ML-DSA-mu"`.
- `EHEM_API ehem_rc ehem_xwing_encaps(ehem_ctx *ctx, const char *kid, const
  char *ext_kid, ehem_mlkem_encaps_result **out);` and `EHEM_API ehem_rc
  ehem_xwing_decaps(ehem_ctx *ctx, const char *kid, const char *ext_kid, const
  uint8_t *ct, size_t ct_len, ehem_mlkem_secret **out);` — results freed (and
  ss zeroized) by the existing `ehem_mlkem_encaps_result_free` /
  `ehem_mlkem_secret_free`; `#define EHEM_XWING_CT_LEN 1120` and
  `EHEM_XWING_PUBKEY_LEN 1216` (names as REQ-OPS-014 fixes them).
- `EHEM_PQC_ALG_SIZE` (16) keeps its value (fits "X-Wing"); its comment loses
  the "may be EMPTY … uninitialized buffer" text (:447-451) and says the
  field is reliable on 1.3.x and also holds "X-Wing" (REQ-OPS-007).

*Code* — `src/proto_crypto.c`:
- ML-KEM (:1270-1478): `ehem_mlkem_decaps` refuses a ct_len other than 768 /
  1088 / 1568 (ARG, no I/O; today 1..1568, :1416-1421); the tolerant `alg`
  copy stays (`copy_alg` :1275-1283, study DQ13); statuses through the device
  table.
- ML-DSA (:1480-1693): `mldsa_build` appends `"mode"` last when non-NULL; ARG
  with no I/O for an empty mode string, and for the known literals: the Hash
  modes with msg_len ≠ 32 / 48 / 64, mu with msg_len ≠ 64 or with a sig_ctx;
  pure keeps 1..2048; unknown strings are sent verbatim (the device's 400 is
  the authority, as with `ehem_sign`'s alg). A body over 7300 B is refused by
  STEP-M14-030's generic pre-check; this step adds the ML-DSA hint to that
  detail for verify ("use HashML-DSA or ML-DSA-mu for long messages") and pins
  the boundary in a unit test with the final body builder.
- X-Wing (new, next to ML-KEM): kid and ext_kid exactly 32 hex and not equal
  ignoring case (the device refuses duplicate scopes, OAS 266) → ARG; the
  request declares the scope set `keymgmt:use:<kid> keymgmt:use:<ext_kid>`
  (kid first, each spelled as sent — the device compares case-sensitively)
  through STEP-M14-160's set request path; encaps body `{kid, ext_kid}`, `ss`
  via `decode_ss` (:1286-1303), `ct` must decode to exactly 1120 B (else
  PROTOCOL); decaps ct_len must be 1120 (else ARG), body `{kid, ext_kid, ct}`;
  alg copied tolerantly. ss is a secret response (REQ-API-014; STEP-M14-190's
  path and its `test_secret_wire` cases if done, else its retrofit list).
- Tags: `implements: REQ-OPS-007` (ML-KEM), `REQ-OPS-008` (ML-DSA),
  `REQ-OPS-014` (X-Wing); crypto.h header list gains REQ-OPS-014.

*Header* — crypto.h :442-544 rewritten: ML-KEM statuses (the "406 = not
ML-KEM / not found / crypto failure" text :476-478 and :489-494 goes),
implicit rejection, encaps to imported / HPKE-mode keys, decaps alg reliable;
ML-DSA: the modes (msg = digest / mu), hedged signatures, the sign table, the
verify result (040's text kept), imported-key verify, the seed-load 404 and
the 409 lock and the timeout advice (`total_timeout_ms` ≥ 65 s under
concurrent ML-DSA use, REQ-OPS-008 — a 30 s seed-load wait can precede the
30 s signing lock; no automatic extension), the per-set message limits;
X-Wing: key requirements, the scope
set (one login — one push in mobile mode — for the pair; `ehem_auth_prefetch`
can seed it), the host-assembled 1216-byte public key (a helper is BACKLOG
item 13).

*Test support (crypto_ref)* — `crypto_ref.h`, `crypto_ref_openssl.c`,
`crypto_ref_wolfssl.c`: SHA3-256 and SHAKE256 (both backends where present),
X25519 keygen / DH (both), ML-KEM-512 / 768 / 1024 keygen / encaps / decaps
and ML-DSA-44 / 65 / 87 keygen / sign (pure, with ctx) / verify — OpenSSL ≥
3.5 only; wolfSSL and OpenSSL 3.0 return `CRYPTO_REF_UNSUPPORTED` and the live
leg skips that part. A backend-free X-Wing combiner helper (SHA3-256 over the
OAS 7183-7186 input) that STEP-M14-230's `hpke_ref.c` reuses. The dev host's
system OpenSSL is 3.0.13 (no ML-KEM / ML-DSA): the external checks run in a
scratch build against the repository's `deps-openssl` prefix (OpenSSL 3.5.9;
`-DCMAKE_PREFIX_PATH=$PWD/deps-openssl -DEHEM_CRYPTO_BACKEND=openssl
-DEHEM_DEPS_LINK=static`), and later on CI's OpenSSL legs (Ubuntu 26.04's
libssl-dev — 3.5.x inferred, not verified).

*Unit tests* — `tests/unit/test_pqc.c` (`verifies: REQ-OPS-007,
REQ-OPS-008`): `test_mldsa_sign_and_verify_bodies` (:180-) — `"mode"` only
when given (NULL mode bodies byte-identical to rev 2; a 32-byte digest with
HashML-DSA-SHA256 ends in `"mode":"HashML-DSA-SHA256"`); ARG with zero
transport calls for HashML-DSA-SHA256 with msg 31 / 33, -SHA384 with 47,
-SHA512 with 63, mu with msg 63 / 65, mu + a 1-byte ctx, an empty mode; mu
with 64 bytes and no ctx sent; an unknown `"ML-DSA-X"` with a 100-byte msg
sent verbatim; the rev-2 guards still hold; sign 400 / 403 / 404 / 406 / 409 /
500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE and verify
400 / 403 / 404 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / STATE /
DEVICE, each with http_status; the 7300 B boundary (a 4627-byte sig with a
1000-byte msg → ARG with no request and no token request; with a 790-byte
msg → sent; one byte over / under the exact limit pinned too); ML-KEM:
decaps ct_len 0, 767, 1087, 1569 and NULL ct → ARG (http_status 0, zero
transport calls), 768 / 1088 / 1568 sent (the round trip's 4-byte ct becomes
1088 B); encaps and decaps 400 / 403 / 404 / 406 / 409 / 500 → ARG /
SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE (`test_pqc_device_errors`
:342- updated).
`test_mldsa_verify_out_of_range_status` (:249) is gone with STEP-M14-040. New
`tests/unit/test_xwing.c` (`verifies: REQ-OPS-014`): encaps body exactly
`{"kid":…,"ext_kid":…}`, decaps `{kid, ext_kid, ct}` (KIDs in the caller's
case); a 32-byte ss + 1120-byte ct reply fills `*out`, `alg` "X-Wing"; the
captured auth/token request's eJWT `scope` claim is the two-value array; the
set entry then serves `ehem_xwing_decaps` on the pair, `ehem_mlkem_encaps(kid)`
and `ehem_key_get(ext_kid)` with no further acquisition; a context holding
only a single-value `keymgmt:use:<kid>` entry acquires the pair once; a 401
drops the pair's entry and the single re-acquisition requests the two-value
set; NULL ctx / kid / ext_kid / out / ct, kid == ext_kid (also in differing
case) and malformed ids → ARG, http_status 0, no transport call and no token
request; decaps ct 0 / 1119 / 1121 → ARG; an encaps reply ct of 1119 / 1121 B,
an ss of 31 / 33 B, a missing ss / ct or bad base64 → PROTOCOL, `*out` NULL;
400 / 403 / 404 / 406 / 409 / 500 mapping for both calls.
`tests/unit/test_mobile.c` (`verifies: REQ-OPS-014`): `ehem_xwing_encaps`
after `ehem_login_mobile` runs exactly one confirmation whose `ext/request`
`scope` is the two-value JSON array.

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_pqc_live.c` (`verifies: REQ-OPS-007, REQ-OPS-008`):
- `test_mlkem_roundtrips_and_alg_probe` (:90-): the truncated-ct probe
  (:114-118) → client ARG; a 768-byte ct to an MLKEM768 key → ARG with
  http_status 400; decaps `alg == "MLKEM768"` asserted (the probe :107-110
  becomes an assertion); MLKEM512 (768-byte ct) and MLKEM1024 (1568-byte ct)
  round trips; a 1087-byte ct → ARG with http_status 0 (local); a tampered
  right-sized ct → 200 and a different ss; an HPKE-mode MLKEM768 key: decaps
  → ARG / 400, encaps → OK; encaps on an MLDSA44 key → ARG / 400; an unknown
  kid → NOT_FOUND / 404.
- `test_mldsa_roundtrips_ctx_and_status_probe` (:139-): HashML-DSA-SHA256
  over `ref_sha256(MSG)` sign → verify in the same mode OK, verified as pure →
  VERIFY_FAILED; mu (SHAKE256 is in both backends — the deps wolfSSL defines
  `WOLFSSL_SHAKE256`): mu from the `ehem_key_get` pubkey, ctx and MSG → sign
  in mu mode → pure verify of MSG with that ctx OK, and a verify in mu mode
  with the same mu OK; sign with an ML-KEM kid → ARG / 400; sign and verify
  with an unknown kid → NOT_FOUND / 404; ML-DSA-87 with a 798-byte msg (pure,
  no ctx) → sign and verify OK, the same verify with a 2048-byte msg → ARG,
  http_status 0, no request.
- OpenSSL ≥ 3.5 builds: an ML-DSA-65 key pair from crypto_ref, the public key
  imported (EHEMTEST label, type MLDSA65), a local pure signature with ctx
  verified on the device → OK, a tampered copy → VERIFY_FAILED; ML-KEM-768
  from crypto_ref imported → device encaps → local decaps equal; local encaps
  to the device key's pubkey → device decaps equal.
New `tests/integration/test_xwing_live.c` (internal link for crypto_ref and
the acquisition count; `verifies: REQ-OPS-014`): an EHEMTEST MLKEM768 +
CURVE25519 (mode ECDH) pair — encaps (`alg` "X-Wing", 32-byte ss, 1120-byte
ct) → decaps equal ss with one login for the set; ED25519 ext_kid, HPKE-mode
CURVE25519 ext_kid and an MLKEM512 kid → ARG / 400; an HPKE-mode MLKEM768
kid → encaps OK, decaps ARG / 400; an unknown ext_kid → NOT_FOUND / 404;
tampered ct_M → 200 with a different ss; an all-zero ct_X → DEVICE / 406;
decaps with an imported (public-only) MLKEM768 kid → ARG / 400; OpenSSL ≥ 3.5:
device encaps to imported pk_M + pk_X whose secrets the test holds → local
X-Wing decaps equal, and local encaps to the device pair's public keys →
device decaps equal.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_xwing_encaps`,
`ehem_xwing_decaps`, `EHEM_XWING_CT_LEN`, `EHEM_XWING_PUBKEY_LEN`,
`EHEM_MLDSA_MODE_PURE`, `EHEM_MLDSA_MODE_HASH_SHA256`,
`EHEM_MLDSA_MODE_HASH_SHA384`, `EHEM_MLDSA_MODE_HASH_SHA512`,
`EHEM_MLDSA_MODE_MU`; the ML-KEM / ML-DSA rows corrected. "Migrating from
1.x": `ehem_mldsa_sign` / `ehem_mldsa_verify` gain `mode` (insert NULL for
pure — same symbol names, so the name-only export gate cannot see this break);
ML-KEM decaps length mismatch 406 → 400 ARG, alg reliable; ML-DSA 409 →
STATE. KNOWN-ISSUES' "PQC endpoint response bugs (fw v1.2.2)" closes in
STEP-M14-270.

*Exports* — append `ehem_xwing_encaps` and `ehem_xwing_decaps` to
`exports_baseline_2.0.txt`.

*Difference log* — X-Wing on `v1.3.1-sim` (both routes, the scope array
accepted, the statuses) and the ML-DSA modes; the 7300 B limit / 413 probed
with a raw HTTP client (a scratch program, not through the SDK); the
HPKE-flag decaps 400; anything the external OpenSSL checks disagree with.

*Cross-repo* — encedo-pkcs11 `src/hem.c:1406` and `:1480` call
`ehem_mldsa_sign` / `ehem_mldsa_verify` (a NULL mode inserted; it gains
`CKM_HASH_ML_DSA`); encedo-hem-tool names them in help text only
(`c/src/keytypes.c:72`). Record for both pin bumps.

*Size:* L.

**Definition of done**
- [x] ML-KEM: decaps ct length guard, the 1.3.1 status table and docs;
      `test_pqc.c` ML-KEM cases green (`verifies: REQ-OPS-007`).
      — 2026-11-27: test_pqc.c ML-KEM functions green (evidence.tests 1);
      crypto.h ML-KEM docs rewritten.
- [x] ML-DSA: `mode` in both signatures, the five macros, the per-mode guards
      with zero transport calls, the sign table and verify 409 → STATE, the
      7300 B boundary; `test_pqc.c` ML-DSA cases green (`verifies:
      REQ-OPS-008`).
      — 2026-11-27: test_pqc.c test_mldsa_mode_bodies / _mode_guards /
      _verify_body_limit / the two status tables green (evidence.tests 1).
- [x] X-Wing: `ehem_xwing_encaps` / `ehem_xwing_decaps` over the two-value
      scope set; `test_xwing.c` green incl. the array scope claim, one login
      for both calls, the single-value miss and the 401 set re-acquisition;
      the `test_mobile.c` one-confirmation case (`verifies: REQ-OPS-014`).
      — 2026-11-27: test_xwing.c 6/6, test_mobile.c 7/7 (evidence.tests 2).
- [x] crypto_ref: SHA3-256 / SHAKE256 / X25519 on both backends, ML-KEM and
      ML-DSA on OpenSSL ≥ 3.5 with `CRYPTO_REF_UNSUPPORTED` elsewhere; the
      X-Wing
      combiner helper; tests_backend_free gate green.
      — 2026-11-27: KATs on wolfSSL 5.6.6 / OpenSSL 3.0.13 / 3.5.9,
      tests/support/xwing_ref.c; the gate green on every leg (evidence.tests
      4, 5).
- [x] crypto.h PQC section rewritten; `implements: REQ-OPS-007 / 008 / 014`
      tags; `exports_baseline_2.0.txt` gains the two X-Wing names.
      — 2026-11-27: export_symbols green with the two names.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_crypto.c`.
      — 2026-11-27: 41/41 on each of the five legs, the seven gates, 0
      warnings; MinGW clean (evidence.tests 5); re-run after the review
      fixes with the same result (evidence.tests 7).
- [x] `./dev test it --virtual` (serialised), both default backends:
      `test_pqc_live` and `test_xwing_live` green (device round trips,
      HashML-DSA, the status cases); the external checks green in one build
      against `deps-openssl` (OpenSSL 3.5.9) on the virtual HEM — the skips on
      the other builds printed, not silent.
      — 2026-11-27: gcc / wolfSSL (in the full `./dev test it --virtual`
      run and alone) and the system-OpenSSL build (each binary alone under
      the lock, the --openssl build of `./dev ci --openssl`): both green;
      the OpenSSL 3.5.9 scratch build: both green with the external checks;
      the skips printed on the other two (evidence.tests 6); after the
      review fixes test_xwing_live (gcc and ASan builds) and test_pqc_live
      (gcc) green again (evidence.tests 7).
- [x] API-GUIDE rows for every new symbol; the ML-KEM / ML-DSA rows and the
      "Migrating from 1.x" rows written.
      — 2026-11-27: docs_coverage green; three Migrating rows.
- [x] REQ-OPS-007 / REQ-OPS-008 / REQ-OPS-014 criteria ticked with evidence
      (the STEP-M14-270 docs-sweep / COVERAGE criteria and the "Physical
      validation (STEP-M14-310)" criteria stay open for those steps);
      difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done (2026-11-27) —
      REQ-OPS-007 8 of 10 ticked (open: KNOWN-ISSUES entry 1, STEP-M14-270;
      physical, STEP-M14-310), REQ-OPS-008 14 of 16 (open: KNOWN-ISSUES
      entry 2, STEP-M14-270; physical), REQ-OPS-014 13 of 15 (open:
      COVERAGE, STEP-M14-270; physical); four difference-log rows and a run
      section; TRACE regeneration is the lead's (not run here).
- [x] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
      — Not ticked (2026-11-27): STEP-M14-190 is not done, so the two
      X-Wing bindings (the secret-bearing ones — their replies carry `ss`)
      use the plain path and are on 190's explicit "Retrofit list"
      (workplan/todo/STEP-M14-190-transport-hygiene.md, Notes, Mechanism /
      Bindings) with their test_secret_wire cases; tests/unit/test_secret_wire.c
      does not exist yet, so no case could be added. The REQ-API-014
      criteria stay unticked (lead note).
      *(2026-11-27, at the done commit: STEP-M14-190 is not done, so the box's
      alternative holds — ehem_xwing_encaps / ehem_xwing_decaps are on 190's
      retrofit list in its step file, and 190 adds their test_secret_wire
      cases; REQ-API-014 stays approved until 190 is done.)*
