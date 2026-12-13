---
id: STEP-M14-040
title: "Verify calls read verified — ehem_verify, ehem_hmac_verify and ehem_mldsa_verify return EHEM_OK only for verified:true, EHEM_ERR_VERIFY_FAILED for verified:false, EHEM_ERR_PROTOCOL for anything else (fail closed)"
milestone: M14
implements: ["REQ-OPS-003", "REQ-OPS-005", "REQ-OPS-008"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["6ad4618", "39a9225"]   # start; the implementation (the three verify calls read the strict 'verified' field, cherry-picked from m14/040); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), exdsa verify (`verifies: REQ-OPS-003`): tests/unit/test_verify.c 8/8 — test_verify_body_and_ok (`verified: true` → OK, http_status 0, body byte-exact), test_verify_with_sig_ctx_verified_true (replaces test_verify_with_sig_ctx_and_body_200 and its acceptance of `{ok: 1}`; body with ctx byte-exact, an extra member ignored), new test_verify_false_is_verify_failed (`verified: false` → VERIFY_FAILED, http_status 200, message exactly `/api/crypto/exdsa/verify: signature not valid`), new test_verify_no_boolean_is_protocol ({}, `{ok: 1}`, a string `true`, 1, null, an array, an object, `Verified` → PROTOCOL / 200 `response has no boolean 'verified'`; an empty 200 → PROTOCOL / 200 `empty response body`; a non-JSON body, a bare `true` and an array body → PROTOCOL / 0; one verify request each), new after review test_verify_one_json_document (`{verified: true}garbage`, two documents, a trailing comma → PROTOCOL / 0 `malformed JSON response`; a duplicated `verified` — true/false, false/true, true/true → PROTOCOL / 200 `response has more than one 'verified'`; leading / trailing JSON whitespace → OK and VERIFY_FAILED as without it), test_verify_shares_sign_token (verify reply `verified: true`; 4 requests, one token), test_verify_arg_guards (unchanged, 0 requests), test_verify_device_errors (400 / 403 / 404 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / STATE / DEVICE, each status in http_status; the 406 = invalid case dropped)."
    - "2026-11-27, unit, hmac (`verifies: REQ-OPS-005`): tests/unit/test_hmac.c 8/8 — test_hmac_verify_ok_and_token_share (verify reply `verified: true`; 4 requests), new test_hmac_after_sign_no_second_token (sign → hash → verify on one kid: 5 requests, one token), new test_hmac_verify_false_is_verify_failed (mode 0 and the pubkey-derived flow: VERIFY_FAILED, 200, `/api/crypto/hmac/verify: MAC does not match`; derived `true` → OK with a clear last error), new test_hmac_verify_no_boolean_is_protocol ({}, a string `true`, 1, null, a hash-shaped `{mac: …}` → PROTOCOL / 200; an empty 200 in both flows and a non-JSON body → PROTOCOL; after review: trailing data (mode 0) and a second document (derived) → PROTOCOL / 0, a duplicated `verified` in either order → PROTOCOL / 200, a trailing newline → OK), test_hmac_arg_guards (on BOTH calls: NULL ctx / kid / msg, bad kid, msg_len 0 and 2049, ext_kid or pubkey without alg, empty alg, both peers, a 68-byte pubkey, a NULL pubkey with a length, a non-hex ext_kid; hash: NULL out; verify: NULL / 0 / 65-byte mac — 0 requests; the verify NULL ctx / kid / msg, 2049-byte msg and both calls' pubkey / ext_kid format cases added after review), test_hmac_device_errors (hash 403 / 400 / 409 / 406 / 500 → SCOPE_DENIED / ARG / STATE / DEVICE / DEVICE — 406 not remapped; verify 403 / 400 / 404 / 409 / 500 → SCOPE_DENIED / ARG / NOT_FOUND / STATE / DEVICE)."
    - "2026-11-27, unit, ML-DSA (`verifies: REQ-OPS-008`): tests/unit/test_pqc.c 8/8 — test_mldsa_sign_and_verify_bodies (verify reply `verified: true` instead of an empty body), new test_mldsa_verify_result_field (true → OK / 0; false → VERIFY_FAILED / 200 with `/api/crypto/pqc/mldsa/verify: signature not valid (or not the key's signature size, or the device could not run the check)`; {}, a string `true`, 1, null, a sign-shaped `{alg: …}` → PROTOCOL / 200; empty 200 → PROTOCOL / 200; `<html>` → PROTOCOL / 0; after review: trailing data and a second document → PROTOCOL / 0, a duplicated `verified` in either order → PROTOCOL / 200, a trailing CRLF → OK), new test_mldsa_verify_device_statuses (400 / 403 / 404 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / STATE / DEVICE; 100 → the table's PROTOCOL / 100 — the raw-status branch is gone), new test_mldsa_sign_device_statuses (400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE); test_mldsa_verify_out_of_range_status removed. tests/unit/test_status_map.c test_mldsa87_verify_refused_before_login: its 798-B leg now feeds `verified: true` (an empty 200 is PROTOCOL now) — 9/9."
    - "2026-11-27, mutation check: the new unit objects linked against the pre-change src/proto_crypto.c (git HEAD copy, scratchpad step-m14-040/oldlib): test_verify fails test_verify_false_is_verify_failed and test_verify_no_boolean_is_protocol (`reply {verified: false}: rc=EHEM_OK, wanted EHEM_ERR_VERIFY_FAILED`; `reply {}: rc=EHEM_OK, wanted EHEM_ERR_PROTOCOL`), test_hmac fails its two result-field cases the same way, test_pqc fails test_mldsa_verify_result_field (`rc=EHEM_OK`) and test_mldsa_verify_device_statuses (`status 100: rc=EHEM_ERR_DEVICE, wanted EHEM_ERR_PROTOCOL`); test_status_map passes on both (the pre-check is unchanged). All pass on the new binding."
    - "2026-11-27, verification matrix on the pre-review tree (superseded by the review-fix entry below): `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40; on every leg export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; 0 warning lines in any log (scratchpad step-m14-040/final/ci.log, ci_openssl.log, asan.log, matrix.rc). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_crypto.c, include/ehem/crypto.h on its own, tests/unit/test_verify.c, test_hmac.c, test_pqc.c, test_status_map.c and tests/integration/test_verify_live.c, test_hmac_live.c, test_pqc_live.c (cmocka.h from step010/mingw-inc; step-m14-040/mingw.log)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, each binary alone under the hem.lock, 05:37-05:40Z; scratchpad step-m14-040/live/verify.log, hmac.log, pqc.log): test_verify_live 1/1 — Ed25519 own signature EHEM_OK (http 0); one flipped bit, a truncated message and a 63-byte signature each EHEM_ERR_VERIFY_FAILED http 200 `signature not valid`; the intact signature EHEM_OK again; the key deleted, then its kid → EHEM_ERR_NOT_FOUND http 404. test_hmac_live 4/4 — SHA2-256 own MAC EHEM_OK, one flipped bit EHEM_ERR_VERIFY_FAILED http 200 `MAC does not match`, own MAC with alg SHA2-256 EHEM_OK; SHA3-384 48 B round trip; new test_direct_mode0_refusals: verify on an AES256 key NOT_FOUND 404, hash on it DEVICE 406, verify on an ED25519 key NOT_FOUND 404 (the OAS says false — the difference-log row; the test accepts either, never OK), hash with a just-deleted kid DEVICE 406, verify with it NOT_FOUND 404; derived probe byte-equal to the local raw-secret HMAC, derived verify EHEM_OK, one flipped bit EHEM_ERR_VERIFY_FAILED http 200. test_pqc_live 3/3 — ML-KEM truncated ct → EHEM_ERR_ARG http 400 (pin moved from DEVICE / 406), decaps alg `MLKEM768`; MLDSA65 3309 B own signature EHEM_OK, one flipped bit, another ctx and no ctx each EHEM_ERR_VERIFY_FAILED http 200 with the REQ detail, ctx round trip EHEM_OK; MLDSA44 2420 B EHEM_OK, that signature against the MLDSA65 key EHEM_ERR_VERIFY_FAILED http 200; the ML-DSA-87 2048-B verify refused locally (ARG, http 0, 8965 B). No disruptive test was run (the DoD asks for none)."
    - "2026-11-27, full integration run: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the hem.lock (280.8 s, 05:41-05:46Z; scratchpad step-m14-040/live/it_full.log): 11 pass / 10 fail — test_verify_live, test_hmac_live and test_pqc_live pass for the first time on 1.3.x; every binary that passed in the STEP-M14-030 run (system, checkin, keymgmt, keymgmt_mutate, keymgmt_search, notify_session, derive, auth) passes; the ten failing binaries fail at exactly the file:line set of the STEP-M14-030 run (compared by grep of both logs); recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-040 …)'."
    - "2026-11-27, review fix (scratchpad step-m14-040/fix/): verify_result now parses strictly — `ehem_proto_request_raw` + the new internal `ehem_json_parse_strict` (exactly one JSON value, only JSON whitespace after it; ehem_json_parse ignored trailing bytes) and the new internal `ehem_json_key_count` (a duplicated `verified` → PROTOCOL / 200, since the getter reads the first member). Unit: tests/unit/test_json.c 5/5 (new test_parse_strict — trailing data, a second document, `} x`, a trailing comma, empty / blank input refused; whitespace around a value, `len` bounding the document accepted; the tolerant parse unchanged — and test_key_count); test_verify 8/8, test_hmac 8/8, test_pqc 8/8, test_status_map 9/9. Mutation checks on a scratch copy (fix/mut): with the pre-fix request_json helper the new cases fail in all three files (`reply {verified:true}garbage: rc=EHEM_OK, wanted EHEM_ERR_PROTOCOL`), and with only the duplicate guard removed they fail again (`reply {verified:true,verified:false}: rc=EHEM_OK`). Matrix on the fixed tree: `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40; the seven gates (export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer) Passed on every leg; 0 warning lines (fix/ci.log, ci_openssl.log, asan.log, matrix.rc). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/json.c, src/proto_crypto.c, src/json.h and include/ehem/crypto.h on their own, tests/unit/test_json.c, test_verify.c, test_hmac.c, test_pqc.c (fix/mingw.log). The API-GUIDE sign / verify sample (fixed, pre-existing: argument order and `sig->len`) compiles with gcc, clang and MinGW at -Wall -Wextra -Wpedantic -Werror (fix/guide_example.c); the HEAD version fails (`'ehem_signature' has no member named 'len'`, fix/guide_example_head.c). Live re-run on the virtual HEM (`v1.3.1-sim`, each binary alone under the hem.lock, 06:15-06:17Z; fix/live/): test_verify_live 1/1, test_hmac_live 4/4, test_pqc_live 3/3, every outcome as in the live entry above (the ED25519 mode-0 leg again NOT_FOUND 404) — the virtual HEM's verify replies pass the strict parse. No other binary calls the three verify bindings or the new helpers, so the full integration run above stands."
  notes: "Code (src/proto_crypto.c): one shared static helper verify_result(ctx, path, scope, body, detail) — POST through ehem_proto_request_raw and a STRICT parse (review fix; the Notes' ehem_proto_request_json tolerated `{verified:true}garbage` and two documents, and the getter read the first of duplicate `verified` members, so those came back EHEM_OK): the body must be exactly one JSON object (internal ehem_json_parse_strict, src/json.c — only JSON whitespace may follow; else PROTOCOL / 0 `malformed JSON response` or `response is not a JSON object`, the shared path's texts), `verified` must occur once (internal ehem_json_key_count; else PROTOCOL / 200 `response has more than one 'verified'`), and is read with the strict ehem_json_get_bool; true → EHEM_OK; false → ehem_ctx_fail(EHEM_ERR_VERIFY_FAILED, 200, `<path>: <detail>`); missing / null / non-boolean → EHEM_ERR_PROTOCOL / 200 `<path>: response has no boolean 'verified'` with the reply kept as device_payload (now the bytes as received); an empty 200 is the shared path's PROTOCOL / 200; non-2xx come from the device table unchanged. Residual (not fixable without a proto_common API change): ehem_proto_request_raw hands back a NUL-terminated body without its length, so bytes after an embedded NUL are not seen by the strict parse. ehem_verify, ehem_hmac_verify and ehem_mldsa_verify call it (details: `signature not valid`, `MAC does not match`, the ML-DSA text of REQ-OPS-008); the three ehem_proto_request_raw calls, both empty-200 detours, the `tolerate a body anyway` branches and the ML-DSA fw-1.2.2 raw-status branch are deleted; `implements: REQ-OPS-003` / `REQ-OPS-005` / `REQ-OPS-008` comments at the three functions and at the helper; the derived-flow alg guard in hmac_build kept (comment updated: without it a verify would read as `verified: false`). Strings ASCII. Header (include/ehem/crypto.h): ehem_verify (the three outcomes, the 400 / 403 / 404 / 409 statuses, no `empty-body 200` / `406` text), ehem_hmac (mode-0 alg validated then ignored, SHA1 / AES refused, raw-ECDH key on fw 1.3.1, statuses, every hash failure incl. not found = 406 not remapped), ehem_hmac_verify (outcomes; a mode-0 asymmetric kid and every derived key / ECDH failure are false; the mode-0 404), ehem_mldsa_verify (outcomes with the detail, the verify statuses incl. the lock 409, the FIRMWARE QUIRK paragraph gone, the 7300-B note kept). Left by design: the ECDSA input / DER / EHEM_VERIFY_SIG_MAX texts (STEP-M14-050), the ML-DSA mode parameter, modes, imported-key verify, sign statuses and per-set maxima (STEP-M14-220). Docs (docs/API-GUIDE.md): the ehem_mldsa_verify raw-status remap row and ehem_verify / ehem_hmac_verify in the empty-200 row removed from 'Binding remaps that stay', a paragraph on the verify calls added; module rows for ehem_verify, ehem_hmac / ehem_hmac_verify, ehem_mldsa_verify; one 'Migrating from 1.x' row (verify result: 1.x empty 200 = OK, 406 / raw status = DEVICE, and on 1.3.x every 200 = OK; 2.0 true / false / other; what to do — after review the status clause is split per call: ehem_verify / ehem_mldsa_verify 404 → NOT_FOUND, 400 → ARG; ehem_hmac_verify mode 0 404 → NOT_FOUND for an unknown kid or an AES / SHA1 key and `false` for an asymmetric key, modes 1 / 2 `false` for every key / ECDH failure incl. an unknown kid / ext_kid); after review also the quick-start 'Signing … verifying' sample fixed (pre-existing since 1.x: msg / alg and sig / sig_ctx argument order, `sig->len` for `sig_len`; it now shows EHEM_OK / EHEM_ERR_VERIFY_FAILED / other as three outcomes) and the verify paragraph and the three header PROTOCOL bullets name a repeated `verified` and trailing data. No new public symbol (exports_baseline_2.0.txt and docs_coverage unchanged; the two new json.c helpers are internal, not exported). Tests: the live files' headers and `verifies:` text rewritten; test_hmac_live and test_pqc_live print each outcome. test_status_map.c (STEP-M14-030's file) changed by one fixture line only. Difference log: 4 rows (the verify result on the three endpoints; the ML-DSA wrong-size `false`; the exdsa / hmac key-lookup statuses; the hmac/verify mode-0 asymmetric-key difference) and a run section. FOR THE LEAD — the one difference: hmac/verify mode 0 on an ED25519 key is 404 on the virtual HEM, `verified: false` per OAS 5491-5494 / 11803-11806 and the 1.3.1 source (CRYPTO_HashVerify keeps ret 1 for an asymmetric key, Firmware/src/crypto.c:1416-1419; the handler sends verify_reply(false) for anything but -1 / -30 / MEMORY_E, api_crypto.c:632-644). No SDK code depends on it; the header and REQ-OPS-005 keep the OAS / source text, and test_direct_mode0_refusals accepts VERIFY_FAILED / 200 or NOT_FOUND / 404 (never OK, outcome printed) so the binary is green on both — REQ-OPS-005's mode-0 criterion stays open for STEP-M14-310 (and the SHA1 leg for STEP-M14-100). If the lead prefers a strict OAS assert, the binary fails on the virtual HEM until the sim changes. This deviates from the Notes ('against an Ed25519 key → VERIFY_FAILED'), so DoD box 4 stays unticked until the lead records a decision: (a) an L-decision accepting the either-outcome assert until STEP-M14-310 settles the physical behaviour (then box 4 can be ticked as worded), or (b) a strict VERIFY_FAILED / 200 assert, with test_hmac_live red on the virtual HEM (box 4 then not met there). Unknown kids: the live tests use a kid deleted in the same test (no fixed absent kid, REQ-TEST-009). Not in this step: REQ-OPS-003's ECDSA (P-256 raw, 63 / 72 B → 400) and prehash live legs and the raw-r‖s header half (STEP-M14-050); REQ-OPS-005's SHA1 leg (STEP-M14-100); REQ-OPS-008's mode / unit-mode / NET-007 boundary / MLDSA87 / MLKEM-kid / unknown-kid / cross-check / modes-in-the-log criteria and the header half (STEP-M14-220), KNOWN-ISSUES (STEP-M14-270); the physical legs (STEP-M14-310). Cross-repo record: encedo-pkcs11 (src/hem.c:1495-1503 at 551b8b4) maps EHEM_OK → CKR_OK and EHEM_ERR_DEVICE → CKR_SIGNATURE_INVALID on its verify paths; against 2.0 a rejected signature arrives as EHEM_ERR_VERIFY_FAILED and falls to map_rc's default CKR_GENERAL_ERROR (fail closed, wrong CKR) until its pin bump maps VERIFY_FAILED → CKR_SIGNATURE_INVALID; its ehem_mldsa_verify call also gains the mode argument at STEP-M14-220. Not done here (the lead's): TRACE.md regeneration, REQ status changes, commits; `scripts/trace/trace_gen.py` (summary only) could not be run in the implementation session (the permission was denied); the review fix ran it summary-only on the fixed tree (nothing written): broken anchors none, step anchors none, orphan tags none (79 distinct tagged IDs)."
reopened: []
cancelled: null
---

**Goal:** the three verify bindings fail closed on firmware 1.3.1: a 200
body `{"verified": true}` is `EHEM_OK`, `{"verified": false}` is
`EHEM_ERR_VERIFY_FAILED` with `http_status` 200, and a missing, `null` or
non-boolean field, a non-JSON or non-object body or an empty 200 is
`EHEM_ERR_PROTOCOL`; non-2xx statuses go through the STEP-M14-030 table. On
the virtual HEM a tampered Ed25519 signature, a flipped MAC bit and a
tampered or cross-context ML-DSA signature are all VERIFY_FAILED — today
they return EHEM_OK (baseline root cause 1; the fail-open bug).

**Notes:**

*Device facts* — every completed verification answers 200 with
`{"verified": true|false}` and "clients must read the field" (OAS 339;
exdsa/verify OAS 5870-5874, schema 12013-12021; hmac/verify OAS 5443-5447,
schema 11796-11806; mldsa/verify OAS 7722-7728, schema 12771-12777; firmware
`verify_reply`, `Firmware/src/api_crypto.c:169-173`). hmac/verify mode 0:
kid not found or a symmetric non-HMAC key → 404, an asymmetric key →
verified:false; modes 1 / 2: every key or ECDH failure → verified:false (OAS
5491-5494, 11803-11806). mldsa/verify: false also covers a signature whose
size does not fit the key and internal failures (OAS 7724-7728); a busy
ML-DSA lock is 409 since 1.3.1 (OAS 339, 7729-7730).

*Code* — `src/proto_crypto.c`: one shared helper (e.g.
`verify_result(ctx, path, root)`) so the three behave identically: POST via
`ehem_proto_request_json`, read `verified` with `ehem_json_get_bool` (strict:
rejects `1` and `"true"`, `src/json.c:138-148`); true → OK; false →
`ehem_ctx_fail(ctx, EHEM_ERR_VERIFY_FAILED, 200, …, "<endpoint>: <detail>")`
with the REQ texts — exdsa "signature not valid", hmac "MAC does not
match", ML-DSA "signature not valid (or not the key's signature size, or the
device could not run the check)"; otherwise PROTOCOL. `ehem_verify`
(:312-330): drop the "tolerate a body anyway" branch and the empty-200
detour. `ehem_hmac_verify` (:643-659): same; keep the derived-flow alg guard
(:485-491) — without it a missing alg would read as verified:false.
`ehem_mldsa_verify` (:1666-1691): same, and delete the fw-1.2.2 raw-status
branch (:1676-1691), so 400 → ARG, 404 → NOT_FOUND, 409 → STATE come from
the table. `implements:` tags: REQ-OPS-003 at `ehem_verify`, REQ-OPS-005 at
`ehem_hmac_verify`, REQ-OPS-008 at `ehem_mldsa_verify`.

*Headers* — `include/ehem/crypto.h` `ehem_verify` (:103-123),
`ehem_hmac_verify` (:239-252), `ehem_mldsa_verify` (:529-544) rewritten:
EHEM_OK = verified; VERIFY_FAILED = checked and invalid; PROTOCOL = no
boolean result; 400 → ARG, 404 → NOT_FOUND, 409 → STATE; the hmac mode-0
rule; the fw-1.2.2 quirk text goes. The ECDSA input format (raw r||s) is
STEP-M14-050's text; the ML-DSA mode parameter is STEP-M14-220's.

*Unit tests* — `tests/unit/test_verify.c`: `test_verify_body_and_ok` and
`test_verify_with_sig_ctx_and_body_200` (which pins acceptance of `{"ok":1}`)
replaced by `{"verified":true}` → OK; `{"verified":false}` → VERIFY_FAILED,
`http_status` 200, the detail; `{}`, `{"verified":"true"}`, `{"verified":1}`,
`{"verified":null}`, an empty 200 and a non-JSON 200 → PROTOCOL;
`test_verify_device_errors`: 400 → ARG, 403 → SCOPE_DENIED, 404 →
NOT_FOUND, 409 → STATE, the "406 = invalid" comment dropped (`verifies:
REQ-OPS-003`). `tests/unit/test_hmac.c`: `test_hmac_verify_ok_and_token_share`
pushes `{"verified":true}`; new false / missing-field / non-boolean /
empty-200 cases, verify 404 → NOT_FOUND, hash 406 → DEVICE (no remap), 400 /
403 / 409 on both (`verifies: REQ-OPS-005`). `tests/unit/test_pqc.c`:
`test_mldsa_verify_out_of_range_status` replaced by the same result set
(incl. `null` and non-JSON) plus verify 400 / 403 / 404 / 409 / 500 and sign
400 / 403 / 404 / 406 / 409 / 500 per the table;
`test_mldsa_sign_and_verify_bodies` pushes `{"verified":true}` instead of an
empty body (`verifies: REQ-OPS-008`).

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_verify_live.c` `test_sign_then_device_verify`
(:92-104): flipped bit and truncated message → VERIFY_FAILED with
`http_status` 200; add a 63-byte Ed25519 signature → VERIFY_FAILED and an
unknown-kid verify → NOT_FOUND (404) (the ECDSA legs are STEP-M14-050's).
`tests/integration/test_hmac_live.c` `test_direct_sha2_roundtrip_and_tamper`
(:102-108): flipped MAC → VERIFY_FAILED, 200; add mode-0 verifies against an
AES key → NOT_FOUND (404) and against an Ed25519 key → VERIFY_FAILED, and an
`ehem_hmac` with an unknown kid → DEVICE (406); the derived verify stays OK
(and the derived MAC still byte-matches the local HMAC over the raw ECDH
secret). The REQ-OPS-005 leg "`ehem_hmac` on a SHA1 key → DEVICE / 406"
needs type SHA1, so STEP-M14-100 adds it to this file. `tests/integration/test_pqc_live.c`
`test_mldsa_roundtrips_ctx_and_status_probe` (:158-168 bit flip, :179-182
cross-ctx) → VERIFY_FAILED with 200; add a wrong-size signature (an ML-DSA-44
signature against an ML-DSA-65 key) → VERIFY_FAILED. The ML-KEM truncated-ct
pin in the same binary (:114-118, DEVICE / 406) becomes ARG / 400 (status
reform, OAS 7147-7149) so the binary can pass; the rest of the ML-KEM 1.3.1
work is STEP-M14-220.

*Docs* — API-GUIDE crypto module rows (verify semantics); "Migrating from
1.x": the three verify calls return `EHEM_ERR_VERIFY_FAILED` for an invalid
signature / MAC (1.x: DEVICE, and EHEM_OK on fw 1.3.1). Consumers:
encedo-pkcs11 maps EHEM_OK → CKR_OK and DEVICE → CKR_SIGNATURE_INVALID
(`hem.c:1480`, `:1502`) — it maps VERIFY_FAILED → CKR_SIGNATURE_INVALID at
its pin bump (record). No new public symbol. The KNOWN-ISSUES entry "PQC
endpoint response bugs" item 2 is closed by STEP-M14-270's sweep (fixed in
1.3.1).

*Difference log* — verified:true / false on the virtual HEM for the three
endpoints; what the ML-DSA wrong-size signature returns (OAS:
verified:false); the hmac mode-0 AES-key 404.

*Size:* S.

**Definition of done**
- [x] The three verify bindings read `verified` through one helper; the
      empty-200 detours and the ML-DSA raw-status branch deleted;
      `implements:` tags at the three functions.
      — `verify_result()` in src/proto_crypto.c (after review it parses
      strictly: one JSON object, one `verified`); the three bindings make
      no request of their own — only the helper sends; tags at
      `ehem_verify`, `ehem_hmac_verify`, `ehem_mldsa_verify` and the
      helper.
- [x] Unit: true → OK, false → VERIFY_FAILED with `http_status` 200 and the
      REQ detail, `{}` / `"true"` / `1` / `null` / empty / non-JSON 200 →
      PROTOCOL, the device statuses per the table, for each of the three
      (`verifies: REQ-OPS-003`, `REQ-OPS-005`, `REQ-OPS-008`).
      — test_verify 8/8, test_hmac 8/8, test_pqc 8/8, test_json 5/5
      (evidence entries 1-3 and the review-fix entry: also trailing data
      and a duplicated `verified` → PROTOCOL); the result-field cases fail
      against the pre-change binding (entry 4), the strict-body cases
      against the pre-review helper (review-fix entry).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_crypto.c`.
      — re-run on the review-fixed tree: 40/40 on all five legs, the seven
      gates Passed, 0 warnings; MinGW clean for src/proto_crypto.c,
      src/json.c, src/json.h, crypto.h and the changed unit tests
      (review-fix entry; the pre-review run also covered the three live
      tests, unchanged since).
- [x] `./dev test it --virtual`: `test_verify_live`, `test_hmac_live` and
      `test_pqc_live` green with the new negative legs; no integration test
      green before this step fails after it.
      — Not ticked, pending a lead decision: met except one leg. 1/1, 4/4,
      3/3 alone (and again after the review fix, 06:15-06:17Z); the full
      run 11 pass / 10 fail, the failing ten at the STEP-M14-030 run's
      lines (entries 6-7). The `hmac/verify` mode-0 ED25519 leg is NOT the
      one the Notes prescribe: the Notes ask for VERIFY_FAILED, the test
      accepts VERIFY_FAILED / 200 or NOT_FOUND / 404 (never OK), because
      the virtual HEM answers 404 where OAS 5491-5494 and the 1.3.1 source
      say `false`. The lead decides (a) accept the either-outcome assert
      until STEP-M14-310 (record an L-decision, then tick) or (b) a strict
      assert that leaves test_hmac_live red on the virtual HEM — see the
      notes.
      *(2026-11-27, lead decision L16: the mode-0 hmac/verify leg on an
      Ed25519 key accepts VERIFY_FAILED/200 or NOT_FOUND/404 — never OK — on
      the virtual HEM, which answers 404 where the OAS / firmware say
      verified:false; the row is in docs/FW-1.3.1-DIFFERENCES.md and the
      strict REQ-OPS-005 criterion is carried by STEP-M14-310.)*
- [x] `include/ehem/crypto.h` verify docs rewritten; API-GUIDE rows and the
      "Migrating from 1.x" row written.
      — `ehem_verify`, `ehem_hmac`, `ehem_hmac_verify`, `ehem_mldsa_verify`
      docs; API-GUIDE 'Binding remaps that stay' + the verify paragraph,
      three module rows, the migration row (status clause split per call
      after review — the hmac mode-0 / derived-mode outcomes differ), the
      quick-start sign / verify sample fixed and compiled (review-fix
      entry); the ECDSA input text stays for STEP-M14-050, the ML-DSA
      modes for STEP-M14-220.
- [x] REQ-OPS-003 / 005 / 008 criteria this step meets ticked with evidence
      (the ECDSA and prehash legs of REQ-OPS-003 are STEP-M14-050's, the
      SHA1 leg of REQ-OPS-005 STEP-M14-100's, the ML-DSA modes / MLDSA87 /
      cross-check legs of REQ-OPS-008 STEP-M14-220's, the physical ones
      STEP-M14-310's); difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done — REQ-OPS-003
      6 of 10 ticked (open: the header half — raw r‖s / prehash / DER,
      STEP-M14-050 —, the P-256 and prehash live legs, STEP-M14-050, the
      physical one); REQ-OPS-005 7 of 9 (open: the mode-0 refusals —
      ED25519 leg differs on the virtual HEM, SHA1 leg STEP-M14-100 —, the
      physical one); REQ-OPS-008 4 of 16 ticked (this step's 3 + the
      earlier body criterion; the header criterion partly, the rest
      STEP-M14-220 / -270 / -310); 4 difference-log rows and a run
      section. TRACE regeneration is the lead's (this run was told not to
      regenerate it).
