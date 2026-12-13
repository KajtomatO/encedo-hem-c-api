---
id: STEP-M14-200
title: "ehem_random(ctx, buf, len) over GET /api/crypto/random/<n> — chunks of at most 8192 B, exact length or PROTOCOL, buf zeroized on failure, the any-token request posture (newest cached bearer, keymgmt:search on a miss, no header before any login); the IV harvest and REQ-OPS-002 retired"
milestone: M14
implements: ["REQ-OPS-010", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130"]
evidence:
  commits: ["8733955", "57e5d61", "828e297"]   # start; the implementation (ehem_random over crypto/random and the any-token posture; cherry-picked from m14/200); the lead's attended run (the uninitialised-device criterion); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport; `verifies:` REQ-OPS-010): tests/unit/test_random.c rewritten, 16/16 (14 at first, 2 added by the review fixes) — test_random_one_request (never logged in: one GET /api/crypto/random/32, body NULL, no Content-Type, no Authorization, no acquisition, buf = the reply; len 1 → …/1), test_random_chunks (8193 → …/8192 + …/1, 16384 → …/8192 twice, 8192 → one; the concatenation in order), test_random_bad_rnd (31 / 33 bytes, 32 bytes unpadded or non-canonical, rnd missing / null / numeric, `!!!!`, empty → PROTOCOL / 200 with the 'rnd' detail; a malformed body and a non-object → PROTOCOL / 0; each with device_payload NULL, a 0xA5-prefilled buf all zero, one request), test_random_second_chunk_fails (8193: a good first reply, then 2 bytes / a 500 / a transport failure → PROTOCOL / DEVICE / NETWORK, all 8193 bytes zero, 2 requests), test_random_statuses (409 → STATE, 418 → ARG, 500 → DEVICE, 400 → ARG, 404 → NOT_FOUND, http_status kept, payload NULL, buf zero), test_random_arg_guards (NULL ctx zeroes buf, NULL buf, len 0 → ARG naming crypto/random, http_status 0; a logged-in http:// context → ARG / 0 'TLS required', buf zero; zero requests, no acquisition), test_random_no_session_401 (no header; 401 → AUTH_FAILED / 401, message `/api/crypto/random/32: HTTP 401 (device is initialised: log in first (ehem_login or ehem_login_mobile))`, one request), test_random_reuses_cached_bearer (the ehem_key_get keymgmt:use:<kid> bearer sent, no acquisition; after a second key_get the newer bearer), test_random_newest_unexpired (seeded bearers without a session: the newest, then — past its exp − 60 s — the older), test_random_session_acquires_search (an empty cache: one login whose eJWT scope claim is \"keymgmt:search\", then the GET with it; the next call and both chunks of an 8193-byte call reuse it — request counts 3 / 4 / 6, 1 acquisition), test_random_401_reused_bearer (two cached keymgmt:use bearers, a 401 to the newer → ONE fresh keymgmt:search acquisition — not the older cached bearer — and one retry on a fresh connection; only the refused entry dropped: once the short-lived keymgmt:search bearer expires, rule 1 sends the older keymgmt:use bearer, not the refused newer one; a 401 to that, the re-acquisition and a second 401 → AUTH_FAILED / 401, request counts 10 / 11 / 15), test_random_401_seeded_no_session (a refused seeded bearer without a session → AUTH_FAILED / 401 with the log-in hint, no retry, the bearer dropped, the next call without a header), test_random_credentialless_session (no_credential_retention: the first login's bearer reused; after it expires AUTH_EXPIRED / 0 with no I/O and buf zero), test_random_credentialless_401 (review fix: a 401 to that session's reused bearer → AUTH_EXPIRED / 0 'no credential retained for scope 'keymgmt:search'', nothing resent — 4 requests —, the bearer dropped, buf zero), test_random_mobile_one_push (review fix: ehem_login_mobile, an empty cache → ONE confirmation whose ext/request scope is \"keymgmt:search\", one confirm_notice with that scope, then the GET with its bearer — 6 requests; the next call reuses it, no second push — 7 requests, 1 acquisition), test_random_after_logout (no header again). tests/unit/test_secret_wire.c 18/18 with test_wire_random rewritten for the endpoint (success / malformed / one byte short / 409 with the secret: no released block holds the 32-byte marker raw or base64 nor the reused bearer's signature; buf all zero on every failure). test_arg_refusal 8/8 (the two ehem_random refusals in the 2.0 form). test_auth 51/51 unchanged. Mutation check (scratchpad step-m14-200/mutate.py on a scratch copy, mut/mut.log): 19 mutants of ehem_random and the any-token code (no / partial wipe, chunk 8193, no canonical check, short rnd accepted, no EHEM_PROTO_SECRET, plain tree free, oldest / expired entry for rule 1, rule 2 scope or session check, logout keeping the session, the L5 set re-acquisition, the rule-3 hint, the bearer kept after a no-session 401, no header with a bearer, a cache hit on the retry, the bare default route, ctx NULL leaving buf) — 19 killed, the restored tree green. After the review fixes (mut/mut_fix.log: the 19 again on the synced tree, all killed; mut/mut_review.log): M21, the 401 drop skipped while a session is in effect — killed by test_random_401_reused_bearer and test_random_credentialless_401; M22, ehem_login_mobile starting no session — killed by test_random_mobile_one_push; 21 / 21 killed, the restored tree green."
    - "2026-11-27, verification matrix on the final tree (scratchpad step-m14-200/logs/: ci.log, ci_openssl.log, asan.log, matrix.rc — ci=0 ci_openssl=0 asan=0): `./dev ci` gcc 44/44 and clang 44/44, `./dev ci --openssl` gcc 44/44 and clang 44/44 (OpenSSL 3.0.13), `./dev test asan` 44/44 with no AddressSanitizer / LeakSanitizer report; export_symbols (tests/unit/exports_baseline_2.0.txt untouched — the name is unchanged), public_headers_dep_free, docs_coverage (EHEM_RANDOM_MAX_PER_REQUEST indexed), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0; step-m14-200/mingw.sh, mingw.log) for src/proto_crypto.c, src/proto_common.c, src/proto_auth.c, tests/unit/test_random.c, test_arg_refusal.c, tests/integration/test_random_live.c, test_cipher_live.c and include/ehem/crypto.h on its own (cmocka.h from step010/mingw-inc); test_secret_wire.c is Linux-only (malloc.h, --wrap) and not built on Windows. Re-run on the tree with the review fixes (logs/fix_ci.log, fix_ci_openssl.log, fix_asan.log, fix_matrix.rc — ci=0 ci_openssl=0 asan=0): gcc / clang 44/44, OpenSSL gcc / clang 44/44, ASan 44/44 with no sanitizer report, the seven gates Passed on every leg, 0 warning lines; MinGW failures=0 again for the same files (test_random.c now includes proto_ext.h)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`; every run under the hem.lock through scratchpad step-m14-200/run_virtual.sh — VIRTUAL_* mapped to EHEM_TEST_*, pace 150 ms, host redacted; logs in step-m14-200/live/): tests/integration/test_random_live 3/3 on gcc / wolfSSL 5.6.6 (16:31:35-16:31:48Z, random_live_gcc.log) and on OpenSSL 3.0.13 (16:34:51-16:35:03Z, random_live_openssl.log) — 32, 32, 8192 and 8193 bytes EHEM_OK, http_status 0, nothing written past len, the two 32-byte draws differ, key store records 2 before / 2 after; a no_credential_retention context after ehem_key_get on an EHEMTEST AES256 key: ehem_auth_prefetch(\"keymgmt:search\") → AUTH_EXPIRED / 0, ehem_random(64) → OK (the cached bearer reused), the key cleaned up; a never-logged-in context → AUTH_FAILED / 401 with the 'log in first' detail, buf zero. A probe through the SDK's request path (scratch tools/probe_random.c, 16:32:51-16:32:57Z, probe_random.log; statuses and lengths only): one keymgmt:search login served ehem_random 32 and 16384 (acquisitions 1); /8192 → 200 (10924 canonical chars, 8192 B); /8193 → 400; the bare route → 32 B; /1 → 1 B; /007 → 7 B; /0, /32x, / → 400; randomx → 404; a well-formed invalid bearer without a session → 401 → AUTH_FAILED with the log-in hint, no retry. The full suite `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL; under the lock through step-m14-200/run_it_full.sh, 16:35:34-16:46:15Z, suite_gcc.log): 24 binaries, 21 pass / 3 fail — test_random_live and the changed test_cipher_live green; the three failing binaries fail at exactly the lines of the STEP-M14-110 / -195 / -210 runs (test_wrap_live:129/153/246 — STEP-M14-070, test_logger_live:52 — STEP-M14-180, test_ecdh_live:124/161/195 — STEP-M14-170); no binary green before fails now. A read-only residue list afterwards (16:46Z, residue.log): total 2, the two system records, EHEMTEST 0, EXTAID 0 (deleted 1189, N8). No disruptive binary ran (the DoD asks for none); no wipe / init (lead decision L14): the no-token success on an uninitialised module stays open for STEP-M14-310. After the review fixes (test_random_lengths draws 1 byte first — the shortest request, /random/1): test_random_live 3/3 again under the lock on gcc / wolfSSL 5.6.6 (17:10:53-17:11:07Z, live/random_live_gcc_fix.log) and OpenSSL 3.0.13 (17:11:07-17:11:19Z, random_live_openssl_fix.log) — 1, 32, 32, 8192 and 8193 bytes EHEM_OK, http_status 0, nothing past len, records 2 / 2; the credential-less reuse and the never-logged-in 401 as before. The module answers /8193 with 400, so the 8193-byte success also shows no request asked for more than 8192; the exact two-request split is unit-only (test_random_chunks)."
  notes: "Code (D12): include/ehem/crypto.h — `EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len)` (kid removed) and `#define EHEM_RANDOM_MAX_PER_REQUEST 8192`, the doc rewritten (device DRBG output, one request per 8192 B, the exact length, the whole-buffer wipe, the any-token rule with its three cases and the 401 retry, TLS only, the statuses, the ARG list), the header's implements line REQ-OPS-002 → REQ-OPS-010. src/proto_crypto.c `ehem_random` (`implements: REQ-OPS-010`, REQ-API-014): ARG with no I/O on NULL ctx (buf zeroed) / NULL buf / len 0 (bare ARG only for ctx NULL, then clear-error, then ehem_ctx_fail — the STEP-M14-190 pattern); a loop of n = min(remaining, 8192) with GET `/api/crypto/random/<n>` (decimal via %lu, no body) through ehem_proto_request_json_flags(EHEM_PROTO_SCOPE_ANY, EHEM_PROTO_SECRET); `rnd` must be a string, strict base64 (ehem_b64_std_is_canonical: padded, canonical — the firmware's encoder) and decode to exactly n bytes, decoded straight into buf + filled with capacity n (a longer value fails at the cap); any failure → `random_fail` zeroizes buf[0..len) whole. The harvest over ehem_encrypt and its REQ-OPS-002 tag are gone; two stale comments in the cipher code reworded. The any-token posture (D11) is internal API for STEP-M14-230 / -260: src/proto_common.h `EHEM_PROTO_SCOPE_ANY` (\"*\", no valid scope value, so it never reaches the cache or the wire) with the posture documented there and at the `scope` parameter of ehem_proto_request_raw; src/proto_auth.h / .c `EHEM_AUTH_ANY_SCOPE` (\"keymgmt:search\"), `ehem_auth_any_cached(ctx, &token, &key)` (rule 1: the first unexpired entry of the newest-first cache, any set, seeded or logged in), `ehem_auth_has_session` (a new `session` flag set by ehem_login / ehem_login_mobile, gone with ehem_logout; a bearer seeded without a login is no session), `ehem_auth_any_token` (rules 1 → 2 via ehem_auth_ensure_token(\"keymgmt:search\") → 3: token NULL) and `ehem_auth_any_reacquire` (drops every entry holding the refused bearer, then acquire_set(\"keymgmt:search\") fresh with a session — never a cache hit, the accepted exception to L5 — else token NULL). src/proto_common.c request_raw: the token block takes the any-token choice and sends no Authorization header for rule 3; the 401 block: an any-token request sent without a bearer, or sent with one but without a session, ends in `fail_any_401` (AUTH_FAILED, http_status 401, status_out 401, device_payload NULL for a secret request; detail 'device is initialised: log in first (ehem_login or ehem_login_mobile)' or 'the cached bearer was refused and no session is in effect to acquire another: log in first (…)'), the latter after dropping the bearer; with a session the retry uses ehem_auth_any_reacquire, one retry on a fresh connection, a second 401 → AUTH_FAILED by the table; a 403 on an any-token request names 'any valid token' as the declared scope. Scoped requests are unchanged. Tests: tests/unit/test_random.c rewritten (14 cases, evidence.tests 1); tests/unit/test_secret_wire.c run_random for the endpoint (its CASES entry and closing lines unchanged); tests/unit/test_arg_refusal.c the two ehem_random refusals in the 2.0 form; tests/integration/test_random_live.c new (ehem_add_integration_test, public API only, `verifies: REQ-OPS-010`); tests/integration/test_cipher_live.c no longer calls ehem_random (the AES128 key it used stays for the cipher checks); the CMake comments retagged REQ-OPS-002 → REQ-OPS-010. The trace scanner's own scan (scripts/trace/trace_gen.py logic, run read-only) finds no implements / verifies tag naming REQ-OPS-002; REQ-OPS-010 is tagged in src/proto_crypto.c, proto_common.{c,h}, proto_auth.{c,h} and verified by test_random.c and test_random_live.c. Docs: docs/API-GUIDE.md 'Scopes' gains 'Any-token endpoints' (the three rules, the 401 handling); the crypto index row of ehem_random rewritten ('harvested from AES128-CBC IVs' gone), a new EHEM_RANDOM_MAX_PER_REQUEST row, the index heading '(per-KID; ehem_random keyless)'; 'Migrating from 1.x' a new `ehem_random()` row (kid removed, DRBG, chunks, exact length, whole-buffer wipe, any-token rule) and the cipher row's 'give ehem_random() an AES128 key' removed. The 'Memory and ownership' sentence on random bytes (the IV of ehem_encrypt) was left as it is: the encrypt reply stays on the secret path. docs/FW-1.3.1-DIFFERENCES.md: two rows at the top of the table (the route / n / reply; the access: no token, any token, an invalid token), the cipher row's disposition updated, a 'Run 2026-11-27 (STEP-M14-200)' section and an open probe for the uninitialised-module no-token success. Exports: none (the name is unchanged; the signature change is the migration row). Deferral (L14): the REQ-OPS-010 criterion 'Live on an uninitialised device' stays open — no wipe grant in this session; recorded in the criterion and here; the no-header path is unit-proven (test_random_one_request); the attended run is STEP-M14-310 (between the wipe and ehem_device_init) or the virtual HEM after a granted wipe. The physical criterion stays open for STEP-M14-310. TRACE.md not regenerated and no REQ status changed (the lead's). Review fixes (2026-11-27): the any-token text in src/proto_auth.h, src/proto_common.h and the docs/API-GUIDE.md 'Any-token endpoints' paragraph now states the full device rule (no token while uninitialised, any valid bearer of every role) for GET crypto/random and POST attestation without kid only, and says that hpke/seal to a pubkey always needs a token (409 while uninitialised, OAS 7390) and refuses role M (403, OAS 256-257, 616, 7384); STEP-M14-230 decides how a role-M bearer picked by rule 1 is handled. The third 401 outcome — a session without a retained credential cannot acquire the retry's bearer: EHEM_ERR_AUTH_EXPIRED, http_status 0, nothing resent — is now in crypto.h, the API-GUIDE paragraph, proto_auth.h, proto_common.h and the difference-log row. Unit: test_random_mobile_one_push and test_random_credentialless_401 added, test_random_401_reused_bearer now shows that only the refused entry leaves the cache; live: a 1-byte draw. The REQ-OPS-010 criterion texts are unchanged (the criteria of an approved REQ are change-controlled, REQUIREMENTS-MANAGEMENT §6.1); only their evidence was extended. Merge note (re-run after the review fixes; scratchpad step-m14-200/merge2/: summary.txt, *.merged, *.resolved): the worktree is based on 8733955; a three-way git merge-file of all 18 changed files (the REQ files and the new live test included) against development 8c7b47f (STEP-M14-210 merged, STEP-M14-140 started) conflicts in THREE files, each a keep-both: tests/unit/test_arg_refusal.c (1 conflict — 210 inserted its ehem_kdf / ehem_otp_* refusals directly after the two ehem_random lines this step had to change; resolved: the 2.0 ehem_random lines + 210's seven, identical to merge/test_arg_refusal.c.resolved), docs/FW-1.3.1-DIFFERENCES.md (1 — the two steps' 'Run 2026-11-27' sections appended at the same place; resolved: STEP-M14-210's section, then this step's) and requirements/REQ-API-014-secret-wire-buffers.md (2 — the two steps' evidence lines under criteria 1 and 2; resolved: 210's, then 200's). Every other file merges clean. Development's tree with the merged and resolved files builds with 0 warnings and passes ctest -L unit 47/47 (test_random 16, test_arg_refusal 8, test_secret_wire 21). No other caller of the old signature exists on development. Cross-repo (record): encedo-hem-tool c/src/random.c:98-106 creates a transient AES key for ehem_random(ctx, kid, …) — at its SDK pin bump the key handling goes and the call becomes ehem_random(ctx, buf, len) (a logged-in session, or the any-token rule's 401 'log in first' on an initialised device); its own test_random_live does not clash with the SDK's target (the tool builds the SDK with BUILD_TESTING OFF). encedo-pkcs11 src/hem.c:1560 ('the device exposes no RNG endpoint') can bind C_GenerateRandom to ehem_random (8192 B per round trip, any session token)."
reopened: []
cancelled: null
---

**Goal:** `ehem_random(ctx, buf, len)` fills `buf` with `len` bytes of the
device's DRBG output from `GET /api/crypto/random/<n>`, in requests of at
most 8192 bytes, each reply required to carry exactly `n` bytes, with the
whole buffer zeroized on any failure (D12). It authenticates with the
any-token posture of D11 — the newest unexpired cached bearer, else a
`keymgmt:search` bearer, and no Authorization header at all for a context
that never logged in — which this step adds to the shared request path for
the other any-token endpoints (`hpke/seal` to a pubkey, STEP-M14-230; `POST
attestation` without kid, STEP-M14-260). The AES-IV harvest and its `kid`
parameter are gone; REQ-OPS-002 is superseded by REQ-OPS-010.

**Notes:**

*Device facts* — `GET /api/crypto/random` (32 bytes) and
`/api/crypto/random/{n}` (n = 1..8192, decimal digits, leading zeros allowed;
0, > 8192, trailing text → 400; a suffix without `/` → 404); bytes from the
wolfCrypt Hash_DRBG seeded from the TRNG — never raw TRNG output (OAS
392-393, 6872-7000, CryptoRandomN 9038-9048, CryptoRandomReply 12419-12428;
firmware `api_crypto.c:2989-3075`). Access: HTTPS only (418 before the
token); an uninitialised device needs no token; an initialised one accepts
any valid token — no scope check, every role (OAS 250-257, 6886-6889); a sent
but invalid token → 401 (dispatcher). Check order: 409 (FLS or busy — not
"not initialised") → 418 → 401 (initialised, no token) → suffix → 500 / 200
(OAS 6891-6894). No audit entry. Baseline: today's harvest fails with 400 for
any AES192 / AES256 key (the mode-0 exact-size rule, finding N3) and costs one
round trip per 16 bytes.

*Public API (D12)* — `include/ehem/crypto.h`:
`EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len);`
(`kid` removed); `#define EHEM_RANDOM_MAX_PER_REQUEST 8192`. ARG with no I/O:
NULL ctx / buf, len 0. The doc: device DRBG output (not "hardware RNG"),
one request per 8192 bytes, the access rule below; an `http://` context is
refused by STEP-M14-030's pre-check (TLS-only path).

*Any-token posture (D11)* — `src/proto_common.c` / `proto_common.h` /
`src/proto_auth.c` / `proto_auth.h`: an internal scope sentinel (e.g.
`EHEM_PROTO_SCOPE_ANY`) accepted by `ehem_proto_request_raw` / `_json`, in
REQ-OPS-010's order:
1. the token cache holds an unexpired bearer — any scope set, seeded or
   logged in for, with or without a session: send the most recently stored
   one (new `ehem_auth_any_cached(ctx, const char **token, const char
   **key)` over the cache — with STEP-M14-160's scope sets any entry
   counts); no login, no push;
2. no usable cached bearer but a session is in effect (`ehem_login` /
   `ehem_login_mobile` since context creation or the last `ehem_logout`):
   acquire `keymgmt:search` (the narrowest real read-only grant, study DQ2)
   through `ehem_auth_ensure_token` — one push in mobile mode, which the doc
   says; a credential-less miss (`no_credential_retention`) is AUTH_EXPIRED
   with no traffic, as today;
3. neither: send no Authorization header (works on an uninitialised
   device); a 401 → EHEM_ERR_AUTH_FAILED with the detail "device is
   initialised: log in first (ehem_login or ehem_login_mobile)", no retry.
   A 401 after a sent bearer (reused or acquired) drops that cache entry and
   retries once (REQ-AUTH-003), the retry's bearer coming from rule 2 — so
   without a session the 401 stays AUTH_FAILED.
`implements: REQ-OPS-010` at `ehem_random`; the posture is documented in
proto_common.h for the later any-token bindings.

*Code* — `src/proto_crypto.c` `ehem_random` (:1695-1747, the function at
:1700) rewritten: the
harvest over `ehem_encrypt` and its REQ-OPS-002 tag go; loop `n =
min(remaining, 8192)`, path `/api/crypto/random/<n>` (decimal, no leading
zeros), `rnd` strict base64 decoding to exactly n bytes (else PROTOCOL);
on any failure `ehem_zeroize(buf, len)` — the whole buffer, earlier chunks
included (today only the filled part, :1726-1727). The reply carries random
bytes that may become keys: a secret response under REQ-API-014 (STEP-M14-190's
path if done, else its retrofit list). crypto.h header `implements:` list:
REQ-OPS-002 → REQ-OPS-010 (no live tag names the superseded REQ afterwards).

*Unit tests* — `tests/unit/test_random.c` rewritten (`verifies: REQ-OPS-010`):
len 32 → one GET `/api/crypto/random/32` with no body; 8193 → GETs of 8192
and 1, concatenated; 16384 → two of 8192; never logged in → no
`Authorization` header (`fake_transport_request_header(t, i,
"Authorization") == NULL`) and no auth exchange; a cached unexpired
`keymgmt:use:<kid>` bearer (from a preceding `ehem_key_get`) → that bearer
sent, no acquisition; two cached bearers → the more recently stored one
sent; a session with an empty cache → one login whose eJWT `scope` claim is
`keymgmt:search`, then the GET, and a second `ehem_random` reuses it
(request count asserted); a 401 without a bearer → AUTH_FAILED, http_status
401, the hint, one request only; a 401 on a reused bearer → one
`keymgmt:search` acquisition and one retry; `rnd` one byte short, one byte
long, missing, non-string, not base64 → PROTOCOL with all `len` bytes of a
0xA5-prefilled buffer zeroed; a failure in the second chunk zeroes the
first chunk too; 409 → STATE, 418 → ARG, 500 → DEVICE, each with
http_status and `buf` zero; len 0 / NULL buf / NULL ctx and an `http://`
context → ARG with zero transport calls; after `ehem_logout` → no header
again. If STEP-M14-190 is done, `test_secret_wire` gains the `ehem_random`
cases (REQ-API-014). The old harvest tests
(`test_random_concat_and_tail` :96, `test_random_single_and_exact_block`
:131, `test_random_arg_guards_and_no_iv` :158) are replaced.

*Live tests (virtual HEM)* — new `tests/integration/test_random_live.c`
(`ehem_add_integration_test`, public API only; `verifies: REQ-OPS-010`):
after `ehem_login`, 32, 8192 and 8193 bytes; two 32-byte draws differ; no
EHEMTEST key is created for these; a `no_credential_retention` context that
ran `ehem_key_get` on an `EHEMTEST` key still gets 64 bytes (the cached
`keymgmt:use:<kid>` bearer was reused — a new acquisition would fail
AUTH_EXPIRED; cleanup per REQ-TEST-003); a second context that never logged
in → AUTH_FAILED, http_status 401 (the virtual HEM is initialised) with the
hint. The no-token path on an uninitialised device is unit-proven here and
stays an open REQ-OPS-010 criterion for an attended run (the virtual HEM
after a wipe in a session where the user grants it — D28 covered the
decomposition session only — or the physical device at STEP-M14-310 after
the wipe and before init); without the grant the deferral to STEP-M14-310
is recorded in `evidence.notes` (L14).

*Docs* — API-GUIDE `<ehem/crypto.h>`: the `ehem_random` row (:320 "harvested
from AES-CBC IVs; needs a caller-designated AES key") rewritten;
`EHEM_RANDOM_MAX_PER_REQUEST` row; "Scopes" (:178-187): the any-token
endpoints and their posture. "Migrating from 1.x": `ehem_random` loses `kid`
(no AES key needed); DRBG wording. The MFW `misc/rnd` item and COVERAGE rows
close in STEP-M14-270.

*Exports* — none (the name is unchanged; the signature change is a
migration-notes row).

*Difference log* — the sim's answer to `random/8192` and `random/8193` (400);
the 401 for a no-token request on the initialised module; the no-token
success on an uninitialised module (open until an attended run).

*Cross-repo* — encedo-hem-tool `c/src/random.c:98-106` creates a transient
AES key for `ehem_random(ctx, kid, …)`: the key handling goes at its pin bump;
encedo-pkcs11 `src/hem.c:1560` ("the device exposes no RNG endpoint") can bind
`C_GenerateRandom` to `ehem_random`. Record for both.

*Size:* S.

**Definition of done**
- [x] `ehem_random(ctx, buf, len)` over `/api/crypto/random/<n>`, chunks ≤
      8192, exact-length check, whole-buffer zeroization on failure;
      `EHEM_RANDOM_MAX_PER_REQUEST`; the harvest code and every REQ-OPS-002 tag
      removed; `implements: REQ-OPS-010`.
      — 2026-11-27: src/proto_crypto.c `ehem_random` (+ `random_fail`),
      include/ehem/crypto.h prototype + macro; `git grep REQ-OPS-002 --
      src include tests examples CMakeLists.txt cmake scripts/release dev`
      finds no tag (the remaining hits are the REQ record itself, TRACE,
      trace_cfg's supersession note and the history in docs / BACKLOG /
      ARCHITECTURE); `implements: REQ-OPS-010` at the function, in
      crypto.h and at the any-token code (evidence.notes).
- [x] The any-token posture in the shared request path (cached bearer →
      `keymgmt:search` → no header before any login; 401 handling as above),
      documented in proto_common.h.
      — 2026-11-27: `EHEM_PROTO_SCOPE_ANY` (proto_common.h, the posture
      documented there and at `ehem_proto_request_raw`'s `scope`),
      `ehem_auth_any_cached` / `_has_session` / `_any_token` /
      `_any_reacquire` (proto_auth.h / .c, the rules documented there),
      request_raw's token block and 401 block (proto_common.c).
- [x] `test_random.c` rewritten and green with the cases listed
      (`verifies: REQ-OPS-010`).
      — 2026-11-27: 16/16, every listed case plus the mobile-mode rule 2
      and the credential-less 401 (evidence.tests 1); 21/21 mutants
      killed (19, then 2 from the review).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_crypto.c`, `src/proto_common.c` and `src/proto_auth.c`.
      — 2026-11-27: 44/44 on each of the five legs, the seven gates
      Passed, 0 warnings; MinGW failures=0 for the three sources, the
      changed tests and crypto.h (evidence.tests 2); all of it re-run green
      on the tree with the review fixes.
- [x] `./dev test it --virtual` (serialised): `test_random_live` green on both
      backends (32 / 8192 / 8193 bytes, distinct draws, the
      `no_credential_retention` bearer reuse, the never-logged-in 401 →
      AUTH_FAILED).
      — 2026-11-27: 3/3 on gcc / wolfSSL 5.6.6 and on OpenSSL 3.0.13,
      alone under the hem.lock; the full `./dev test it --virtual` run
      and the probe in evidence.tests 3. Re-run 3/3 on both after the
      review fixes, with a 1-byte draw added (1 / 32 / 8192 / 8193 B).
- [x] API-GUIDE rows and the "Scopes" text updated; "Migrating from 1.x" row
      written.
      — 2026-11-27: the `ehem_random` and `EHEM_RANDOM_MAX_PER_REQUEST`
      rows, "Scopes" → "Any-token endpoints", the "Migrating from 1.x"
      `ehem_random()` row, the cipher row's "give `ehem_random()` an
      AES128 key" removed, the crypto index heading; after the review,
      "Any-token endpoints" separates the device rule of `random` /
      attestation from that of `hpke/seal` to a pubkey (a token always,
      role `M` refused) and gives the credential-less 401 outcome.
- [x] REQ-OPS-010 criteria ticked with evidence (the uninitialised-device
      criterion left open for the attended run, its deferral recorded per
      L14; the "Physical validation (STEP-M14-310)" criterion stays open for
      STEP-M14-310); difference-log rows added; TRACE regenerated —
      REQ-OPS-002 shows no code or test tag.
      — 2026-11-27: 12 of the 14 REQ-OPS-010 criteria ticked; the
      uninitialised-device criterion left open with its deferral to
      STEP-M14-310 recorded (no wipe grant in this session, L14), the
      physical one open for STEP-M14-310; two difference-log rows, the
      cipher row's disposition, a run section and an open probe added.
      NOT ticked: the TRACE regeneration is the lead's (not run here);
      the tag sweep it will show is done (box 1).
- [x] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
      — 2026-11-27: `ehem_random` requests with `EHEM_PROTO_SECRET`, frees
      the tree with `ehem_json_free_secret`, decodes into `buf`;
      `test_wire_random` rewritten for the endpoint (18/18); REQ-API-014
      criteria 1, 2 and 5 carry the STEP-M14-200 evidence.
