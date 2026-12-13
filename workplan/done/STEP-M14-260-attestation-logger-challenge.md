---
id: STEP-M14-260
title: "Attestation 1.3.1 and the logger-key challenge — GET attestation on every build with csr_b64 (base64 DER) and the raw r||s genuine token, ehem_system_attestation_nonce (32..64 B challenge, prefix checked), ehem_system_attest (POST: the JWT verbatim + decoded header / payload, PoP arguments passed through), ehem_logger_key_challenge (echo checked)"
milestone: M14
implements: ["REQ-SYS-011", "REQ-SYS-018", "REQ-SYS-019", "REQ-SYS-020"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080", "STEP-M14-180", "STEP-M14-200"]
evidence:
  commits: ["2798336", "9ed8346"]   # start; the implementation (attestation csr_b64 and the 1.3.1 statuses, the nonce form, POST attestation with the PoP methods, the logger-key challenge; cherry-picked from m14/260); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport) on every build: tests/unit/test_config.c 39/39 — test_attestation_both_shapes (the OAS 1.3.1 ppaDiag 2636-2639 and epaDiag 2643-2645 examples verbatim, checked byte for byte against the OAS lines: crt_b64 / csr_b64 / key_b64 / genuine equal to the members, epaDiag key_b64 NULL; a {crt, genuine} reply → csr_b64 / key_b64 NULL; a fresh-chip {csr, key} → crt_b64 NULL; GET with no body, a bearer, one login; a device 403 names 'declared scope system:config') and test_attestation_errors (no genuine → PROTOCOL; an empty 409 → STATE / 409; 500 atecc_1 → DEVICE with device_payload exactly 'atecc_1'; an empty 500 → DEVICE; *out NULL each time) (verifies: REQ-SYS-011)."
    - "2026-11-27, unit: new tests/unit/test_attest.c 14/14, 15/15 after the 2026-11-28 review fixes (verifies: REQ-SYS-018, REQ-SYS-019). REQ-SYS-018: test_nonce_paths (the pattern 0xA2+i of 32 / 64 bytes → /api/system/config/attestation/<43 / 86 chars> byte-exact against base64url references made offline with python, '-' and '_' present, no '+' '/' '='; GET, no body; the eJWT scope claim 'system:config', one login for both; members filled for both shapes), test_nonce_oas_example (the OAS 9005 nonce bytes → its segment, the 2928-2931 reply verbatim), test_nonce_guards (nonce_len 0 / 31 / 65, NULL nonce / out / ctx → ARG; each after a stale device 500: http_status 0, no payload, *out NULL, no request, no login), test_nonce_unbound (the nonce-less token, another nonce, the challenge plus one character, 3 and 5 segments, an empty middle / last segment, the bare challenge → PROTOCOL / 200 'genuine token is not bound to the sent nonce', *out NULL; no genuine → PROTOCOL), test_nonce_statuses (409 → STATE, 400 → ARG / 400, 500 atecc_5 → DEVICE with the tag; 48 bytes → 64 characters), test_nonce_needs_session (2026-11-28: a never-logged-in context — this call and the nonce-less GET → EHEM_ERR_AUTH_EXPIRED naming system:config, http_status 0, *out NULL, nothing sent, no login). REQ-SYS-019: test_attest_device_only (a never-logged-in context: POST {\"nonce\":<std b64>,\"aud\":...} byte-exact for 32 and 64 bytes, and for NONE with a stray pop_arg_len, Content-Type JSON, no Authorization header, no acquisition; the OAS header / payload examples as a JWT made offline → jwt verbatim, header_json / payload_json the example texts), test_attest_kid_bodies (kid; kid + include_metadata; kid + NONE with a 33-byte pop_arg → no pop_args; pop_args {} with and without metadata; verifier_eph_pub / ciphertext / enc of a 33-byte argument — byte-exact in the order nonce, aud, kid, include_metadata, pop_args; the 70 / 1568 / 1568-byte boundaries sent; one keymgmt:use:<kid> login for eleven requests), test_attest_kid_scope (an ehem_sign with an UPPERCASE kid caches keymgmt:use:<UPPER>, the attest with that kid reuses the bearer with no login; the lowercase spelling → one more login for keymgmt:use:<lower>), test_attest_any_token (no session: no header, the 401 → AUTH_FAILED / 401 with exactly '/api/system/config/attestation: HTTP 401 (device is initialised: log in first (ehem_login or ehem_login_mobile))'; an ehem_key_get bearer of another kid reused; a session with an empty cache → one keymgmt:search login, reused), test_attest_guards (every pre-validation case on a session after a stale 500 → ARG, http_status 0, no payload, *out NULL, no request, zero acquisitions: NULL ctx / params / out, abi_size 0 and 1, NULL nonce, nonce_len 0 / 31 / 65, aud NULL / empty / 65 chars / tab / 0x1f / DEL / UTF-8, kid 31 / 33 / non-hex, pop 5 and -1, SIGNATURE with a pop_arg or a pop_arg_len, ECDH without / NULL behind a length / empty / 71 bytes, KEM and HPKE 1569 / none, SIGNATURE / ECDH / include_metadata without kid, kid and kid + PoP on an http:// session; a kid-less request over http:// is sent), test_attest_abi_and_bounds (fields beyond a short abi_size read as zero → a device-only body; 64-byte nonce sent; a 64-character printable aud with '\"', '\\' and '/' sent byte-exact, only '\"' and '\\' escaped, against JSON text made offline with python json.dumps), test_attest_bad_replies (18 rows: no attestation, a number, 2 / 4 segments, an empty signature / header, '=' padding, a '+', a header of one character, a signature of one / five characters (1 mod 4), a header array / not JSON / trailing bytes / trailing NUL / NUL inside a string, a payload string / blank → PROTOCOL / 200, *out NULL), test_attest_statuses (kid + SIGNATURE: 400 → ARG, 403 → SCOPE_DENIED with exactly 'attestation with kid needs a bearer scoped exactly keymgmt:use:<kid> from a non-master session on an initialised device', 409 → STATE, 418 → ARG, 500 atecc_6 → DEVICE with the tag, empty 500 → DEVICE; one login), test_attest_init_and_free (init stamps abi_size and zeroes; init / token_free / attestation_free NULL-safe; the macro and enum values)."
    - "2026-11-27, unit: tests/unit/test_logger_storage.c 20/20 (was 15; verifies: REQ-SYS-020 added) — test_logger_key_challenge_paths (32 / 64-byte pattern → /api/logger/key/<43 / 86 chars> byte-exact against offline references, GET no body, scope logger:get, one login; the echo → OK, nonce = the challenge, nonce_len 32 / 64), test_logger_key_challenge_guards (len 0 / 31 / 65, NULL challenge / out / ctx → ARG, no request), test_logger_key_challenge_bad_reply (an echo one bit off, 31 / 33 / 64 bytes, base64url, not base64, missing → PROTOCOL 'logger/key: echoed nonce differs from the challenge', *out NULL; a 31-byte key or a 63-byte nonce_signed → PROTOCOL), test_logger_key_challenge_statuses (409 → STATE, 403 → SCOPE_DENIED, 400 → ARG, 500 → DEVICE), test_logger_key_challenge_then_verify (the RFC 8032 TEST 1 label proof over 0x00..0x3f for that challenge → OK and ehem_logger_key_verify OK, no further request; the same reply for a challenge one bit off → PROTOCOL); tests/unit/test_arg_refusal.c test_logger_refusals gains the four challenge refusals (each replaces a stale device 500, nothing sent)."
    - "2026-11-27, mutation check (scratchpad step-m14-260/mut/, a separate copy of the tree, mutate.py / mut_final.txt): 20 mutants, 20 killed — the genuine prefix check, the four-segment rule, the binding check not called, nonce min 31, the http:// kid check, DEL in aud, a pop_arg with SIGNATURE, ECDH max 71, a pop method without kid, the kid request with the any-token scope, the 403 detail, the JSON-object check, the NUL check (killed only after the 'NUL inside a header string' row was added — cJSON takes that NUL), '=' in a segment, the whole params copied regardless of abi_size, the csr member not parsed (test_config), the echo byte compare, the echo length check, challenge min 31, standard base64 in the logger path."
    - "2026-11-27, verification matrix on the final source tree (scratchpad step-m14-260/matrix.log, ci.log, ci_openssl.log, asan.log, mingw.log; 23:31:57-23:32:30Z): `./dev ci` gcc 49/49 and clang 49/49, `./dev ci --openssl` gcc 49/49 and clang 49/49, `./dev test asan` 49/49 (ASan / LSan over every new allocate-then-free path), no compiler warning in any log; the gates inside ./dev ci green — export_symbols (the five names added to tests/unit/exports_baseline_2.0.txt, sorted; nothing removed), public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer. MinGW x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only clean for src/proto_system.c, src/proto_logger.c, the four changed / new unit tests, the three live tests and system.h / logger.h / ehem.h alone (failures=0)."
    - "2026-11-27, live on the hosted virtual HEM (`Encedo nGINE FW v1.3.1-sim`, `PPA rev 2.2`, policy 0x7 since the lead's 17:19Z re-initialisation), each binary alone under the hem.lock with VIRTUAL_* mapped (scratchpad step-m14-260/live/, host redacted): wolfSSL 5.6.6 22:56:48-22:58:11Z and OpenSSL 3.0.13 22:58:22-22:59:00Z — test_config_live 4/4 (test_attestation_live: `crt` only, parsed by ehem_cert_inspect, genuine 134 chars / 3 segments / SIG 64 B; new test_attestation_nonce_live: random 32 / 64-byte challenges → genuine bound to the locally encoded segment, 4 segments, 178 / 221 chars, SIG 64 B, the SKID and crt equal to the nonce-less call's), new test_attest_live 2/2 (device-only: ES256 / encedo-attest+jwt, the signature verifies with the jwk via the shim, header kid = SHA-1(jwk point) = the GET SKID, aud / nonce echoed, exp - iat = 300, assurance 'hard', auth mth pwd; the EHEMTEST SECP256R1 ExDSA key with kid + include_metadata + signature PoP: key.kid / label / type / pubkey as the key, pop.signature 64 B verifying over the OAS 2762-2775 canonical input; no PoP → key, no label, no pop; unknown kid + PoP → ARG / 400, without → OK, no key block), test_logger_live 3/3 (new test_logger_key_challenge_live: random 32 / 64-byte challenges echoed, ehem_logger_key_verify OK, the key = ehem_logger_key's)."
    - "2026-11-27, full integration runs under the hem.lock, `EHEM_TEST_REPEAT=1` (scratchpad step-m14-260/live/it_gcc.log, it_openssl.log): `./dev test it --virtual` 23:00:19-23:15:37Z 28/28 (test_attest_live is the 28th binary); `./dev test it --virtual --openssl` 23:15:37-23:29:44Z 28/28. No binary that passed before fails now. A read-only key list afterwards (23:31Z, scratch probe) held the module's two system records, no EHEMTEST record; the attestation crt's issuer read offline (openssl x509) is still 'Encedo EPA Custody CA'. No disruptive test, no wipe / init (L14)."
    - "2026-11-28, review fixes (fixer; scratchpad step-m14-260/fix/): a reply segment of 1 mod 4 characters is EHEM_ERR_PROTOCOL (the signature segment was only alphabet-checked: e30.e30.Q had been EHEM_OK) — two test_attest_bad_replies rows; EHEM_ATTEST_POP_NONE no longer refuses a pop_arg / pop_arg_len (REQ-SYS-019 lists that refusal for SIGNATURE only) — the two NONE guard rows replaced by sent bodies without pop_args (test_attest_kid_bodies: kid + a pop_arg; test_attest_device_only: a pop_arg_len alone) and a 'SIGNATURE with a pop_arg_len' guard row added; test_attest_abi_and_bounds asserts the escaped aud body byte for byte; test_nonce_guards re-seeds *out before the NULL-nonce call; new test_nonce_needs_session; docs: the GET forms need a session (system.h section comment, the API-GUIDE attestation row, the difference-log run section, the notes). Mutation re-run on a copy of the fixed tree (fix/mutate2.py, fix/mut_final.txt): 26 mutants, 26 killed — the 20 above (the SIGNATURE one rewritten for the split case) plus a SIGNATURE pop_arg_len accepted, NONE refusing a pop_arg again, NONE sending pop_args, a segment of 1 mod 4 accepted (killed only by the new signature rows), a NULL nonce refused before *out is cleared (killed only by the re-seed), the GET sent with the any-token posture. Matrix on the fixed tree (fix/matrix.log, ci.log, ci_openssl.log, asan.log, 00:01:02-00:01:45Z): `./dev ci` gcc 49/49 and clang 49/49, `./dev ci --openssl` gcc 49/49 and clang 49/49, `./dev test asan` 49/49, no compiler warning, the seven gates green; MinGW -fsyntax-only (fix/mingw.log) clean for the same 12 units (failures=0). Merge check: development (57034b7, STEP-M14-090) and this diff conflict only in text next to 090's selftest edits (the API-GUIDE selftest / attestation rows, the REQ-SYS-007 / 011 lines of the test_config.c and test_config_live.c header comments); resolved keeping both sides (fix/merge/*.resolved), the merged tree builds with -Werror and passes 49/49 (fix/mergedtree/ut.log). Live (the reply parse changed for every POST): test_attest_live alone under the hem.lock with VIRTUAL_* mapped on `Encedo nGINE FW v1.3.1-sim` — wolfSSL 5.6.6 00:18:02-00:18:20Z and OpenSSL 3.0.13 00:18:20-00:18:36Z, 2/2 each (fix/live_attest_gcc.log, live_attest_openssl.log, host redacted); the other changes add no live behaviour (NONE with a pop_arg is no live case; the GET docs describe a local refusal). No disruptive test, no wipe / init (L14)."
  notes: "Public API (D17): include/ehem/system.h — ehem_attestation_info.csr_pem renamed csr_b64 (standard base64 DER PKCS#10, bytes unchanged); #define EHEM_ATTEST_NONCE_MIN 32 / EHEM_ATTEST_NONCE_MAX 64; ehem_system_attestation_nonce(ctx, nonce, nonce_len, out); ehem_attest_pop (NONE 0, SIGNATURE, ECDH, KEM, HPKE); ehem_attest_params {abi_size, nonce, nonce_len, aud, kid, bool include_metadata, pop, pop_arg, pop_arg_len} + ehem_attest_params_init (the abi_size rule of ehem_init_params, named in ehem.h's ABI promise and the API-GUIDE); ehem_attest_token {jwt, header_json, payload_json} + ehem_attest_token_free; ehem_system_attest(ctx, params, out). include/ehem/logger.h — ehem_logger_key_challenge(ctx, challenge, len, out). Code: src/proto_system.c — only the attestation section changed (the shared attestation_get parse for both GET forms, genuine_is_bound, attest_check / attest_body / attest_parse, the 403 re-description keyed on the route's own status via ehem_proto_request_json_status); the file header of proto_system.c and the selftest / check-in code are untouched (STEP-M14-090 works there). src/proto_logger.c — ehem_logger_key_challenge. src/proto_common.h — one comment: the any-token list names ehem_system_attest (was 'later'). The refusals are exactly REQ-SYS-019's list: with EHEM_ATTEST_POP_NONE, pop_arg / pop_arg_len are not read and no pop_args are sent (the first implementation also refused a pop_arg with NONE; the 2026-11-28 review fix dropped that, since the approved statement lists the refusal for SIGNATURE only and widening it needs a REQ revision with the user's approval); documented in system.h. Without kid the POST uses EHEM_PROTO_SCOPE_ANY (STEP-M14-200); with kid scope keymgmt:use:<kid as given> — the per-KID cache entry of ehem_sign; a kid on an http:// context is refused before any bearer (the device's 418). The 403 detail drops the device payload (1.3.1 403 bodies are empty; re-recording the previous payload would alias the freed buffer). No local verification of the attestation JWT or the PoP in the SDK (BACKLOG item 13); the live test checks the ES256 signature, the header kid and the signature PoP test-side through the shim (STEP-M14-050's raw r||s verify) and crypto_ref SHA-1. Reply not secret: no EHEM_PROTO_SECRET. Tests: new tests/unit/test_attest.c (registered in tests/unit/CMakeLists.txt), new tests/integration/test_attest_live.c (internal-linking like test_sign_live; registered in tests/integration/CMakeLists.txt); test_config_live.c and test_logger_live.c stay public-API-only (a local reference base64url encoder / base64 length decoder in test_config_live; challenges from ehem_random). Docs: API-GUIDE <ehem/system.h> rows (attestation every build; the nonce form + the two macros; ehem_system_attest + params / init / pop / token / free), <ehem/logger.h> row ehem_logger_key_challenge, the Scopes any-token paragraph, the two ABI paragraphs, and 'Migrating from 1.x' rows csr_pem → csr_b64 (+ EPA / 409 / raw SIG) and the new challenge forms. Difference log: five 2026-11-27 rows after the 2026-11-26 attestation row (GET shape and SIG; the nonce form; the device-only POST — assurance 'hard' on the sim, the policy, the auth block, the header kid by its relations, not by value, per the file's no-key-ids rule; the kid + signature-PoP POST; the logger challenge), a 'Run 2026-11-27 (STEP-M14-260 ...)' section (the issuer re-check) and an open probe for the ECDH / KEM / HPKE PoP. Not done here: TRACE.md regeneration and REQ status changes (the lead's); the 'Physical validation (STEP-M14-310)' criteria of REQ-SYS-011 / 018 / 019 / 020 stay open; the no-token POST without kid on an uninitialised module is not observable without a wipe (L14) — unit-proven (no Authorization header before a login: test_attest_device_only, test_attest_any_token); the GET forms have no tokenless SDK path — they request system:config (D11), so without a session they return EHEM_ERR_AUTH_EXPIRED with nothing sent, on an uninitialised device too (test_nonce_needs_session; the system.h section comment and the API-GUIDE row say so); the ECDH / KEM / HPKE PoP methods are unit-tested bodies only (open probe). Cross-repo: encedo-hem-tool's c/src names no csr_pem (per the step), so the rename needs nothing there beyond the pin bump."
reopened: []
cancelled: null
---

**Goal:** the attestation bindings follow firmware 1.3.1 and gain the
challenge forms (D17). `ehem_system_attestation` documents the 1.3.1 shapes
(all builds; EPA since DEV-505) and renames `csr_pem` to `csr_b64` (it is
base64 DER, as it already was on 1.2.2). `ehem_system_attestation_nonce`
binds the genuine token to a caller challenge of 32..64 bytes and checks
that the token starts with it. `ehem_system_attest` wraps `POST
/api/system/config/attestation`: it sends the verifier's nonce and `aud`, an
optional `kid` with an optional proof-of-possession argument chosen by a
method enum, and returns the attestation JWT verbatim with its decoded header
and payload JSON text — no local verification (BACKLOG item 13).
`ehem_logger_key_challenge` has the device sign a caller challenge with its
log key and checks the echo; `ehem_logger_key_verify` (STEP-M14-180) checks
the signature.

**Notes:**

*Device facts* —
- `GET /api/system/config/attestation` (OAS 398-400, 2561-2689; reply
  SystemAttestationGetReply 10707-10744): all builds — PPA `crt`
  (provisioned) or `csr` + `key` (fresh chip; DIAG always both), EPA `crt`
  (att.crt matched) or `csr`, never `key`, 409 without the EPA attestation key;
  `csr` = standard base64 of a DER PKCS#10 v1 (not PEM; 1.2.2 too — the
  study's check of 1.2.2 `atecc608a_gen_csr`); `genuine` = `<SKID>.<TS>.<SIG>`,
  SIG = raw r‖s (64 B) over SHA-256 of the TS string (OAS 2614-2619; DEV-484,
  was DER); access: initialised any token, not initialised none, TLS not
  required; check order 401 → 409 (busy incl. disk format, or FLS) → 500
  (PPA tags `atecc_1` … `atecc_5` in the body) / EPA 409 (OAS 2603-2608,
  2646-2689). The SDK keeps requesting `system:config` (D11).
- `GET /api/system/config/attestation/{nonce}` (DEV-474; OAS 2891-2966;
  parameter SystemAttestationNonce 8993-9006): same handler and reply;
  `genuine` = `<nonce>.<SKID>.<TS>.<SIG>` with the nonce exactly as sent and SIG
  over SHA-256(`<nonce>.<SKID>.<TS>`); nonce = base64url without padding,
  32..64 B decoded (43..86 chars), the whole path remainder; invalid → 400
  after 401 / 409; provisioning refuses nonce-bound tokens (≥ 166 chars).
- `POST /api/system/config/attestation` (OAS 2690-2890; body
  SystemAttestationPostBody 10745-10782, PopArgs 10784-10819, reply
  10821-10832, JWT header / payload 10834-11131): body {nonce (standard base64,
  32..64 B), aud (1..64 printable ASCII), kid?, include_metadata?, pop_args?};
  reply `{attestation}` = compact JWS, `typ` `encedo-attest+jwt`, ES256 raw r‖s.
  Access (OAS 2707-2717): initialised any token; not initialised no token and
  no `kid` (kid → 403); with `kid` a token with exactly `keymgmt:use:<kid>` as
  sent, `sub` not M, and TLS (418 over plain HTTP); not during install /
  disk format; FLS must be 0. PoP (OAS 2734-2761): `pop_args` `{}` =
  signature (ExDSA / EdDSA / ML-DSA keys), `verifier_eph_pub` = ECDH-MAC (ECDH
  keys), `ciphertext` = KEM-MAC (ML-KEM), `enc` = HPKE export (HPKE-mode keys);
  canonical inputs OAS 2762-2774. Errors: 400 fields / PoP mismatch, 403 (not
  audited), 409 busy / FLS / EPA without key, 418, 500 incl. `atecc_6`
  (OAS 2820-2890).
- `GET /api/logger/key/{nonce}` (DEV-501; OAS 8047-8085; parameter
  LoggerKeyNonce 9050-9063): the device signs the caller's 32..64-byte
  challenge (base64url without padding in the path) after the label, and
  echoes it in `nonce` as standard base64; check order 409 → 401 → 403
  (`logger:get`) → 400; all builds; TLS not required.

*Public API (D17)* —
- `include/ehem/system.h`: `ehem_attestation_info` — `char *csr_pem` renamed
  `char *csr_b64` (base64 DER PKCS#10, NULL when absent).
  `#define EHEM_ATTEST_NONCE_MIN 32`, `#define EHEM_ATTEST_NONCE_MAX 64`;
  `EHEM_API ehem_rc ehem_system_attestation_nonce(ehem_ctx *ctx, const uint8_t
  *nonce, size_t nonce_len, ehem_attestation_info **out);`
- `typedef enum ehem_attest_pop { EHEM_ATTEST_POP_NONE = 0,
  EHEM_ATTEST_POP_SIGNATURE, EHEM_ATTEST_POP_ECDH, EHEM_ATTEST_POP_KEM,
  EHEM_ATTEST_POP_HPKE } ehem_attest_pop;`
  `typedef struct ehem_attest_params { size_t abi_size; const uint8_t *nonce;
  size_t nonce_len; const char *aud; const char *kid; bool include_metadata;
  ehem_attest_pop pop; const uint8_t *pop_arg; size_t pop_arg_len; }
  ehem_attest_params;` `EHEM_API void ehem_attest_params_init(ehem_attest_params
  *p);` `typedef struct ehem_attest_token { char *jwt; char *header_json; char
  *payload_json; } ehem_attest_token;` `EHEM_API ehem_rc
  ehem_system_attest(ehem_ctx *ctx, const ehem_attest_params *p,
  ehem_attest_token **out);` `EHEM_API void
  ehem_attest_token_free(ehem_attest_token *t);`
- `include/ehem/logger.h`: `EHEM_API ehem_rc ehem_logger_key_challenge(ehem_ctx
  *ctx, const uint8_t *challenge, size_t len, ehem_logger_key_info **out);`
  (len 32..`EHEM_LOGGER_NONCE_MAX`, the struct widened in STEP-M14-180).

*Code* —
- `src/proto_system.c` `ehem_system_attestation` (:879-927): the field rename;
  statuses through the table (409 → STATE, 500 → DEVICE with the tag in
  `device_payload`); the "PPA-only — EPA 404" doc (system.h:388-395) goes.
  `implements: REQ-SYS-011`.
- `ehem_system_attestation_nonce`: NULL ctx / nonce / out or nonce_len outside
  32..64 → ARG with no I/O; path `/api/system/config/attestation/<base64url,
  unpadded>` (`ehem_b64url_encode`, `src/ejwt.h:35`); the reply parsed like
  the GET; `genuine` must begin with `<the sent base64url>.` and have four
  non-empty dot-separated segments (else PROTOCOL "genuine token is not bound
  to the sent nonce", `*out` NULL). Scope `system:config`; 409 → STATE, 400 →
  ARG, 500 `atecc_N` → DEVICE with the tag. `implements: REQ-SYS-018`.
- `ehem_system_attest`: ARG with no I/O (and no token request) for NULL ctx /
  params / out / nonce / aud, a short `abi_size`, nonce outside 32..64, aud
  empty / over 64 / outside 0x20..0x7E, kid not 32 hex, an unknown pop value,
  a pop method other than NONE without kid, SIGNATURE with a pop_arg,
  ECDH / KEM / HPKE without one (ECDH ≤ 70 B, the others ≤ 1568 B decoded),
  include_metadata without kid (the device would ignore it), and `kid` on an
  `http://` context (the device's 418 — checked here, before any token, since
  STEP-M14-030's pre-check covers only keymgmt / crypto paths). Body `{nonce
  (standard base64), aud, kid?, include_metadata?: true, pop_args?}` —
  `pop_args` = `{}` / `{"verifier_eph_pub": …}` / `{"ciphertext": …}` /
  `{"enc": …}` per method, absent for NONE. Scope: with kid
  `keymgmt:use:<kid>` as sent; without kid the any-token posture of
  STEP-M14-200 (D11). Reply: `attestation` must be three base64url segments;
  `jwt` = the string verbatim, `header_json` / `payload_json` = the decoded
  segments, each required to parse as a JSON object (else PROTOCOL); the
  signature segment is kept in `jwt` only. 403 → SCOPE_DENIED with the detail
  "attestation with kid needs a bearer scoped exactly keymgmt:use:<kid> from
  a non-master session on an initialised device" (REQ-SYS-019's text); 400 →
  ARG; 409 → STATE; 418 → ARG; 500 → DEVICE (`atecc_6` in
  `device_payload`). `implements: REQ-SYS-019`.
- `src/proto_logger.c` `ehem_logger_key_challenge`: NULL ctx / challenge /
  out or len outside 32..64 → ARG; path `/api/logger/key/<base64url,
  unpadded>`; `key` (32 B) / `nonce_signed` (64 B) decoded as in
  `ehem_logger_key`; `nonce` (standard base64) must decode to exactly the
  challenge (else PROTOCOL "logger/key: echoed nonce differs from the
  challenge", `*out` NULL); `nonce_len = len`. Scope `logger:get`; 409 →
  STATE, 403 → SCOPE_DENIED, 400 → ARG, 500 → DEVICE. `implements:
  REQ-SYS-020`.

*Headers* — system.h :366-400 (attestation: the per-build table, csr base64
DER, the genuine formats, 409 causes, plain HTTP allowed) and the new nonce /
POST sections (PoP methods and their key kinds, the any-token rule without
kid, verification left to the caller — BACKLOG item 13); logger.h: the
challenge form and pointing at `ehem_logger_key_verify`.

*Unit tests* — `tests/unit/test_config.c` (`verifies: REQ-SYS-011`):
`test_attestation_both_shapes` (:557-595; the PEM fixture at :568) → the OAS
`ppaDiag` example (crt + csr + key + genuine) with `csr_b64` / `key_b64` set,
a `{crt, genuine}` fixture with both NULL, the OAS `epaDiag` example (crt +
csr, no key); absent `genuine` → PROTOCOL; scope `system:config`; a 409 →
STATE case; `test_attestation_errors` (:598-) keeps `atecc_1` → DEVICE with
the payload and a 500 empty → DEVICE. New `tests/unit/test_attest.c`
(`verifies: REQ-SYS-018, REQ-SYS-019`): the nonce path for 32 and 64 B (43 /
86 chars, a byte pattern that yields `-` and `_`, byte-exact against a
reference encoding); 31 / 65, NULL nonce / out / ctx → ARG with zero
requests; a genuine without the prefix, with another nonce or with three
segments → PROTOCOL, `*out` NULL; nonce-form 409 / 400 / 500 `atecc_5`
mapping; POST bodies byte-exact — device-only `{"nonce":…,"aud":…}` with 32-
and 64-byte nonces, then with kid, include_metadata and each pop method; the
scope choice (no kid: a cached bearer of another scope reused,
`keymgmt:search` on a miss with a session, no header before any login and a
401 → AUTH_FAILED with the hint; kid: `keymgmt:use:<kid>` in the caller's hex
case, reusing the per-KID bearer from `ehem_sign`); every pre-validation case
(kid on an `http://` context, aud "" / 65 chars / a control character, an
unknown pop, pop SIGNATURE without kid …) → ARG with zero requests and no
token request; 400 / 403 (the detail) / 409 / 418 / 500 `atecc_6` mapping; a
reply without `attestation`, a two-segment JWT, a non-base64url segment, a
header that is not a JSON object → PROTOCOL with `*out` NULL;
`ehem_attest_params_init` stamps abi_size; frees NULL-safe.
`tests/unit/test_logger_storage.c` (`verifies: REQ-SYS-020`): 32- and
64-byte challenges → `/api/logger/key/<43 / 86 chars>` byte-exact with scope
`logger:get`; an echo → OK, `nonce_len` = len; len 31 / 65, NULL challenge /
out / ctx → ARG with zero requests; an echo differing in one byte, shorter,
longer or not base64 → PROTOCOL, `*out` NULL; a 31-byte key or a 63-byte
nonce_signed → PROTOCOL; 409 → STATE, 403 → SCOPE_DENIED; a 64-byte nonce
decoded and then checked with `ehem_logger_key_verify` on a fixture.

*Live tests (virtual HEM)* —
- `tests/integration/test_config_live.c` `test_attestation_live` (:102-):
  `csr_b64` or `crt` present (the sim answers the provisioned `crt` shape,
  issuer `Encedo EPA Custody CA`), the shape printed and logged; with `crt`
  present `ehem_cert_inspect` parses it; the EPA 404 skip path becomes a 409
  note; the genuine token has three segments with a 64-byte SIG; the nonce
  form with random 32- and 64-byte challenges → `genuine` starts with the
  encoded challenge, its last segment 64 B, the shape equal to the nonce-less
  call's (`verifies: REQ-SYS-011, REQ-SYS-018`).
- new `tests/integration/test_attest_live.c` (internal link for the shim;
  `verifies: REQ-SYS-019`): a device-only token (random 32-byte nonce, `aud`
  "ehemtest") — header `typ` `encedo-attest+jwt`, `alg` ES256; payload
  `nonce` (standard base64) and `aud` equal to the sent values, a `device`
  member, `exp − iat == 300` printed; the header `kid` and
  `device.assurance` logged in the difference log; with an EHEMTEST SECP256R1
  `ExDSA` key, `include_metadata` and the signature PoP — payload `key.kid`
  equals the kid, `key.label` the label, a `pop` member present and
  `pop.signature` decoding to 64 B; the signature PoP with an unknown kid →
  ARG, http_status 400; optionally the PoP signature checked
  locally with the shim's raw-r‖s ECDSA verify (STEP-M14-050, not in this
  step's `depends_on`: only when it is done) over the
  canonical input (OAS 2762-2774) and the key's `ehem_key_get` pubkey.
- `tests/integration/test_logger_live.c` (`verifies: REQ-SYS-020`): random
  32- and 64-byte challenges — the echo equals each, `ehem_logger_key_verify`
  returns OK, and `key` equals the one `ehem_logger_key` returns.

*Docs* — API-GUIDE `<ehem/system.h>` rows: `ehem_system_attestation_nonce`,
`EHEM_ATTEST_NONCE_MIN`, `EHEM_ATTEST_NONCE_MAX`, `ehem_system_attest`,
`ehem_attest_params`, `ehem_attest_params_init`, `ehem_attest_pop`,
`ehem_attest_token`, `ehem_attest_token_free`; the attestation row ("(PPA
builds)") → all builds; `<ehem/logger.h>` row `ehem_logger_key_challenge`.
"Migrating from 1.x": `csr_pem` → `csr_b64`; attestation answers on EPA.

*Exports* — append `ehem_system_attestation_nonce`, `ehem_system_attest`,
`ehem_attest_params_init`, `ehem_attest_token_free`,
`ehem_logger_key_challenge` to `exports_baseline_2.0.txt`.

*Difference log* — the POST attestation on `v1.3.1-sim` (`device.assurance`,
`policy`, the `auth` block for a passphrase login); the nonce form; the
logger challenge; the PPA `rev 2.2` + EPA-custody issuer combination
(already logged by STEP-M14-010) re-checked.

*Cross-repo* — encedo-hem-tool's tls-recover / attestation output names no
`csr_pem` today (grep of `c/src` empty); nothing to record beyond the pin
bump.

*Size:* L.

**Definition of done**
- [x] `ehem_attestation_info.csr_b64`; GET attestation docs and statuses for
      1.3.1; `test_config.c` attestation cases green (`verifies:
      REQ-SYS-011`).
- [x] `ehem_system_attestation_nonce` with the 32..64 guards and the prefix
      check; `ehem_system_attest` with the params / pop enum / token types;
      `test_attest.c` green — bodies per pop method, scope choice, guards with
      zero transport calls, JWT decode and status cases (`verifies:
      REQ-SYS-018, REQ-SYS-019`).
- [x] `ehem_logger_key_challenge` with the echo check; unit cases green
      (`verifies: REQ-SYS-020`).
- [x] `implements: REQ-SYS-011 / 018 / 019 / 020` tags; system.h / logger.h
      rewritten; `exports_baseline_2.0.txt` gains the five names.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_system.c` and `src/proto_logger.c`.
- [x] `./dev test it --virtual` (serialised), both backends:
      `test_config_live` (attestation + nonce form), `test_attest_live` and
      `test_logger_live` (challenge) green.
- [x] API-GUIDE rows for every new symbol; the attestation row and the
      "Migrating from 1.x" rows written.
- [x] REQ-SYS-011 / 018 / 019 / 020 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
      *(2026-11-27, STEP-M14-260 worker: the criteria are ticked with
      evidence — every one but the four "Physical validation
      (STEP-M14-310)" ones — and the difference-log rows are added; left
      unticked because the TRACE regeneration (and the REQ status changes)
      belong to the lead.)*
