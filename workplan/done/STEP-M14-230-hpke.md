---
id: STEP-M14-230
title: "HPKE seal / open — one ehem_hpke_params struct (abi_size + init) for both, exactly one recipient for seal (kid[+ext_kid] xor pubkey+kem), device suite names as macros with IANA ids in the outputs, plaintext zeroized; checked against an RFC 9180 reference proven on the RFC vectors"
milestone: M14
implements: ["REQ-OPS-015", "REQ-OPS-016", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-160", "STEP-M14-100", "STEP-M14-200", "STEP-M14-210", "STEP-M14-220"]
evidence:
  commits: ["3cde254", "d47a1f5"]   # start; the implementation (ehem_hpke_seal / ehem_hpke_open, the backend-free RFC 9180 reference in tests/support; cherry-picked from m14/230); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), HPKE seal / open (`verifies: REQ-OPS-015, REQ-OPS-016`): new tests/unit/test_hpke.c 11/11 — test_params_init (a 0xA5-filled struct → abi_size = sizeof, every other byte 0; NULL a no-op; the 15 names and 8 limits pinned), test_params_abi_size (abi_size 0 / sizeof(size_t) − 1 → ARG / 0 `params must be stamped by ehem_hpke_params_init()` on seal and open; sizeof(size_t) → kid not covered → `a recipient is required`; abi_size ending at `aad` or at `aad_len` → `{kid, msg}` sent although aad is set; the whole struct sends aad), test_seal_bodies (`{kid, msg}`, `{kid, ext_kid, msg}`, `{pubkey, kem, msg}` and each with kdf / aead / info / aad byte-exact in the REQ's order, zero lengths behind non-NULL pointers absent; the token claims `\"keymgmt:use:<kid>\"` and the two-value array; the pubkey seal on the newest cached bearer; the X25519 reply parsed into names / ids 0x0020 / 0x0001 / 0x0003, a 32-B enc and the msg + 16 ct; the X-Wing reply 0x647A, 1120-B enc; 11 requests, 2 acquisitions), test_seal_kid_shares_key_get_token (key_get then seal on one login), test_seal_pubkey_any_token (two seeded bearers → the newer, no acquisition; a session with an empty cache → one `\"keymgmt:search\"` login, reused; never logged in → no Authorization header, 401 → AUTH_FAILED / 401 `/api/crypto/hpke/seal: HTTP 401 (device is initialised: log in first (ehem_login or ehem_login_mobile))`; a 409 → STATE / 409 — the uninitialised device, unit only, decision L14), test_open_bodies (`{kid, enc, ct}` after a seal on the same bearer, `{kid, ext_kid, enc, ct}` with the array claim, both with kdf / aead / info / aad; the plaintext of ct − 16 B, the suite equal to the seal's), test_seal_guards (every pre-validation case of REQ-OPS-015 → ARG / 0, *out NULL, no payload, zero transport calls and no acquisition — incl. both / neither recipient, ext_kid alone, kid = ext_kid in another case, kem with kid, pubkey without kem, X25519 31 B, P-256 64 B, each known KEM at Npk ± 1, msg 0 / 2049, info 129, aad 257, kdf / aead \"\", an http:// context; sent: P-256 65 / 33 B, each KEM at Npk, `DHKEM-FOO` with 40 B verbatim, msg 2048 + info 128 + aad 256), test_open_guards (every REQ-OPS-016 guard incl. no kid, pubkey / pubkey_len / kem set, ext_kid = kid, enc 0 / 1569, ct 0 / 16 / 2065, info 129, aad 257 → ARG / 0, zero transport calls; ct 17 / 2064 and enc 1 / 1568 sent), test_seal_bad_replies (23 malformed replies → PROTOCOL / 200, *out NULL: suite `0020-0001` and three other bad suites, mode `auth` / missing, missing suite / kem / kdf / aead, an empty kem, 24- and 25-char names, ct msg + 15 / + 17, enc 1569 B / missing / `@@@@` / non-canonical `Zh==` / a number / empty; a 23-char name and upper-case hex ids accepted; sealed_free(NULL)), test_open_bad_replies (plaintext ct − 15 / − 17, missing / \"\" / null / bad base64, missing or short suite, mode `auth` → PROTOCOL / 200, device_payload NULL; opened_free(NULL)), test_device_statuses (seal and open 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE with http_status; the seal 403, open 403 and open 406 details exactly; a pubkey seal's 403 keeps the table's `any valid token` detail). tests/unit/test_arg_refusal.c 8/8 with four HPKE refusals (a stale 500 replaced by the call's own ARG / 0 detail, nothing sent)."
    - "2026-11-27, unit, the RFC 9180 reference (`supports: REQ-OPS-015, REQ-OPS-016`): new tests/unit/test_hpke_ref.c 9/9 on wolfSSL 5.6.6, OpenSSL 3.0.13 and OpenSSL 3.5.9 (the deps-openssl scratch build), the vectors generated from the RFC text (rfc-editor.org rfc9180.txt, sha256 f45a8b7c…; scratchpad step-m14-230/gen/rfcvec.py): RFC 9180 A.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM) and A.2 (ChaCha20-Poly1305), Base — DeriveKeyPair(ikmE / ikmR) = skEm / pkEm, skRm / pkRm; Encap with skEm and Decap with skRm (pkRm given and computed) = shared_secret; key_schedule_context, secret, key, base_nonce, exporter_secret; the six encryptions (seq 0, 1, 2, 4, 255, 256) byte-exact and opened, refused (CRYPTO_REF_INVALID) with a changed ct byte, aad or seq; the three exports; OpenBase of the seq-0 ct — and the same on A.3 (P-256) and A.6 (P-521, HKDF-SHA512, AES-256-GCM) without DeriveKeyPair, with pkRm compressed too; RFC 7748 §6.2 X448 (both public keys, K both ways, a zero peer refused); the EC helpers (keygen, ECDH both ways, decompress of both parities, an off-curve point refused); the AEAD opens; fresh-key SealBase → OpenBase of every KEM the build has × 3 KDF × 3 AEAD with another info / a changed ct byte / another KDF / a changed enc refused (P-256 / 384 / 521, X25519, X448 everywhere; ML-KEM-512 / 768 / 1024 and X-Wing on 3.5.9, the skip printed elsewhere). tests_backend_free Passed on every leg (hpke_ref.c includes no backend header)."
    - "2026-11-27, unit, REQ-API-014 (`verifies: REQ-API-014`): tests/unit/test_secret_wire.c 27/27 — new test_wire_hpke_seal (to a kid), test_wire_hpke_seal_pubkey (to an external key, the any-token rule reusing the prefetched bearer) and test_wire_hpke_open, each on success, a malformed reply, a refused reply (seal: ct one byte short; open: a 31-B plaintext decoded into the output, then refused) and a 409: no released or realloc-moved block holds the message (seal) / plaintext (open) marker raw or as base64, nor the bearer's signature segment, nor the plaintext after ehem_hpke_opened_free; the open's failures leave device_payload NULL, the seal's plain reply keeps it."
    - "2026-11-27, mutation checks (scratch copy rsynced from the worktree, scratchpad step-m14-230/mut/mutation.log, mutation_ref.log): src/proto_hpke.c — 20 of 20 mutants killed by test_hpke / test_secret_wire (the open reply without EHEM_PROTO_SECRET, its tree freed plainly, the seal body printed / its tree freed plainly, the body string freed plainly, the base64 scratch unwiped, a refused decode unwiped, opened_free without the zeroize, no kid = ext_kid check, no Npk check, any ct length, any plaintext length, a scope for the pubkey recipient, ext_kid left out of the scope set, abi_size ignored, open accepting pubkey / kem, mode unchecked, the seal 403 and the open 406 details not rebuilt, the name length unchecked, msg 2049 allowed); tests/support/hpke_ref.c — 5 of 5 killed by test_hpke_ref (the NIST kem_context with the compressed key, seq left out of the nonce, info_hash over an empty info, Expand without I2OSP(L, 2), the DHKEM extract with the key schedule's suite_id); the restored sources pass."
    - "2026-11-27, verification matrix (after the last code change; scratchpad step-m14-230/ci_final.log, ci_openssl_final.log, asan_final.log, ossl35_unit.log, mingw.log): `./dev ci` — gcc 50/50, clang 50/50; `./dev ci --openssl` (system OpenSSL 3.0.13) — gcc 50/50, clang 50/50; `./dev test asan` 50/50, no AddressSanitizer / LeakSanitizer report; on every leg export_symbols (the baseline with the five new names), public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed; 0 warning lines. The deps-openssl scratch build (OpenSSL 3.5.9 + libcurl, static; scratchpad step-m14-230/build-ossl35) — unit 50/50, 0 warnings. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_hpke.c, tests/support/hpke_ref.c, tests/support/crypto_ref_wolfssl.c and _openssl.c (host backend headers, as STEP-M14-050), tests/unit/test_hpke.c, test_hpke_ref.c, test_arg_refusal.c, tests/integration/test_hpke_live.c, and include/ehem/crypto.h, tests/support/crypto_ref.h and hpke_ref.h each alone (cmocka.h from step-m14-050/mingw-hdr)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, each run alone under the hem.lock with the VIRTUAL_* mapping; scratchpad step-m14-230/live/): new tests/integration/test_hpke_live.c 8/8 on gcc / wolfSSL 5.6.6 (23:35:01-23:36:46Z), the deps-openssl OpenSSL 3.5.9 build (23:37:08-23:39:02Z), the system OpenSSL 3.0.13 build (23:39:09-23:40:45Z) and the ASan build (23:40:57-23:42:47Z, no sanitizer report) — test_hpke_every_kem (SECP256R1 / 384R1 / 521R1, CURVE25519, CURVE448, MLKEM512 / 768 / 1024 created with mode HPKE: types `ATT,PKEY,HPKE,<type>` / `ATT,PKEY,PQC,HPKE,<type>`, EHEM_KEY_MODE_HPKE alone; default-suite seals → 0010-0001-0001, 0011-0002-0002, 0012-0003-0002, 0020-0001-0001, 0021-0003-0002, 0040-0001-0001, 0041-0001-0002, 0042-0003-0002 with the OAS names, enc 65 / 97 / 133 / 32 / 56 / 768 / 1088 / 1568 B, ct msg + 16, each opened with the seal's suite; the MLKEM768 + CURVE25519 HPKE pair → X-Wing 647a-0001-0002, enc 1120 B, opened), test_hpke_suites_and_boundaries (DHKEM-X25519 × 3 KDF × 3 AEAD with info + aad; msg 2048 + info 128 + aad 256; msg 2049 → ARG / 0), test_hpke_seal_refusals (a CURVE25519 ECDH key pair → SCOPE_DENIED / 403 with the two-cause detail; ED25519 and SECP256K1 key pairs → 403 on the sim — the check-order difference, accepted as 400 or 403 and printed; an imported ED25519 public key and an AES256 key → ARG / 400; MLKEM512 + CURVE25519 HPKE as a pair → ARG / 400; a deleted kid → NOT_FOUND / 404), test_hpke_open_refusals (a CURVE25519 ECDH pair → 403 with the detail; an imported CURVE25519 key and an ED25519 key pair → ARG / 400; a 33-B enc on the X25519 HPKE key → ARG / 400; a deleted kid → 404), test_hpke_open_failures (another aad / info / aead and one ct byte changed → DEVICE / 406 with the detail, the restored ct OK; MLKEM768 with one enc byte changed → 406), test_hpke_pubkey_recipient (the key_get pubkeys of the X25519 (32 B) and P-256 (33 B compressed) HPKE keys sealed to with no acquisition, opened on the device with the kid; a never-logged-in context → AUTH_FAILED / 401 `… log in first …`), test_hpke_external_dhkem (P-256 uncompressed and compressed, P-384, P-521, X25519, X448: the device's seal to a local key as pubkey and imported by kid opens in hpke_ref; a local seal to each device HPKE key's key_get pubkey opens on the device; X25519 with HKDF-SHA512 / ChaCha20-Poly1305 too — every build), test_hpke_external_pqc (ML-KEM-512 / 768 / 1024 and X-Wing the same on OpenSSL 3.5.9; `SKIP … CRYPTO_REF_UNSUPPORTED (ML-KEM / X-Wing need OpenSSL >= 3.5 …)` printed on wolfSSL and OpenSSL 3.0.13). A first run (23:29:44-23:31:19Z) failed at the ED25519 key-pair leg (403); the leg changed as described. A probe through the SDK (scratchpad step-m14-230/probe/probe_types.c, 23:33Z): seal / open to ten non-HPKE key types — the difference-log row."
    - "2026-11-27/28, full suites on the virtual HEM (under the hem.lock; scratchpad step-m14-230/live/it_gcc.log, it_ossl.log): `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc / wolfSSL, 23:43:00Z-00:00:47Z) — 28 pass, 0 fail (test_hpke_live 150 s); `EHEM_TEST_REPEAT=1 ./dev test it --virtual --openssl` (system OpenSSL 3.0.13) — 28 pass, 0 fail (00:01:01-00:18:02Z, test_hpke_live 143 s). No binary that passed before fails. No disruptive test (the DoD asks for none), no reboot, no wipe / init (decision L14)."
  notes: "Code: new src/proto_hpke.c (`implements: REQ-OPS-015, REQ-OPS-016, REQ-API-014` in the header, per-binding tags at ehem_hpke_seal / ehem_hpke_open), listed in CMakeLists.txt after proto_crypto.c: ehem_hpke_params_init (zero + stamp), read_params (each member read only when the caller's abi_size covers it whole — the ehem_options COVERS discipline, stricter than ehem_init_params' prefix memcpy, so a half-covered pointer can never be read), seal_check / check_common (the REQ-OPS-015 / 016 pre-validation, the KEM Npk table with the NIST compressed lengths, kid_equal_nocase as X-Wing), seal_body (secret print / free), the scope per recipient kind (kid_scope: one value or the two-value set, kid first, the KIDs as given; EHEM_PROTO_SCOPE_ANY for a pubkey), ehem_proto_request_json_status for both calls (plain reply for seal, EHEM_PROTO_SECRET for open) and describe() re-describing the route's own 403 (seal with a kid; open) and 406 (open) with the REQ texts as `<path>: HTTP <n> (<text>)` (no payload — 1.3.x error bodies are empty; the declared scope left out so the X-Wing set's detail fits the 256-B buffer), parse_suite (mode \"base\", kkkk-dddd-aaaa hex of either case, names 1..23 chars), decode_member (strict canonical base64, exact length for ct / plaintext, 1..1568 for enc, a refused buffer wiped). Bare ARG only for a NULL ctx, then ehem_ctx_clear_error, then ehem_ctx_fail (the STEP-M14-220 pattern; *out cleared before the ctx check). Header: include/ehem/crypto.h — file header (REQ-OPS-015 / 016, the any-token note), a new HPKE section before ehem_random (PROFILE, the SUITES table with ids / Nenc / Npk / defaults, the 15 names and 8 limits, ehem_hpke_params / init, ehem_hpke_suite, ehem_hpke_sealed / seal / sealed_free, ehem_hpke_opened / open / opened_free with keys, authentication, statuses, ARG lists). Test support: crypto_ref.h / _openssl.c / _wolfssl.c gain ref_aes_gcm_decrypt, ref_chacha20_poly1305_decrypt (CRYPTO_REF_INVALID on a tag mismatch, the output zeroed), ref_x448_keygen / ref_x448, ref_ec_keygen / ref_ec_dh / ref_ec_decompress (P-256 / 384 / 521; OpenSSL via EVP keygen + EC_POINT, wolfSSL via ecc_key with the RNG for ECC_TIMING_RESISTANT); new backend-free tests/support/hpke_ref.c / .h (LabeledExtract / LabeledExpand with HKDF-Expand written on ref_hmac, DHKEM ExtractAndExpand, DeriveKeyPair for X25519, Encap / Decap of all nine KEMs — the X-Wing KEM through xwing_ref.c —, the Base key schedule, ComputeNonce, the AEAD, Export, single-shot SealBase / OpenBase), added to tests/support/CMakeLists.txt beside xwing_ref.c / kdf_ref.c. Tests: new tests/unit/test_hpke.c and test_hpke_ref.c (tests/unit/CMakeLists.txt), new tests/integration/test_hpke_live.c (internal-linking, tests/integration/CMakeLists.txt), test_secret_wire.c + three cases, test_arg_refusal.c + four HPKE refusals. Docs: docs/API-GUIDE.md — `<ehem/crypto.h>` rows for every new symbol (seal, open, params, suite, the KEM / KDF / AEAD names with ids and defaults, the limits), the module heading, \"Scopes\" (ehem_hpke_seal to a pubkey as an any-token endpoint, the 409 / role-M differences), \"Memory and ownership\" (the seal request and the open reply on the wiped list). Exports: tests/unit/exports_baseline_2.0.txt + ehem_hpke_open, ehem_hpke_opened_free, ehem_hpke_params_init, ehem_hpke_seal, ehem_hpke_sealed_free (sorted). Difference log: four rows (routes / KEMs / defaults — as the OAS; RFC 9180 interop both ways — as the OAS; the key-pair type check order — the sim answers 403 where the OAS / firmware say 400; the HPKE-flag 403, key rules, 406 cases, the pubkey token — as the OAS) and a run section. REQ-API-014: STEP-M14-190 is done, so both bindings use its wiping path from their first commit and their test_secret_wire cases exist; with STEP-M14-170 / 200 / 210 done the binding list of REQ-API-014 is complete in the tree (evidence appended to its criteria). Deviations from the Notes: (1) X448 in crypto_ref works on wolfSSL too where the library has HAVE_CURVE448 (the host's 5.6.6; the deps 5.7.2 does not) — so the DHKEM-X448 external checks ran on every host build, not only on OpenSSL; compressed EC points on wolfSSL need HAVE_COMP_KEY (else CRYPTO_REF_UNSUPPORTED); (2) test_hpke_ref proves A.3 (P-256) and A.6 (P-521) as well, so the NIST DHKEM path and HKDF-SHA512 / AES-256-GCM are vector-proven before the live tests (no DeriveKeyPair for the NIST curves — the rejection sampling is not implemented); (3) the ML-KEM / X-Wing HPKE suites have no RFC 9180 vectors — they are checked by device round trips and, on OpenSSL 3.5.9, by the reference against the device in both directions; (4) the 'listed type' of the live check is read with ehem_key_get (the same type string as list, diff-log row 'create vocabulary'); (5) the REQ-OPS-015 live criterion 'an EHEMTEST ED25519 key → ARG / 400' is not provable on the virtual HEM (it answers 403: its simulator checks the HPKE flag of a key pair before the type, hem-playground server/sim/crypto.mjs hpkeSeal, unlike OAS 7390-7397 and hem_hpke.c:723-726) — left unticked for STEP-M14-310; the live test accepts 400 or 403 for that leg and asserts 400 for a public-only ED25519 key and an AES256 key; no SDK change (the device table maps both); (6) the two-cause 403 detail (REQ-OPS-015 'Device statuses', the Notes' seal bullet) is given to a kid recipient only: a pubkey recipient has no recipient key, so its only firmware 403 is role M (api_crypto.c:4467-4472 at tag 1.3.1; the -6 HPKE-flag 403 comes only from hpke_load of a stored key pair, hem_hpke.c:716-730), which the SDK never holds — it keeps the table's generic 403 detail (\"declared scope 'any valid token'\", test_device_statuses), recorded in the ehem_hpke_seal statuses paragraph of include/ehem/crypto.h and its docs/API-GUIDE.md row; REQ-OPS-015's statuses bullet still states the detail without that condition — a statement edit left to the lead (REQUIREMENTS-MANAGEMENT §6.1). Not done here: TRACE regeneration and REQ status changes (lead); docs/COVERAGE.md rows (STEP-M14-270); the physical criteria (STEP-M14-310); the uninitialised-module 409 / no-token path of a pubkey seal — unit-only (decision L14, a wiped module needed). ARCHITECTURE.md §6's module list (which already omits proto_ext.c / proto_notify.c) is not extended with proto_hpke.c. Cross-repo: none (encedo-pkcs11 has no HPKE mechanism)."
reopened: []
cancelled: null
---

**Goal:** `ehem_hpke_seal` seals a message (RFC 9180 Base mode, single shot)
to exactly one recipient — a stored key (`kid`, plus `ext_kid` for X-Wing)
or an external HPKE public key (`pubkey` + `kem`) — and returns the suite
(device names and IANA ids), `enc` and `ct`; `ehem_hpke_open` opens it with
an HPKE-mode key pair on the device and returns the plaintext (zeroized on
free). Both take one `ehem_hpke_params` struct with `abi_size` and
`ehem_hpke_params_init` (D23). The stored-key recipient authenticates with
`keymgmt:use:<kid>` (a two-value scope set for X-Wing, STEP-M14-160), the
external one with the any-token posture (STEP-M14-200); a 403 names both
possible causes. The device's outputs are checked independently: a
backend-free RFC 9180 key schedule in the test support, itself proven on RFC
9180 Appendix A vectors, opens what the device seals and seals what the
device opens.

**Notes:**

*Device facts* —
- `POST /api/crypto/hpke/seal` (OAS 396, 7333-7486; schemas 12541-12653;
  firmware `api_crypto.c:4401-4535`, `hem_hpke.c:764-814`): Base mode only,
  sequence 0; suites (OAS 7347-7368): KEMs `DHKEM-P256` 0x0010,
  `DHKEM-P384` 0x0011, `DHKEM-P521` 0x0012, `DHKEM-X25519` 0x0020,
  `DHKEM-X448` 0x0021, `MLKEM512` 0x0040, `MLKEM768` 0x0041, `MLKEM1024`
  0x0042, `X-Wing` 0x647A; KDFs `HKDF-SHA256` / `-SHA384` / `-SHA512`
  (0x0001-3); AEADs `AES128-GCM`, `AES256-GCM`, `CHACHA20-POLY1305`
  (0x0001-3); per-KEM defaults (MLS suites). Recipient, exactly one of (OAS
  7374-7386): `kid` (+ `ext_kid` for X-Wing: kid MLKEM768 + ext_kid
  CURVE25519), scope `keymgmt:use:<kid>` (+ ext_kid), role M refused, a key
  pair needs the `HPKE` mode flag (else 403, `hem_hpke.c:716-730`), an
  imported public key needs no flag; or `pubkey` + `kem` (SerializePublicKey:
  NIST uncompressed or compressed, X25519 / X448 little-endian, ML-KEM
  encoded, X-Wing pk_M ‖ pk_X), any valid token, role M → 403 since 1.3.1
  (OAS 250-257). Fields: `info` 1..128 B (the raw key-schedule info, no
  Encedo label, so no `encedo-` check), `aad` 1..256, `msg` 1..2048, an empty
  string → 400, `pubkey` 1..1568 and exactly the KEM's Npk (OAS 12559-12622).
  Reply {mode "base", suite "kkkk-dddd-aaaa", kem, kdf, aead, enc, ct}, ct =
  ciphertext ‖ 16-byte tag (OAS 12624-12653). Errors OAS 7450-7486: 400
  fields / recipients / types, 403 scope / role / missing HPKE flag, 404 a key
  not found, 406 encapsulation / key schedule (invalid or low-order point),
  409 state, 500 memory / DRBG. The worst-case body (5446 B) stays under 7300
  B, so msg ≤ 2048 binds.
- `POST /api/crypto/hpke/open` (OAS 7488-7588; schemas 12655-12701;
  `api_crypto.c:4538-4646`, `hem_hpke.c:816-848`): `kid` required, `ext_kid`
  for X-Wing; both private keys with the HPKE flag (without → 403; public-only
  or non-HPKE type → 400); `kdf` / `aead` / `info` / `aad` must equal the
  sealing values; `pubkey` / `kem` ignored; `enc` 1..1568 then exactly Nenc,
  `ct` 17..2064; reply {mode, suite, kem, kdf, aead, plaintext} (plaintext =
  ct − 16, wiped on the device after sending); 406 = authentication failure
  (differing ct / info / aad / suite / key, a bad or low-order DHKEM enc, the
  ML-KEM / X-Wing implicit rejection shows as a tag failure).
- Creating HPKE keys: `keymgmt/create` / `derive` with mode `HPKE` (alone)
  for SECP256R1 / 384R1 / 521R1, CURVE25519, CURVE448, MLKEM512 / 768 /
  1024; the type string carries `HPKE` (`ATT,PKEY,HPKE,CURVE25519`); import
  refuses the mode (OAS 4742-4760, 5036-5037, 11267). The classifier's
  `EHEM_KEY_MODE_HPKE` is STEP-M14-100's.

*Public API (D23)* — `include/ehem/crypto.h` (an HPKE section):
- Names: `EHEM_HPKE_KEM_P256 "DHKEM-P256"`, `EHEM_HPKE_KEM_P384`,
  `EHEM_HPKE_KEM_P521`, `EHEM_HPKE_KEM_X25519 "DHKEM-X25519"`,
  `EHEM_HPKE_KEM_X448`, `EHEM_HPKE_KEM_MLKEM512 "MLKEM512"`,
  `EHEM_HPKE_KEM_MLKEM768`, `EHEM_HPKE_KEM_MLKEM1024`, `EHEM_HPKE_KEM_XWING
  "X-Wing"`; `EHEM_HPKE_KDF_SHA256 "HKDF-SHA256"`, `EHEM_HPKE_KDF_SHA384`,
  `EHEM_HPKE_KDF_SHA512`; `EHEM_HPKE_AEAD_AES128_GCM "AES128-GCM"`,
  `EHEM_HPKE_AEAD_AES256_GCM`, `EHEM_HPKE_AEAD_CHACHA20_POLY1305
  "CHACHA20-POLY1305"`.
- Limits: `EHEM_HPKE_MSG_MAX 2048`, `EHEM_HPKE_INFO_MAX 128`,
  `EHEM_HPKE_AAD_MAX 256`, `EHEM_HPKE_TAG_LEN 16`, `EHEM_HPKE_CT_MAX 2064`,
  `EHEM_HPKE_ENC_MAX 1568`, `EHEM_HPKE_PUBKEY_MAX 1568`,
  `EHEM_HPKE_NAME_SIZE 24`.
- `typedef struct ehem_hpke_params { size_t abi_size; const char *kid; const
  char *ext_kid; const uint8_t *pubkey; size_t pubkey_len; const char *kem;
  const char *kdf; const char *aead; const uint8_t *info; size_t info_len;
  const uint8_t *aad; size_t aad_len; } ehem_hpke_params;`
  `EHEM_API void ehem_hpke_params_init(ehem_hpke_params *p);` (zeroes, stamps
  `abi_size`, validated as `ehem_init_params` is).
- `typedef struct ehem_hpke_suite { char kem[EHEM_HPKE_NAME_SIZE]; char
  kdf[EHEM_HPKE_NAME_SIZE]; char aead[EHEM_HPKE_NAME_SIZE]; uint16_t kem_id,
  kdf_id, aead_id; } ehem_hpke_suite;`
- `typedef struct ehem_hpke_sealed { ehem_hpke_suite suite; uint8_t *enc;
  size_t enc_len; uint8_t *ct; size_t ct_len; } ehem_hpke_sealed;`
  `EHEM_API ehem_rc ehem_hpke_seal(ehem_ctx *ctx, const ehem_hpke_params *p,
  const uint8_t *msg, size_t msg_len, ehem_hpke_sealed **out);`
  `EHEM_API void ehem_hpke_sealed_free(ehem_hpke_sealed *s);`
- `typedef struct ehem_hpke_opened { ehem_hpke_suite suite; uint8_t
  *plaintext; size_t plaintext_len; } ehem_hpke_opened;`
  `EHEM_API ehem_rc ehem_hpke_open(ehem_ctx *ctx, const ehem_hpke_params *p,
  const uint8_t *enc, size_t enc_len, const uint8_t *ct, size_t ct_len,
  ehem_hpke_opened **out);` `EHEM_API void
  ehem_hpke_opened_free(ehem_hpke_opened
  *o);` (zeroizes the plaintext; NULL-safe).

*Code* — new `src/proto_hpke.c` (added to the library sources in
`CMakeLists.txt`; keeps `proto_crypto.c` from growing further):
- Seal: ARG with no I/O (and no token acquisition) for NULL ctx / params /
  msg / out, an `abi_size` smaller than `sizeof(size_t)` (fields beyond the
  caller's `abi_size` read as zero / NULL), none or both recipients,
  `ext_kid` without `kid` or equal to it (ignoring case, L10), `kem` missing
  with `pubkey` or present with `kid`, malformed kid / ext_kid, msg outside
  1..2048, info > 128, aad > 256, pubkey outside 1..1568 and — for the nine
  `EHEM_HPKE_KEM_*` names — a pubkey_len that is not the KEM's Npk (the NIST
  KEMs: uncompressed or compressed length; L9), a NULL pointer with a
  length, an empty kem / kdf / aead string. An unknown kem and every kdf /
  aead are sent verbatim (the device's 400 is the authority). Body
  `{kid[,ext_kid] | pubkey,kem}[,kdf][,aead][,info][,aad],msg` (zero lengths
  omit the member). Scope: kid → `keymgmt:use:<kid>`; kid +
  ext_kid → the set `keymgmt:use:<kid> keymgmt:use:<ext_kid>`; pubkey → the
  any-token posture (`EHEM_PROTO_SCOPE_ANY`, STEP-M14-200). Parse: `mode`,
  `suite`, `kem`, `kdf`, `aead`, `enc`, `ct` required; `suite` → three
  uint16 ids (malformed → PROTOCOL); `mode` other than "base" →
  PROTOCOL; names longer than NAME_SIZE − 1 → PROTOCOL; enc / ct strict
  base64; enc 1..1568; ct_len must equal msg_len + 16 (else PROTOCOL);
  nothing left in `*out`. A 403 → SCOPE_DENIED with the detail "scope
  keymgmt:use of the recipient key missing, or the recipient key pair lacks
  the HPKE mode (create it with mode \"HPKE\")" (REQ-OPS-015's text).
- Open: ARG (no I/O, no token acquisition) for NULL ctx / params / enc / ct /
  out, a short `abi_size`, no kid, `pubkey` / `kem` set (the device would
  ignore them; refusing them stops a seal params struct being reused by
  mistake), ext_kid == kid (ignoring case), malformed kid / ext_kid, enc
  outside 1..1568, ct outside 17..2064, info > 128, aad > 256, a NULL info /
  aad with a length, an empty kdf / aead string. Body
  `{kid[,ext_kid][,kdf][,aead][,info][,aad],enc,ct}`; mode / suite / names
  checked as for seal; plaintext required, plaintext_len == ct_len − 16
  (else PROTOCOL, decoded plaintext wiped); 403 → SCOPE_DENIED with "scope
  keymgmt:use of the key missing, or the key lacks the HPKE mode (open needs
  a key created with mode \"HPKE\")"; 406 → DEVICE with "HPKE open failed:
  authentication (ct, info, aad, kdf / aead or key differ from the sealing
  side) or an invalid enc" (REQ-OPS-016's texts).
- Secret hygiene (REQ-API-014): the seal request (base64 plaintext) and the
  open response (plaintext) go through STEP-M14-190's secret path and its
  `test_secret_wire` cases if it is done, else its retrofit list.
- `implements: REQ-OPS-015` (seal), `REQ-OPS-016` (open); crypto.h header list
  gains both.

*Test support* — `tests/support/crypto_ref.*`: EC P-256 / 384 / 521 keygen,
ECDH and point decompression, X25519 keygen / DH (both backends; from
STEP-M14-220), X448 (OpenSSL only), AES-128 / 256-GCM open and
ChaCha20-Poly1305 seal / open (seal from STEP-M14-060), `ref_hmac`
(STEP-M14-210) — hence the `depends_on` STEP-M14-210 and STEP-M14-220. New
backend-free `tests/support/hpke_ref.c` / `.h` (listed in
`tests/support/CMakeLists.txt` with crypto_ref): RFC 9180 LabeledExtract /
LabeledExpand on `ref_hmac`, DHKEM ExtractAndExpand, the KEM suite ids, Base
mode seal / open, the X-Wing combiner of STEP-M14-220. Self-check: new
`tests/unit/test_hpke_ref.c` (`supports:`-tagged) runs RFC 9180 Appendix A.1
(DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base) and A.2
(ChaCha20-Poly1305) vectors, copied from the RFC text, offline — the
reference is proven before it judges the device. ML-KEM / X-Wing / X448
suites are checked externally only on OpenSSL ≥ 3.5 (the `deps-openssl`
scratch build, as in STEP-M14-220); the DHKEM X25519 / P-256 / P-384 / P-521
suites on both backends.

*Unit tests* — new `tests/unit/test_hpke.c` (`verifies: REQ-OPS-015,
REQ-OPS-016`): seal bodies byte-exact for kid, kid + ext_kid and pubkey +
kem, and with every optional member set, in the REQ's order; open bodies
`{kid, enc, ct}`, `{kid, ext_kid, enc, ct}` and with the optionals; unset
optionals and zero lengths absent; `ehem_hpke_params_init` zeroes and stamps
abi_size, `abi_size` 0 → ARG, an `abi_size` ending before `aad` leaves `aad`
unsent; the scope per recipient kind on the captured token requests (kid →
`"keymgmt:use:<kid>"`, a preceding `ehem_key_get` or seal saving the
acquisition; kid + ext_kid → the two-value array; pubkey → the most recent
cached bearer, one `keymgmt:search` acquisition with a session and an empty
cache, no Authorization header before any login and a 401 → AUTH_FAILED with
the "log in first" detail); every seal and open guard with
`fake_transport_request_count() == 0` (incl. DHKEM-X25519 with a 31-byte
key, DHKEM-P256 with 64 bytes — 65 and 33 pass — msg 0 / 2049, info 129, aad
257, kdf `""`, enc 0 / 1569, ct 16 / 2065 with 17 / 2064 sent); an unknown kem
`"DHKEM-FOO"` with a 40-byte key sent; `"0020-0001-0003"` parsed into its
ids and names; suite `"0020-0001"`, mode `"auth"`, a 25-character name,
missing enc / ct / kem / suite / plaintext, ct_len = msg_len + 15 and
plaintext_len = ct_len − 15 → PROTOCOL with `*out` NULL; 400 → ARG, 403 →
SCOPE_DENIED with the two-cause details, 404 → NOT_FOUND, 406 → DEVICE with
the open detail, 409 → STATE, 500 → DEVICE, each with http_status;
`ehem_hpke_opened_free` zeroizes the plaintext (through STEP-M14-190's free
wrapper if done) and the frees are NULL-safe.

*Live tests (virtual HEM, EHEMTEST keys; internal link for crypto_ref)* — new
`tests/integration/test_hpke_live.c` (`verifies: REQ-OPS-015, REQ-OPS-016`):
- every KEM with a key pair created with mode `HPKE` (SECP256R1 / 384R1 /
  521R1, CURVE25519, CURVE448, MLKEM512 / 768 / 1024, and the MLKEM768 +
  CURVE25519 X-Wing pair): seal with the default suite → device open → equal
  plaintext, the reply's kem name / id as expected, ct_len = msg_len + 16,
  the opened suite equal to the seal's; the X-Wing pair → kem "X-Wing",
  suite "647a-0001-0002", a 1120-byte enc; the listed type carries `HPKE`
  and the classifier reports `EHEM_KEY_MODE_HPKE`;
- DHKEM-X25519 across the 3 KDF × 3 AEAD combinations;
- seal: a CURVE25519 key pair without the HPKE flag → SCOPE_DENIED, 403, the
  detail; an ED25519 key → ARG / 400; an unknown kid → NOT_FOUND / 404;
- open: a non-HPKE CURVE25519 key pair → SCOPE_DENIED / 403; an imported
  (public-only) CURVE25519 key → ARG / 400; a 33-byte enc on the CURVE25519
  key → ARG / 400;
- boundaries msg 2048 / info 128 / aad 256 sealed and opened; msg 2049 → ARG;
- open with a different aad, info or aead, or one ct byte changed → DEVICE
  (406); the MLKEM768 HPKE key with one enc byte changed → DEVICE (406);
- `pubkey` recipient, backend-free: `ehem_key_get(kid).pubkey` of the
  CURVE25519 and the SECP256R1 HPKE keys (P-256 in its compressed 33-byte
  form) with the matching kem → each opens on the device with that kid; a
  context that never logged in → AUTH_FAILED, 401, the "log in first"
  detail;
- external: seal to a crypto_ref X25519 / P-256 key pair given as `pubkey` →
  local open through `hpke_ref`; seal to an imported X25519 public key (kid,
  no HPKE flag needed) → local open; local seal to the device HPKE key's
  public key (`ehem_key_get` pubkey; NIST points decompressed to the
  uncompressed SerializePublicKey form — the kem_context uses pkR
  uncompressed, `hem_hpke.c:508-511, 633-634`) → device open equal; the
  ML-KEM / X-Wing / X448 variants on the `deps-openssl` build only.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows for every symbol above (the
docs_coverage gate demands each name: the 15 suite macros, the 8 limits,
`ehem_hpke_params`, `ehem_hpke_params_init`, `ehem_hpke_suite`,
`ehem_hpke_sealed`, `ehem_hpke_seal`, `ehem_hpke_sealed_free`,
`ehem_hpke_opened`, `ehem_hpke_open`, `ehem_hpke_opened_free`); "Scopes"
names hpke/seal to a pubkey as an any-token endpoint.

*Exports* — append `ehem_hpke_params_init`, `ehem_hpke_seal`,
`ehem_hpke_sealed_free`, `ehem_hpke_open`, `ehem_hpke_opened_free` to
`exports_baseline_2.0.txt`.

*Difference log* — hpke/seal and open on `v1.3.1-sim` per KEM; HPKE-mode key
creation on the sim; anything the RFC 9180 reference disagrees with (with
the suite and the input lengths).

*Cross-repo* — none required; encedo-pkcs11 has no HPKE mechanism today.

*Size:* L.

**Definition of done**
- [x] `ehem_hpke_seal` / `ehem_hpke_open`, the params struct and init, the
      output types and frees, the macros, in `src/proto_hpke.c` +
      crypto.h; `implements: REQ-OPS-015 / REQ-OPS-016` tags.
      — 2026-11-27: src/proto_hpke.c + the crypto.h HPKE section; tags in
      both file headers and at the two bindings.
- [x] `test_hpke.c` green — bodies, scope per recipient, every guard with
      zero transport calls, parse and status cases (`verifies: REQ-OPS-015,
      REQ-OPS-016`).
      — 2026-11-27: test_hpke 11/11 on every leg (evidence.tests 1); 20 of
      20 mutants killed (evidence.tests 4).
- [x] `hpke_ref` + the crypto_ref additions; `test_hpke_ref.c` green on the
      RFC 9180 A.1 and A.2 vectors on both backends; tests_backend_free gate
      green.
      — 2026-11-27: test_hpke_ref 9/9 on wolfSSL 5.6.6, OpenSSL 3.0.13 and
      3.5.9 (A.1, A.2, also A.3 / A.6 and RFC 7748 X448); the gate Passed
      (evidence.tests 2).
- [x] `exports_baseline_2.0.txt` gains the five names; `./dev ci` (gcc +
      clang) and `./dev ci --openssl` green; `./dev test asan` green; gates
      green; MinGW `-fsyntax-only` clean for `src/proto_hpke.c`.
      — 2026-11-27: export_symbols Passed with the five names; gcc / clang
      50/50, OpenSSL gcc / clang 50/50, ASan 50/50, the seven gates on every
      leg, 0 warnings; MinGW clean (evidence.tests 5).
- [x] `./dev test it --virtual` (serialised), both default backends:
      `test_hpke_live` green for every KEM (device round trips, the HPKE-flag
      403, boundaries, the 406 cases, the DHKEM external checks); the ML-KEM /
      X-Wing / X448 external checks green in the `deps-openssl` build; skips
      printed.
      — 2026-11-27/28: the wolfSSL suite 28/28 and the OpenSSL suite
      28/28, test_hpke_live 8/8 in both and alone on four builds; the ML-KEM / X-Wing / X448 external checks green on the
      deps-openssl 3.5.9 build (X448 also on the two host builds), the skips
      printed on wolfSSL / OpenSSL 3.0.13 (evidence.tests 6, 7).
- [x] API-GUIDE rows for every new symbol; "Scopes" updated.
      — 2026-11-27: docs_coverage Passed; Scopes and Memory and ownership
      updated.
- [x] REQ-OPS-015 / REQ-OPS-016 criteria ticked with evidence (the
      STEP-M14-270 COVERAGE criteria and the "Physical validation
      (STEP-M14-310)" criteria stay open for those steps); difference-log
      rows added; TRACE regenerated.
      — Not ticked (2026-11-27): REQ-OPS-015 14 of 17 ticked (open: COVERAGE,
      STEP-M14-270; physical, STEP-M14-310; the live "ED25519 key → 400",
      which the virtual HEM answers with 403 — the check-order difference,
      for STEP-M14-310), REQ-OPS-016 10 of 12 (open: COVERAGE; physical);
      four difference-log rows and a run section; TRACE regeneration is the
      lead's (not run here).
- [x] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
      — 2026-11-27: ehem_hpke_seal (the plaintext request through the secret
      JSON helpers) and ehem_hpke_open (EHEM_PROTO_SECRET, the tree freed
      secret, the plaintext wiped on refusal and on free) on the 190 path;
      test_wire_hpke_seal, _seal_pubkey and _open in test_secret_wire 27/27
      (evidence.tests 3); the REQ-API-014 criteria carry the evidence — with
      this step done the REQ can go to implemented.
