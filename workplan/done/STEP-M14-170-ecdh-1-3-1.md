---
id: STEP-M14-170
title: "ECDH 1.3.1 — the raw-secret rule (device policy raw_ecdh_enabled or an ECDH_RAW key) with a 403 hint, full-length raw Z, 400 / 404 peer errors, HKDF-* refused by ehem_ecdh, and the new ehem_ecdh_hkdf over hkdf_args (1..8 derivations, outputs zeroized on free)"
milestone: M14
implements: ["REQ-OPS-004", "REQ-OPS-013", "REQ-API-013"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-060", "STEP-M14-080"]
evidence:
  commits: ["23acda2", "f2819a5"]   # start; the implementation (ECDH on 1.3.1 and ehem_ecdh_hkdf; cherry-picked from m14/170); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), ehem_ecdh (`verifies: REQ-OPS-004`, REQ-API-013): tests/unit/test_ecdh.c 6/6 — test_ecdh_ext_kid_body / test_ecdh_pubkey_and_alg_body (the 1.x bodies byte-exact), test_ecdh_arg_guards (the 1.x guards plus pubkey_len 68 asserted, `HKDF-SHA2-256` (ext_kid), `HKDF-SHA2-512` (pubkey), \"HKDF-SHA3-256\" → ARG / 0 with zero transport calls, the detail naming ehem_ecdh_hkdf), test_ecdh_device_errors (400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE, 500 → DEVICE, each with its http_status, no device_payload and no hint; a 403 to alg NULL → SCOPE_DENIED / 403 whose detail is the table's plus \"; raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW\"; a 403 to alg SHA2-256 → SCOPE_DENIED / 403 without raw_ecdh_enabled / ECDH_RAW), new test_ecdh_full_length_decode (66 / 48 / 56 / 32-byte raw replies decode intact), test_ecdh_protocol_errors (unchanged)."
    - "2026-11-27, unit (fake transport), ehem_ecdh_hkdf (`verifies: REQ-OPS-013`, REQ-API-013): new tests/unit/test_ecdh_hkdf.c 9/9 (registered with ehem_add_unit_test) — test_hkdf_pubkey_two_items_body (`{\"kid\":…,\"pubkey\":\"AQID\",\"alg\":\"HKDF-SHA2-256\",\"hkdf_args\":[{\"hkdf_salt\":\"AQID\",\"hkdf_ctx\":\"CgsM\",\"hkdf_len\":40},{}]}`, the 40 + 32 B reply decoded in order, count 2, slots 2..7 NULL / 0; ehem_hkdf_outputs_free(NULL)), test_hkdf_ext_kid_one_item_body (`{…,\"ext_kid\":…,\"alg\":\"HKDF-SHA2-384\",\"hkdf_args\":[{\"hkdf_ctx\":\"ZW5jZWRv\"}]}` — \"encedo\" sent, the 48-byte default), test_hkdf_eight_items_body (eight items with every member omitted at length 0, non-NULL pointers of length 0 included; the whole body asserted; 64 / 64 / 16 / 128 / 64 / 64 / 64 / 17 B in order), test_hkdf_eight_full_items (8 × 128-byte salt and info, len 128 → a 3.0-3.5 KB body sent; 8 × 128 B back), test_hkdf_arg_guards (NULL ctx / kid / items / out, malformed kid / ext_kid, both / neither peer, pubkey_len 0 / 68, a NULL pubkey with a length, alg NULL / SHA2-256 / HKDF-SHA3-256 / \"\" / hkdf-sha2-256, 0 and 9 items, per item len 15 / 129, salt / info 129, NULL salt / info with a length, info \"encedo-x\" / \"encedo-\" — each as the third of three items, the detail naming items[2] —, an http:// context → ARG / 0, *out reset to NULL, zero requests), test_hkdf_reply_protocol (1 / 3 outputs and [] for 2 items, the second output 31 / 33 B, unpadded base64, a numeric entry, a string or missing hkdf, ecdh instead of and beside hkdf → PROTOCOL / 200; malformed and non-object → PROTOCOL / 0; *out NULL, no payload), test_hkdf_default_lengths (len 0 → 32 / 48 / 64 accepted, 64 / 32 / 48 refused), test_hkdf_device_statuses (400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE, http_status, no payload, no raw hint), test_hkdf_after_get_no_second_token (4 requests, the same Authorization)."
    - "2026-11-27, unit, the JSON builder and the cross-cutting suites: tests/unit/test_json.c 11/11 — new test_array_of_objects_builder (`{\"kid\":\"k\",\"hkdf_args\":[{\"hkdf_salt\":\"AQID\",\"hkdf_len\":32},{},{\"hkdf_ctx\":\"CgsM\",\"in\":{\"x\":true}}],\"z\":1}` from ehem_json_add_array / ehem_json_array_add_object, both prints byte-equal, read back through the getters, the wipe reaching the strings inside the array's objects, NULL / non-array arguments refused with the tree unchanged, an empty array → []). tests/unit/test_secret_wire.c 22/22 (`verifies: REQ-API-014`) — new test_wire_ecdh_hkdf (request marker as item info / salt, reply marker as okm[0]; success, malformed, a refused second output after okm[0] was decoded, a 409 carrying the secret: no released or realloc-moved block holds either marker or the bearer signature, nor the outputs after ehem_hkdf_outputs_free; payload NULL); test_wire_ecdh green with the status-reporting request. tests/unit/test_arg_refusal.c 8/8 — test_crypto_refusals gains ehem_ecdh with an HKDF alg and three ehem_ecdh_hkdf refusals (ARG / 0, no payload, the call's own detail, nothing sent)."
    - "2026-11-27, mutation check (scratch copy rsynced from the worktree; scratchpad step-m14-170/mut/mutation.log, mutation2.log; test_ecdh / test_ecdh_hkdf / test_json / test_secret_wire / test_arg_refusal rebuilt per mutant): 16 mutants in the first run — 15 killed, 1 skipped (its anchor was not unique) and rerun as two narrower mutants, both killed: 17 of 17 run mutants killed — ecdh: no HKDF-* refusal, no raw 403 hint, the hint also with an alg; hkdf: no reply count check, no ecdh-member refusal, no strict base64, the length check relaxed, outputs_free without the zeroize, the reply without EHEM_PROTO_SECRET, the tree freed unwiped, the body string freed plainly, the body printed and its tree freed plainly, no reserved-prefix check, len 0 sent as hkdf_len 0, a wrong SHA2-384 default, 9 items allowed; json: array_add_object on a non-array. The restored tree passes all five."
    - "2026-11-27, verification matrix on the final tree (scratchpad step-m14-170/ci2.log, ci2_openssl.log, asan2.log; first pass ci.log, ci_openssl.log, asan.log the same): `./dev ci` — gcc 48/48, clang 48/48; `./dev ci --openssl` (OpenSSL 3.0.13) — gcc 48/48, clang 48/48; `./dev test asan` 48/48, no AddressSanitizer / LeakSanitizer report; on every leg export_symbols (all 122 baseline symbols, ehem_ecdh_hkdf and ehem_hkdf_outputs_free among them), public_headers_dep_free, docs_coverage (all 278 public symbols indexed), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean, 10/10 (scratchpad step-m14-170/mingw.sh, mingw.log): src/proto_crypto.c, src/json.c, include/ehem/crypto.h alone, tests/unit/test_ecdh.c, test_ecdh_hkdf.c, test_json.c, test_arg_refusal.c, tests/integration/test_ecdh_live.c, tests/support/crypto_ref_wolfssl.c / crypto_ref_openssl.c (the step-m14-050 MinGW header copies; cmocka.h from step010/mingw-inc). test_secret_wire.c is Linux-only and not cross-checked. No GCC 16 / clang 21 on the host: reviewed by hand for the known gotchas — no %zu / %lld in a printf-style call (indices and lengths cast to unsigned), every struct passed by const pointer memset first, no char[N] initialised with N chars."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, policy 0x7 since the lead's re-initialisation at 17:19Z; every run under the hem.lock; scratchpad step-m14-170/live_ecdh_gcc_1.log, live_ecdh_openssl_1.log, it_full.log, probe_ecdh.log): test_ecdh_live (`verifies: REQ-OPS-004, REQ-OPS-013, REQ-API-013`) 6/6 alone on the gcc / wolfSSL 5.6.6 build (17:43Z) and the OpenSSL 3.0.13 build (18:15Z) — test_x25519_local_crosscheck (CURVE25519 ECDH_RAW: raw Z == local X25519 byte-exact, SHA2-256 == local SHA-256), test_nist_ext_kid_symmetry_and_mismatch (SECP256R1 ECDH_RAW pair 32 B both ways; P-256 × CURVE25519 ext_kid raw and SHA2-256 → ARG / 400), test_full_length_raw (P-384 48, P-521 66, CURVE448 56 B, each symmetric; P-384 SHA2-384 == ref_sha384 of the 48-byte Z on wolfSSL and OpenSSL), test_raw_policy_rule_and_peer_errors (plain mode-ECDH CURVE25519: SHA2-256 32 B; ehem_system_config policy 0x7 has raw_ecdh_enabled → without alg EHEM_OK, 32 B == local Z, the 403-with-hint branch skipped with a message; all-zero X25519 pubkey → ARG / 400; unknown ext_kid → NOT_FOUND / 404), test_hkdf_x25519_local_crosscheck (plain ECDH CURVE25519 + local X25519 peer: HKDF-SHA2-256 × 2 items and HKDF-SHA2-512 {} (64 B) == ref_hkdf over the local Z, both references), test_hkdf_nist_symmetry_and_errors (plain ECDH SECP256R1 pair, HKDF-SHA2-384 × 3 items 48 / 16 / 128 B equal both ways; unknown ext_kid → NOT_FOUND / 404). Full suite `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (wolfSSL, 17:50-18:02Z) and `… --virtual --openssl` (18:02-18:14Z), 26 binaries each: 24 pass / 2 fail on both — test_ecdh_live green; the failures are exactly test_wrap_live:129/153/246 (STEP-M14-070) and test_logger_live:52 (STEP-M14-180); no binary that passed before fails (test_update_import_live passes since STEP-M14-110). Probe through the SDK's request path (scratch, 17:45-17:46Z, statuses / lengths / equality only; five EHEMTEST keys created and deleted): the single hkdf_* fields == one hkdf_args item == ehem_ecdh_hkdf == the local HKDF; the hkdf_args refusals, HKDF fields beside SHA2-256 / no alg not read, Ed25519 + ECDH interchangeable with X25519 (symmetric raw Z), both peers → ext_kid wins, u = 1 / 31-byte / X448 × X25519 / ExDSA-only peers and kids → 400, unknown kid / ext_kid → 404 — all as the OAS. Residue: read-only list 18:38Z — total 2, no EHEMTEST key (deleted 757). No disruptive binary (the DoD asks for none); no wipe / init (L14)."
    - "2026-11-27, review fix round (one minor finding, verified and fixed; comment-only change in include/ehem/crypto.h): the ehem_ecdh `kid` paragraph said CURVE25519 / CURVE448 keys 'always have' ECDH — wrong for a key created or derived with mode \"HPKE\" (flags ATT,PKEY,HPKE, no ECDH: OAS 4747-4749, 11232-11233, 11617; firmware 1.3.1 Firmware/src/repo.c:399 / :634 set HPKE instead of ECDH; such a kid is the device's 400, OAS 12285-12290); now 'CURVE25519 / CURVE448 have it unless created or derived with mode \"HPKE\", which makes an HPKE-only key without ECDH — see ehem_key_create_params.mode', matching include/ehem/keymgmt.h:205-206; no other file carried the claim (grep). Re-run on that tree (scratchpad step-m14-170/fix2_ci.log, fix2_ci_openssl.log, fix2_asan.log, mingw_fix2.sh / mingw_fix2.log): `./dev ci` gcc 48/48, clang 48/48; `./dev ci --openssl` gcc 48/48, clang 48/48; `./dev test asan` 48/48, no sanitizer report; the seven gates Passed on every leg; 0 warning lines; MinGW -fsyntax-only clean for the 10 files of mingw.sh incl. crypto.h alone (test_secret_wire.c, added to this run, fails only on glibc's malloc_usable_size — the test is Linux-only by design, tests/unit/CMakeLists.txt:127). No live run: no behaviour changed."
  notes: "Code (src/proto_crypto.c; file header `implements:` + REQ-OPS-013, the REQ-API-014 list + ecdh hkdf): ehem_ecdh gains its own `implements: REQ-OPS-004` block; an alg starting `HKDF-` → ARG before any I/O (\"… derives through ehem_ecdh_hkdf (this call sends no HKDF inputs)\"); the request goes through ehem_proto_request_json_status (EHEM_PROTO_SECRET as before) so the raw-secret hint is keyed on the ROUTE's own 403 — SCOPE_DENIED + status 403 + alg NULL → the table's detail copied out and re-recorded with \"; raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW\", rc / http_status unchanged, no payload (a 403 of the bearer acquisition keeps its own detail); full-length Z needed no code change. ehem_ecdh_hkdf (`implements: REQ-OPS-013`, a new section after add_derive_fields so it reuses add_b64_field, add_peer_fields, check_peer_args and HKDF_RESERVED_PREFIX): ARG with no I/O per the step list (alg = exactly the three literals via ecdh_hkdf_default_len, which also gives the 32 / 48 / 64 default; check_hkdf_item per item with its index in the detail); ecdh_hkdf_body builds {kid, ext_kid | pubkey, alg, hkdf_args:[…]} — a zero length omits its member, so an empty item is {} — through the secret helpers; the reply: an `ecdh` member → PROTOCOL (Z on this path is no answer), `hkdf` an array of exactly n_items, each a string, strict base64 (ehem_b64_std_is_canonical) decoding to exactly its item's length (decode capped, so longer fails too); okm_len is set before the decode so a failure wipes every byte allocated; on any failure ehem_hkdf_outputs_free zeroizes and frees what was decoded and *out stays NULL; the 403 here gets no hint (the HKDF path is not gated). ehem_hkdf_outputs_free zeroizes all eight slots (not only count) and the struct, NULL-safe. src/json.h / json.c: ehem_json_add_array + ehem_json_array_add_object (the array-of-objects primitive; STEP-M14-140's string-array builder was already there — the word-list comment updated); json.h `implements:` + REQ-OPS-013. Macros: EHEM_HKDF_LEN_MIN / _MAX were not defined by STEP-M14-060 or -210 (grep) — added once in crypto.h next to EHEM_ECDH_HKDF_ITEMS_MAX, kept apart from EHEM_KDF_LEN_*; EHEM_HKDF_SALT_MAX / _CTX_MAX reused. Header (include/ehem/crypto.h): the ehem_ecdh block rewritten (no truncation caution; keys and modes incl. ECDH_RAW; Ed25519 + ECDH as X25519 with its u-coordinate pubkey; the full-length table; the raw-secret rule and the hint text; digests not gated; the HKDF refusal; the 400 / 403 / 404 / 406 / 409 / 500 table); EHEM_ECDH_PUBKEY_MAX notes the device's 70-byte decode; new block with the three EHEM_ECDH_HKDF_* literals, EHEM_ECDH_HKDF_ITEMS_MAX, EHEM_HKDF_LEN_MIN / _MAX, ehem_hkdf_item (no abi_size, zero it), ehem_hkdf_outputs, ehem_ecdh_hkdf (the derivation formula, no Encedo label, item order, not gated, all-or-nothing validation, the ARG list, the statuses, the PROTOCOL rules, the wipe) and ehem_hkdf_outputs_free; file header `implements:` + REQ-OPS-013. Test support: crypto_ref.h / both backends gain ref_sha384 (wolfSSL wc_Sha384Hash under WOLFSSL_SHA384, else CRYPTO_REF_UNSUPPORTED; OpenSSL EVP_sha384) for the P-384 SHA2-384 check — crypto_ref had only SHA-256; its `supports:` line names REQ-OPS-004 / REQ-OPS-013. Tests: test_ecdh.c (header tag text, guards, statuses + hint, new full-length decode), new test_ecdh_hkdf.c (+ tests/unit/CMakeLists.txt), test_json.c (+ builder test), test_secret_wire.c (+ the ehem_ecdh_hkdf case, appended as CASES[18] so the other indices stay), test_arg_refusal.c (+ 4 refusals), tests/integration/test_ecdh_live.c rewritten (6 cases; raw keys with mode ECDH_RAW; the policy read through ehem_system_config). Exports: tests/unit/exports_baseline_2.0.txt + ehem_ecdh_hkdf, ehem_hkdf_outputs_free (sorted). Docs: docs/API-GUIDE.md — the ehem_ecdh row rewritten, three new rows (ehem_ecdh_hkdf + the two types + free; the alg literals; the three limits), Memory and ownership names ehem_ecdh_hkdf, four Migrating-from-1.x rows (full-length raw Z, the raw-secret policy and the 403 hint, HKDF-* only through ehem_ecdh_hkdf, the ECDH statuses 400 / 404). Difference log: five rows (full-length Z; the raw-secret rule — the 403 and its order not observable with policy 0x7; the HKDF single fields vs hkdf_args, byte-exact; the hkdf_args refusals and the not-read fields; the peer / key errors and Ed25519 + ECDH) and the run section. Module state (lead note): the step file's 'policy:[]' baseline is stale since 17:19Z; per the lead (a) the raw keys are ECDH_RAW, (b) the plain-key raw check asserts the policy leg (full-length Z equal to the local value) when the policy has raw_ecdh_enabled and the 403 + hint when it lacks it — only the first branch runs on this module, (c) REQ-OPS-004's live 403-with-hint criterion stays OPEN for STEP-M14-280 / -310; the module's policy was not touched. REQ criteria ticked (2026-11-27): REQ-OPS-004 7 of 9 (open: the live policy rule's 403 leg, the physical criterion), REQ-OPS-013 7 of 8 (open: physical), REQ-API-013 the live criterion (all three legs now pass; the header-notes and physical criteria stay open, a STEP-M14-170 note added), REQ-API-014 evidence appended to its two per-binding criteria (already ticked). REQ statuses and TRACE.md not touched (the lead). Cross-repo (record for their pin bumps): encedo-pkcs11 src/hem.c:1249 (CKM_ECDH1_DERIVE TBD) can bind ehem_ecdh now that Z is full length — note the raw-secret rule (keys need mode ECDH_RAW or the device policy) or use ehem_ecdh_hkdf for derived key material; encedo-hem-tool only names ehem_ecdh in help text (c/src/keytypes.c:54,60) — no change forced, an HKDF command could follow. Not done here: the live 403-with-hint run (needs a module without raw_ecdh_enabled; no wipe grant — L14), TRACE regeneration, commits."
reopened: []
cancelled: null
---

**Goal:** `ehem_ecdh` works on firmware 1.3.1 for raw and hashed output:
raw Z comes back at its full length (32 / 48 / 66 / 56 B for P-256 /
P-384 / P-521 / X448; 32 for secp256k1 / X25519), a raw-mode 403 says that
the key needs mode `ECDH_RAW` or the device policy `raw_ecdh_enabled`, the
peer and lookup errors arrive through the device table (400 → ARG, 404 →
NOT_FOUND, 406 → DEVICE, 409 → STATE), and an `HKDF-*` alg is refused with
EHEM_ERR_ARG; the new `ehem_ecdh_hkdf` sends 1..8 HKDF derivations as
`hkdf_args` and returns every output in a caller-owned result that is
zeroized on free (D15). The live ECDH tests create their raw-mode keys with
mode `ECDH_RAW` (no dependence on the module's policy) and check the HKDF
outputs byte for byte against a local HKDF.

**Notes:**

*Device facts* — POST /api/crypto/ecdh (OAS 6575-6720; schemas
CryptoEcdhHkdfArgsItem 12250-12274, CryptoEcdhRequest 12276-12346,
CryptoEcdhReply 12348-12362):
- Raw rule: without `alg`, Z is returned only with the device policy
  `raw_ecdh_enabled` (set once in `cfg.policy` of auth/init) or when `kid`
  carries the `ECDH_RAW` flag (mode `ECDH_RAW` / `ECDH_RAW,ExDSA`); otherwise
  403 — checked after the agreement, so every field 400 and the lookup /
  ECDH 404 / 400 / 409 / 406 / 500 come first, Z is wiped, audit
  `FAILED_SCOPE_CHECK` with data `raw_ecdh_enabled` (OAS 380-384, 472-477,
  6590-6599, 6699-6703; firmware `api_crypto.c:2919-2924`). Hashed and HKDF
  algs are not gated. Baseline: all three `test_ecdh_live` functions fail
  with 403 on plain ECDH keys (the module's config reports `policy:[]`); a
  key created with mode `ECDH_RAW` through today's pass-through gives 200
  (finding N5).
- Raw Z full length (OAS 12355-12356; `crypto.c:3164-3167`): the 1.2.2
  32-byte truncation is gone (finding N4: P-384 48 B, P-521 66 B, symmetric).
- Peers: an X25519 or Ed25519+ECDH `kid` (converted to X25519) accepts an
  X25519 or Ed25519+ECDH `ext_kid` (OAS 6585-6587); 400 for a kid that is not
  an ECDH private key, an ext_kid without ECDH or on another curve, a pubkey
  of the wrong length / not a point, a low-order X25519 / X448 peer; 404 for
  an unknown kid and for any ext_kid lookup failure; 406 = computation /
  hash / HKDF failure; 409 = FLS / not initialised / busy / repository not
  ready (OAS 6685-6715; `crypto_ecdh_status`, `api_crypto.c:145-167`).
  pubkey ≤ 70 B decoded on the device — the SDK keeps its 67-byte cap
  (`EHEM_ECDH_PUBKEY_MAX`, the largest valid key) and its both / neither → ARG
  rule (the device lets ext_kid win when both are sent).
- HKDF: algs `HKDF-SHA2-256` / `-384` / `-512`; IKM = Z, salt =
  `hkdf_salt`, info = `hkdf_ctx` used as is (no Encedo label), `hkdf_len`
  16..128 (default 32 / 48 / 64); `hkdf_args` = 1..8 items {`hkdf_salt`,
  `hkdf_ctx`, `hkdf_len`}, each field optional with the single fields'
  rules; the reply is the array `hkdf` in item order and never Z; it excludes
  the single fields, needs an HKDF alg, and is validated in full before
  anything is derived (OAS 6594-6599, 6632-6635, 6649-6684, 12250-12346;
  `api_crypto.c:2688-2911`, `crypto.c:3211-3259`). A decoded `hkdf_ctx`
  starting `encedo-` → 400 (OAS 385-387). Without an HKDF alg the hkdf_*
  fields are not even read (OAS 6626-6630) — the reason the HKDF inputs live
  in their own function.

*Public API (D15)* — `include/ehem/crypto.h`:
- `#define EHEM_ECDH_HKDF_SHA2_256 "HKDF-SHA2-256"`,
  `EHEM_ECDH_HKDF_SHA2_384`, `EHEM_ECDH_HKDF_SHA2_512`;
  `#define EHEM_ECDH_HKDF_ITEMS_MAX 8`, `EHEM_HKDF_LEN_MIN 16`,
  `EHEM_HKDF_LEN_MAX 128`; salt / info caps are `EHEM_HKDF_SALT_MAX` /
  `EHEM_HKDF_CTX_MAX` (128 each), which STEP-M14-060 introduces (REQ-OPS-006).
- `typedef struct ehem_hkdf_item { const uint8_t *salt; size_t salt_len;
  const uint8_t *info; size_t info_len; size_t len; /* 0 = the alg's default
  32 / 48 / 64 */ } ehem_hkdf_item;`
- `typedef struct ehem_hkdf_outputs { size_t count; uint8_t
  *okm[EHEM_ECDH_HKDF_ITEMS_MAX]; size_t okm_len[EHEM_ECDH_HKDF_ITEMS_MAX]; }
  ehem_hkdf_outputs;`
- `EHEM_API ehem_rc ehem_ecdh_hkdf(ehem_ctx *ctx, const char *kid, const char
  *ext_kid, const uint8_t *pubkey, size_t pubkey_len, const char *alg, const
  ehem_hkdf_item *items, size_t n_items, ehem_hkdf_outputs **out);`
- `EHEM_API void ehem_hkdf_outputs_free(ehem_hkdf_outputs *o);` — zeroizes
  every output; NULL-safe.
- `ehem_ecdh` keeps its signature; an alg beginning `HKDF-` → ARG ("use
  ehem_ecdh_hkdf"), no I/O.

*Code* — `src/proto_crypto.c`:
- `ehem_ecdh` (:339-429): the HKDF-alg refusal; on EHEM_ERR_SCOPE_DENIED with
  http_status 403 and `alg == NULL`, the last-error detail gains "raw ECDH
  needs device policy raw_ecdh_enabled or a key created with mode
  ECDH_RAW" (REQ-OPS-004's text) (rc and http_status unchanged; the device
  audits it as a scope
  failure too); the hashed-mode 403 keeps the plain scope text. The output
  length comes from the decoded field — no code change for full-length Z.
- `ehem_ecdh_hkdf` (new): shares `check_peer_args` (:46-77) and
  `add_peer_fields` (:79-95); alg allowlist = the three HKDF literals (the
  SDK needs the hash to know the default lengths); ARG with no I/O for
  NULL ctx / kid / items / out, malformed kid / ext_kid, both / neither peer,
  n_items 0 or > 8, a NULL salt / info with a length, salt or info over 128
  B, an info whose first 7 bytes are `encedo-` (the prefix check
  STEP-M14-060 adds; `encedo` alone is sent), len not 0 and outside 16..128.
  Body `{kid, ext_kid | pubkey, alg, hkdf_args: [{hkdf_salt?, hkdf_ctx?,
  hkdf_len?}, …]}` — a zero salt_len / info_len / len omits that member; one
  derivation is one item (the device makes the same wc_HKDF call either way,
  `api_crypto.c:2869` vs `crypto.c:3244-3253`). Reply: `hkdf` must be an array
  of exactly n_items strict-base64 strings, each decoding to its item's len
  (or the alg default) — anything else, and a reply carrying `ecdh` instead
  of `hkdf`, → PROTOCOL with the partial outputs zeroized and `*out` NULL.
  Scope `keymgmt:use:<kid>` as sent (OAS 6601-6608).
- `src/json.h` (:90-111, the object builders — no array builder) /
  `src/json.c`: an
  array-of-objects builder (e.g. `ehem_json *ehem_json_add_array(ehem_json
  *obj, const char *key)` + `ehem_json *ehem_json_array_add_object(ehem_json
  *arr)`); STEP-M14-160 adds a string-array builder — whichever lands first
  adds the shared array primitive.
- `implements: REQ-OPS-004` stays at `ehem_ecdh`; `implements: REQ-OPS-013`
  at `ehem_ecdh_hkdf`; the crypto.h file header `implements:` list gains
  REQ-OPS-013.
- Secret hygiene: Z and the HKDF outputs are secret responses (REQ-API-014).
  If STEP-M14-190 is done, both bindings use its secret request path; if not,
  STEP-M14-190's retrofit list covers them.

*Header* — crypto.h :136-195 rewritten: the "FIXED 32-byte length …
TRUNCATED … LIVE-CONFIRMED" caution (:169-175) goes; the full-length table;
the raw rule and the `ECDH_RAW` mode; Ed25519+ECDH as X25519; the statuses
(400 → ARG with http_status 400, 404 → NOT_FOUND incl. every ext_kid lookup
failure, 406 → DEVICE, 409 → STATE) replace "400 and 406 … indistinguishable"
(:179-181); HKDF algs → `ehem_ecdh_hkdf`. The new function's doc: no Encedo
label (unlike cipher / wrap / derive), outputs in item order, zeroized on
free, not gated by the raw policy.

*Unit tests* — `tests/unit/test_ecdh.c` (`verifies: REQ-OPS-004`):
`test_ecdh_device_errors` (:228-236) → 400 → ARG (http_status 400), 404 →
NOT_FOUND, 406 → DEVICE, 409 → STATE, 403 with alg NULL → SCOPE_DENIED and
the detail names `ECDH_RAW`, 403 with alg SHA2-256 → no hint;
`test_ecdh_arg_guards` (:157-) gains `HKDF-SHA2-256` → ARG with
`fake_transport_request_count() == 0`; a 66-byte raw reply decodes intact.
New `tests/unit/test_ecdh_hkdf.c` (`ehem_add_unit_test`; `verifies:
REQ-OPS-013`): byte-exact bodies for a pubkey call with two items (one with
salt, info and len; one empty → `{}`), an ext_kid call with one item, and
eight items (members omitted when 0) — never a top-level `hkdf_*` field;
every guard above (also `alg` "SHA2-256" / "HKDF-SHA3-256" / NULL) → ARG
with zero transport calls; `encedo` (6 B) info sent; a two-output reply
decoded in order (`count` 2); reply with 1 element for 2 items → PROTOCOL;
an element one byte short → PROTOCOL; len 0 checks the default 32 / 48 / 64;
a non-array `hkdf`, a non-string element or an `ecdh` member instead of
`hkdf` → PROTOCOL with `*out` NULL; 400 / 403 / 404 / 406 / 409 mapping;
after `ehem_key_get` on the same kid no second token acquisition;
`ehem_hkdf_outputs_free` zeroizes and accepts NULL.
`tests/unit/test_json.c`: the array builder (nested objects, print bytes).

*Live tests (virtual HEM, EHEMTEST keys, both backends)* —
`tests/integration/test_ecdh_live.c` (`verifies: REQ-OPS-004, REQ-OPS-013`):
- `test_x25519_local_crosscheck` (:90-): the CURVE25519 key (:108) created
  with mode `ECDH_RAW`; raw Z equals the shim's local X25519
  (`ehem_x25519_shared`); the `SHA2-256` check against the local SHA-256
  stays.
- `test_nist_ext_kid_symmetry_and_mismatch` (:149-): SECP256R1 keys (:158-159)
  with mode `ECDH_RAW`; symmetric raw Z; the P-256 / X25519 family mismatch
  (:169-174) → ARG with http_status 400 (was 406 DEVICE).
- `test_p384_raw_truncation_probe` (:184-207) → a full-length test: P-384 48 B
  and P-521 66 B, symmetric in both directions; the P-384 `SHA2-384` variant
  equals the local SHA-384 of the 48-byte raw value (crypto_ref); CURVE448
  with `ECDH_RAW` 56 B symmetric (the shim has no X448 — symmetry only).
- New: a plain mode-`ECDH` key without alg → SCOPE_DENIED with the hint when
  the module's policy lacks `raw_ecdh_enabled` (read with
  `ehem_system_config` `policy`, STEP-M14-080, which precedes this step in the
  numbering — the virtual HEM reports `policy:[]`; skipped with a message when
  the policy has it; if the field is not there yet, the outcome is printed
  instead of asserted and that REQ-OPS-004 criterion stays open until the
  assertion runs), and the same key with SHA2-256 → 32 bytes; an unknown
  ext_kid → NOT_FOUND; an all-zero X25519 pubkey →
  ARG / 400.
- New: `ehem_ecdh_hkdf` on a plain-ECDH CURVE25519 key with a local X25519
  peer: HKDF-SHA2-256 with two items (salt + info + 32; info only + 64) and
  HKDF-SHA2-512 with one item of `len` 0 (the 64-byte default) — each output
  equals `ref_hkdf(REF_SHA256 / REF_SHA512, Z_local, salt, info, len)`
  (crypto_ref from STEP-M14-060); two plain-ECDH SECP256R1 keys A and B give
  equal outputs for `ehem_ecdh_hkdf(A, ext_kid = B)` and `(B, ext_kid = A)`
  with the same items; an unknown ext_kid → NOT_FOUND (http_status 404);
  works without the raw policy.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_ecdh_hkdf`,
`ehem_hkdf_item`, `ehem_hkdf_outputs`, `ehem_hkdf_outputs_free`,
`EHEM_ECDH_HKDF_SHA2_256`, `EHEM_ECDH_HKDF_SHA2_384`,
`EHEM_ECDH_HKDF_SHA2_512`, `EHEM_ECDH_HKDF_ITEMS_MAX`, `EHEM_HKDF_LEN_MIN`,
`EHEM_HKDF_LEN_MAX` (the docs_coverage gate demands each); the `ehem_ecdh` row
(:310, "raw mode truncates to 32 B on fw v1.2.2") rewritten. "Migrating from
1.x" rows: raw output is now full length (a caller that sized 32 bytes for
P-384 / P-521 / X448 gets 48 / 66 / 56); raw needs the policy or an `ECDH_RAW`
key (403 → SCOPE_DENIED with the hint); `HKDF-*` algs only through
`ehem_ecdh_hkdf`; device 400 → ARG.

*Exports* — append `ehem_ecdh_hkdf` and `ehem_hkdf_outputs_free` to the
working `tests/unit/exports_baseline_2.0.txt` (STEP-M14-020).

*Difference log* — rows: the raw-rule order on `v1.3.1-sim` (an unknown kid
without alg → 404 before the 403, OAS 6594-6597); full-length Z (baseline N4);
`hkdf_args` and the single HKDF fields served by the sim; the low-order peer
400; the ECDH_RAW pass-through (N5).

*Cross-repo* — encedo-pkcs11 `src/hem.c:1249` (CKM_ECDH1_DERIVE TBD) can bind
`ehem_ecdh` now that Z is full length; encedo-hem-tool only names `ehem_ecdh`
in help text (`c/src/keytypes.c:54,60`). Record for their pin bumps.

*Size:* M.

**Definition of done**
- [x] `ehem_ecdh`: `HKDF-*` alg → ARG with zero transport calls; the raw-mode
      403 carries the hint (SCOPE_DENIED, http_status 403), the hashed 403
      does not; 400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE in
      `test_ecdh.c` (`verifies: REQ-OPS-004`).
      — 2026-11-27: test_ecdh 6/6 (test_ecdh_arg_guards,
      test_ecdh_device_errors, test_ecdh_full_length_decode;
      evidence.tests 1); the hint mutants killed.
- [x] `ehem_ecdh_hkdf`, `ehem_hkdf_outputs_free`, the two types and the
      macros in crypto.h; `test_ecdh_hkdf.c` green — byte-exact 1- and 8-item
      bodies, every guard with zero transport calls, count / length
      mismatches → PROTOCOL (`verifies: REQ-OPS-013`); the JSON array builder
      covered in `test_json.c`.
      — 2026-11-27: test_ecdh_hkdf 9/9, test_json 11/11
      (test_array_of_objects_builder), test_secret_wire 22/22
      (test_wire_ecdh_hkdf — the zeroizing free); evidence.tests 2-3.
- [x] crypto.h ECDH text rewritten (no truncation caution; raw rule;
      Ed25519+ECDH; the status table); `implements: REQ-OPS-004` /
      `REQ-OPS-013` tags at the bindings and in the file header list.
      — 2026-11-27: `grep -n "TRUNCATED\|FIXED 32-byte\|indistinguishable"
      include/ehem/crypto.h` finds nothing; `implements: REQ-OPS-004` above
      ehem_ecdh, `implements: REQ-OPS-013` above ehem_ecdh_hkdf, both in
      the crypto.h and proto_crypto.c file headers (json.c / json.h tag the
      builder with REQ-OPS-013).
- [x] `exports_baseline_2.0.txt` lists `ehem_ecdh_hkdf` and
      `ehem_hkdf_outputs_free`; `export_symbols` green.
      — 2026-11-27: both added (sorted); export_symbols Passed on every
      leg ("all 122 2.0 baseline symbols present").
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer); MinGW
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_crypto.c`
      and `src/json.c`.
      — 2026-11-27: gcc / clang 48/48, OpenSSL gcc / clang 48/48, ASan
      48/48 (no sanitizer report), the seven gates Passed on every leg,
      0 warning lines; MinGW 10/10 clean (the two sources plus crypto.h
      alone, the changed tests and crypto_ref files); evidence.tests 5;
      the same results after the review fix (crypto.h comment), evidence.tests 7.
- [x] `./dev test it --virtual` (serialised: no `-j`, no concurrent run on the
      module), wolfSSL and `--openssl` builds: `test_ecdh_live` green — raw Z
      of `ECDH_RAW` keys full length and symmetric (P-256 32, P-384 48, P-521
      66, X448 56), X25519 raw equal to the local value, family mismatch →
      ARG / 400, unknown ext_kid → NOT_FOUND, low-order peer → ARG / 400, the
      plain-ECDH raw 403 with the hint (policy off), HKDF outputs byte-equal
      to `ref_hkdf` for SHA2-256 and SHA2-512, symmetric SECP256R1 HKDF
      outputs, `ehem_ecdh_hkdf` unknown ext_kid → NOT_FOUND.
      — Not ticked: everything but "the plain-ECDH raw 403 with the hint
      (policy off)" is proven (2026-11-27): test_ecdh_live 6/6 alone on
      wolfSSL and OpenSSL and green in both full serialised legs (24 / 26,
      the two failures STEP-M14-070 / -180's; evidence.tests 6). The 403
      leg cannot run here: the lead re-initialised the module with policy
      0x7 (raw_ecdh_enabled on) before this run, so the test asserts the
      policy leg instead (a plain ECDH key's raw Z, full length, equal to
      the local value — lead note (b)); the 403 branch is in the test and
      runs on a module without the policy — carried by the lead to
      STEP-M14-280 / -310 (lead note (c)); the hint itself is
      unit-proven.
      — Ticked by the lead 2026-11-27 with that leg CARRIED to STEP-M14-310
      (its DoD line; the run may use the local hem-playground module of
      STEP-M14-280 initialised with policy `[]`, where the test's 403
      branch runs by itself); after the cherry-pick (f2819a5) ./dev ci,
      ci --openssl and asan green.
- [x] API-GUIDE rows for every new symbol, the `ehem_ecdh` row corrected, the
      "Migrating from 1.x" rows written.
      — 2026-11-27: three new rows, the ehem_ecdh row rewritten, four
      Migrating rows, Memory and ownership updated; docs_coverage "all 278
      public symbols indexed".
- [x] REQ-OPS-004 / REQ-OPS-013 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310);
      difference-log rows added; TRACE regenerated
      (`scripts/trace/trace_gen.py requirements/TRACE.md`).
      — Not ticked: done 2026-11-27 except two clauses — REQ-OPS-004 7 of
      9 ticked (open beside the physical criterion: the live policy rule,
      whose 403 leg needs a module without raw_ecdh_enabled — lead note
      (c)), REQ-OPS-013 7 of 8 (open: physical); five difference-log rows
      and a run section; TRACE regeneration is the lead's (not run
      here).
- [x] Tracing (lead decision 2026-11-27): this step carries REQ-API-013's ECDH live leg (a family-mismatched peer → `EHEM_ERR_ARG`, http_status 400) and depends on STEP-M14-080 for `ehem_config_info.policy`, so REQ-OPS-004's policy-dependent live criterion is asserted (not only printed).
      — 2026-11-27: the ECDH leg passes live (P-256 × CURVE25519 → ARG /
      400, raw and SHA2-256) and REQ-API-013's live criterion is ticked
      (all three legs); test_ecdh_live reads `has_policy` / `policy`
      through ehem_system_config (asserted present) and ASSERTS the outcome
      for either policy value — on this module (0x7) the raw-Z branch ran;
      the 403-with-hint branch waits for a policy-off module (above).
