---
id: STEP-M14-100
title: "Keymgmt records, limits and vocabulary — get returns the list-style record, list walks by the wire listed (slots / deleted / invalid, flags), search without the 404 remap and with pattern bounds, label 64 / descr 128 / EXTAID reserved, import 409 and the 2592 B cap, SHA1 / ECDH_RAW / HPKE / PQC in the classifier, the 24-type matrix"
milestone: M14
implements: ["REQ-KEY-001", "REQ-KEY-002", "REQ-KEY-003", "REQ-KEY-005", "REQ-KEY-006", "REQ-KEY-008", "REQ-TEST-004", "REQ-API-013", "REQ-OPS-005", "REQ-AUTH-006"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-050"]
evidence:
  commits: ["150f40c", "c20a285", "91dd2f6"]   # start; the implementation (keymgmt records, limits and vocabulary; cherry-picked from m14/100); the merge fix of test_auth_live (crossed with STEP-M14-160); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), keymgmt (`verifies: REQ-KEY-001 / 002 / 003 / 005 / 008`, REQ-API-013): tests/unit/test_keymgmt.c 76/76 (was 59; 75 before the review fix that added test_arg_refusal_clears_detail — after a device 409, an import with an empty type or NULL params, a create with a NULL label or kid_out, and a search / search_all with a NULL out or params each read EHEM_ERR_ARG, http_status 0 and their own message, never the stale 409, 0 requests; create / import / search / search_all now clear the detail as soon as ctx is non-NULL and the empty-type check calls ehem_ctx_fail; with the old import preamble restored in a scratch copy, step-m14-100/fixer-mut, the test fails at its http_status assert: 0x199 != 0). List: new test_list_envelope_counters (the 1.3.1 envelope → slots 3 / deleted 316 / invalid 1 / listed 2; no counters → slots = entries, 0 / 0; a wire listed below the entries → the entries), test_list_flags_and_bounds (flags 1, 1u<<31, ~0u, list_all 1 and 1u<<1, offset / limit 1000000000 → ARG, http 0, 0 requests; 999999999/999999999 and /list/5 sent), test_list_400_device (ARG / 400) and test_list_500_device (DEVICE / 500) replacing test_list_406_device, test_list_all_invalid_slots (listed 10 = 9 entries + invalid 1 → next /list/10/10, 15 distinct kids, slots 16), test_list_all_all_invalid_page (0 entries / listed 10 → the walk continues), test_list_all_zero_slots_ends; test_list_all_multipage_walk with an unreadable slot on page 2 (merged listed 24, slots 25, invalid 1, deleted = the latest page's); test_list_full_and_minimal_entry asserts the keymgmt:list token scope. Search: params struct everywhere; test_search_200_empty and test_search_404_not_found (NOT_FOUND / 404 on search and search_all) replacing test_search_404_empty, test_search_500_device (500 → DEVICE, 409 → STATE) replacing test_search_410_device, test_search_pattern_bounds (0 / 129 B, NULL pattern, NULL params, match 99, offset / limit 65536 → ARG, 0 requests; 128 B + 65535 / 65535 → the exact body), test_search_all_walk (10 / 3 / 0 entries → offsets 0, 10, 13; merged invalid 2 = the latest, not 5), test_search_all_no_match (200-empty). Create: 65-byte / empty / non-printable (TAB, 0x7F, UTF-8, 0x1F) labels and a 129-byte descr → ARG; 64-byte label and 128-byte descr bodies byte-exact; test_limit_macros; test_create_409_full (STATE / 409, 500 → DEVICE); test_create_raw_mode_and_sha1_body (ECDH_RAW, SHA1, ECDH_RAW,ExDSA, HPKE bodies byte-exact); test_create_extaid_reserved (EXTAID and EXTAID+32 → ARG, 0 requests; EXTAI and xEXTAID bodies). Update / import / derive guards: 65-byte label, 129-byte descr, EXTAID → ARG, 0 requests. Import: test_import_409_duplicate (STATE / 409) and test_import_status_table (400 ARG, 406 DEVICE, 500 DEVICE) replacing test_import_406_device; test_import_pubkey_cap (2593 → ARG, 0 requests; 2592 sent byte-exact); empty type → ARG. Get: test_get_asymmetric / _cert / _der_pkey / _symmetric rewritten to the 1.3.1 records (label, created, flag-set types; PKEY,GENERIC_DER pubkey only; CERT der only), new test_get_minimal and test_get_409_state_500_device. Mutation (scratchpad step-m14-100/mut: the 1.x walk by entries, the search 404 remap, 32 / 64 limits, no EXTAID check, no pubkey / search / list bounds, the 1.x get parse): 17 of 75 fail (the list walk / bounds, the max_ok, EXTAID, arg-guard, pubkey-cap, search 404 / bounds and the four get-shape tests)."
    - "2026-11-27, unit, classifier (`verifies: REQ-KEY-006`): tests/unit/test_keytype.c 6/6 — new test_fw131_flag_sets (ATT,SHA1 / SHA1 → HMAC_SHA1; ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1 → ECDH | ECDH_RAW | EXDSA, ATT | PKEY; ATT,PKEY,SECP256R1 → no mode; ATT,PKEY,HPKE,CURVE25519 → HPKE; ATT,PKEY,PQC,HPKE,MLKEM768 → HPKE, ATT | PKEY | PQC; ATT,PKEY,PQC,MLDSA65 → PQC, sig_len 3309; PQC,MLDSA44; ECDH,CURVE25519; ECDH,ExDSA,ED25519; AES256 no flag; ATT,PKEY,GENERIC_DER → DER_PKEY; CERT,GENERIC_DER → CERT; PKEY, → unknown with PKEY; ECDH_RA / HPK / PQ not tokens); test_bare_names + SHA1 (26 names); file-scope compile-time pins of every 1.x family value, HMAC_SHA1 = DER_PKEY + 1, the mode bits 1/2/4/8 and the role bits 1/2/4/8/16; test_family_str (\"SHA1\", nothing after HMAC_SHA1, the round-trip loop to HMAC_SHA1). Mutation (tokens and the SHA1 row removed): 3 of 6 fail."
    - "2026-11-27, verification matrix — run before the live runs (scratchpad step-m14-100/ci.log, ci_openssl.log, asan.log) and again on the final tree after the last source / test edit (step-m14-100/final/, matrix.rc ci=0 ci_openssl=0 asan=0, ended 10:42:13Z, 0 warning lines), same results: `./dev ci` gcc 40/40 and clang 40/40; `./dev ci --openssl` gcc 40/40 and clang 40/40; `./dev test asan` 40/40; export_symbols (names unchanged — no exported function added or removed, tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (the four limit macros, ehem_key_search_params, EHEM_KEY_MODE_ECDH_RAW / _HPKE, EHEM_KEY_ROLE_PQC indexed), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; examples/sign.c compiled on every leg. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0, step-m14-100/final/mingw.log) for src/proto_keymgmt.c, src/keytype.c, examples/sign.c, include/ehem/keymgmt.h and tests/support/ehem_test_keys.h alone, tests/unit/test_keymgmt.c, test_keytype.c, test_status_map.c, the seven changed live tests and tests/disruptive/test_keygen_matrix_live.c (the step010 cmocka.h). Re-run after the review fixes (src/proto_keymgmt.c preambles, the new unit test, the matrix shape guard, the ehem_test_keys.h comment; logs in step-m14-100/fixer/): `./dev ci` gcc 40/40 and clang 40/40, `./dev ci --openssl` gcc 40/40 and clang 40/40, `./dev test asan` 40/40, the seven gates Passed on all four ci legs, 0 warning lines, test_keymgmt 76/76 on every build; MinGW -fsyntax-only clean (failures=0) for src/proto_keymgmt.c, tests/unit/test_keymgmt.c, tests/disruptive/test_keygen_matrix_live.c, test_ext_pair_live.c, test_keymgmt_live.c and tests/support/ehem_test_keys.h alone."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`), each binary alone under the hem.lock, gcc / wolfSSL build (scratchpad step-m14-100/live/, host redacted): test_keymgmt_live 1/1 (10:17Z: 2 records held, 9 EHEMTEST AES256 created; merged total 11 = listed 11 distinct = slots 11, deleted 1221, invalid 0, each created kid once); test_keymgmt_get_live 2/2 (10:17Z and 10:18Z: get ATT,PKEY,ExDSA,ED25519 with label, descr 11 22 33 44, created / updated = the list entry's, 32-byte pubkey, no der; unknown kid NOT_FOUND / 404; keymgmt:get and keymgmt:gen → 200 asserted; the ATT,PKEY,GENERIC_DER record → 33-byte pubkey 0x02, no der; CERT,GENERIC_DER → 643-byte der 0x30, no pubkey); test_keymgmt_mutate_live 4/4 (create / list / delete / 404; a 64-char label + 128-byte descr through list and get; EXTAID → ARG http 0 locally and 400 from the device, no new kid; ATT,PKEY,SECP256R1, ATT,PKEY,ECDH,ECDH_RAW,SECP256R1, ATT,PKEY,HPKE,CURVE25519, ATT,SHA1; ED25519 + HPKE → ARG / 400, nothing stored); test_keymgmt_search_live 1/1 (exactly the key, total 4 = the storage; 128-byte prefix and suffix patterns; no match → OK, empty page); test_update_import_live — the two import functions green (duplicate → STATE / 409; ECDH via ext_kid against an ECDH_RAW device key byte-exact; u = 0 / 1 → ARG / 400; SECP256R1 + ECDH_RAW → 400; ED25519 + ECDH lists as ECDH,ExDSA,ED25519; MLKEM768 / MLDSA44 re-imported → PQC,MLKEM768 / PQC,MLDSA44, readback identical; 800-byte MLKEM512 → 400), the three update functions fail at the same assertions as at the start commit (:165 / :178 / :207 = HEAD's :151 / :164 / :193 — STEP-M14-110's); test_hmac_live 5/5 (SHA1 key: hash DEVICE / 406, verify NOT_FOUND / 404); test_ext_pair_live 1/1 (get of the pairing record → label EHEMTEST-extsim, type ECDH,CURVE25519, descr 38 B); test_sign_live 6/6."
    - "2026-11-27, keygen matrix (`verifies: REQ-TEST-004`; label disruptive — run explicitly on the virtual HEM as the DoD asks): test_keygen_matrix_live alone, `EHEM_ALLOW_DISRUPTIVE=1`, virtual-HEM EHEM_TEST_URL / EHEM_TEST_PASSPHRASE, under the hem.lock, wolfSSL build, 10:23:00-10:24:32Z (the test's clock: 89 s): 24 / 24 rows create → list → get (type = list type, label, created / updated = the list entry's, family, pubkey_len / no material) → sign + local raw verify (64 / 96 / 132 / 64 / 64 / 114 B = sig_len) → delete → get NOT_FOUND / 404 (live/matrix_wolfssl.log; the 24 strings in REQ-KEY-006). Failure injection from the scratch tree (SECP521R1 row expecting SECP384R1, 10:25:18-10:25:36Z): failed at row 3's get leg, teardown deleted the live key; a read-only list check after each run and after the full run (step-m14-100/tools/residue.c): 2 system records, 0 EHEMTEST, 0 EXTAID (deleted 1440 at the end). The other disruptive binaries were not run; no wipe / init. Re-run after the review fix that replaced the `MATRIX_LEN == 24` assert with `assert_matrix_shape` (no type or family twice, every creatable classifier family has a row; offline proof in step-m14-100/shape/shape.log — the real table 24 rows OK, a dropped SHA1 row and a doubled AES128 row each fail): the binary alone, `EHEM_ALLOW_DISRUPTIVE=1`, virtual HEM, under the hem.lock, wolfSSL build, 11:08:49-11:10:21Z (the test's clock: 89 s): 24 / 24 rows green, the same type strings and signature lengths (step-m14-100/fixer/matrix_live.log); the read-only residue check after it: 2 system records, 0 EHEMTEST, 0 EXTAID (deleted 1464)."
    - "2026-11-27, full integration run: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the hem.lock (gcc / wolfSSL, 470 s, 10:33:26-10:41:16Z; live/it_full.log, host redacted): 17 pass / 4 fail. Baseline = the same command on the start commit (exported read-only with git archive to scratchpad step-m14-100/base, 413 s, 10:26:12-10:33:10Z; live/it_base.log): 16 pass / 5 fail. test_keymgmt_get_live newly passes; every binary green in the baseline is green; the failing ones fail at the baseline's assertions (failure lines compared, live/fail_base.txt vs fail_after.txt): test_update_import_live only its three update functions (:165/:178/:207 = the baseline's :151/:164/:193, the line shift is this step's edits above them; the baseline's :268 raw-ECDH 403 is gone), test_wrap_live :129/153/246, test_logger_live :52, test_ecdh_live :124/161/195. Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-100 …)' and seven rows."
  notes: "Public API (include/ehem/keymgmt.h, D16): `ehem_key_page` gains `size_t slots` (the wire listed), `int64_t deleted`, `int64_t invalid` (field order offset, total, listed, slots, deleted, invalid, entries; listed keeps its 1.x meaning); `ehem_key_list(ctx, offset, limit, unsigned flags, out)` / `ehem_key_list_all(ctx, unsigned flags, out)` — every flags bit ARG for now (EHEM_KEY_LIST_PUBKEY is STEP-M14-240's), offset / limit > 999999999 ARG, limit 0 never in a path; new `ehem_key_search_params {pattern, pattern_len, match}` and `ehem_key_search(ctx, params, offset, limit, out)` / `ehem_key_search_all(ctx, params, out)` (STEP-M14-240 appends type / mode / with_pubkey; the doc says to zero the struct); `ehem_key_details` gains `char *label` and `int64_t created` (freed by _free); `EHEM_KEY_LABEL_MAX` 64, `EHEM_KEY_DESCR_MAX` 128, `EHEM_KEY_SEARCH_PATTERN_MAX` 128, `EHEM_KEY_PUBKEY_MAX` 2592; `EHEM_KEY_FAMILY_HMAC_SHA1` appended after DER_PKEY (26), `EHEM_KEY_MODE_ECDH_RAW` (1u<<2), `EHEM_KEY_MODE_HPKE` (1u<<3), `EHEM_KEY_ROLE_PQC` (1u<<4). REQ-KEY-005 names no constant for the reserved prefix, so `EXTAID` stays internal (KEYMGMT_RESERVED_DESCR). No exported function added or removed (exports baseline untouched). Header docs rewritten for list (statuses 400 / 409 / 500, slots), search (no 404 remap, total = the storage, bounds), get (the record, material per kind, 404 / 406 / 409 / 500), create (24 types, six modes and their per-family effect, no NIST default, 409 full → STATE), import (exact formats, X25519 check, modes, 409 duplicate → STATE, the 2592 cap — the dead-70-byte text gone), the classifier (flag order, bare names, the new bits, SHA1); the update and derive docs only got the limit / EXTAID sentences (their status paragraphs are STEP-M14-110 / 120's). Code (src/proto_keymgmt.c): parse_key_page reads listed / deleted / invalid (slots = the wire listed, else / below / above-bound → the entries); list_all advances by slots, ends on slots 0 or offset >= total, sums slots / invalid; search_one_page without the 404 remap; search_params_ok (params, pattern 1..128, match) + offset / limit <= 65535; search_all merges total / deleted / invalid from the latest page, slots = listed; shared check_label (1..64 of 0x20..0x7E, explicit range — isprint and <ctype.h> dropped) and check_descr (<= 128, EXTAID → ARG) in create / import / derive / update; import refuses an empty type and pubkey_len > 2592; parse_key_details stores label / created. src/keytype.c: the SHA1 row, ECDH_RAW / HPKE mode tokens, the PQC role token. `implements:` tags at the list (3), search (3), get, the two policy helpers, import (2) and keytype.c. In-tree callers moved: examples/sign.c, tests/support/ehem_test_keys.h (sweep; label comment), test_status_map.c, the live tests; test_keymgmt_mutate_live now links ehem_test_support (internal request path for the EXTAID device probe; tests/integration/CMakeLists.txt). Live tests: test_keymgmt_get_live (record asserts, unknown kid 404, the scope probes assert 200, the read-only DER-record function), test_keymgmt_live (tops the store up to 11 records, distinct-kid / invalid / slots == total asserts, teardown cleanup), test_keymgmt_mutate_live (+3 functions), test_keymgmt_search_live (128-byte prefix / suffix), test_update_import_live (ECDH_RAW device key, duplicate 409, random import seed via ehem_random_bytes, the new import legs — its update functions untouched), test_hmac_live (+test_direct_sha1_seed_refused), test_ext_pair_live (get label), test_keygen_matrix_live (24 rows, get-record leg, get 404 after delete instead of the list-absence walk, run time printed). Docs: API-GUIDE Getting-started call, the 'Binding remaps that stay' table without the search row, the keymgmt index (11 rows), nine 'Migrating from 1.x' rows (list signatures, page fields / walk, search signatures, search no-match / 404, labels / descrs / EXTAID, the get record, create modes / statuses, import statuses / cap, the family and bits). Difference log: seven rows + the run section. Findings: none differs from the OAS; the OAS is silent on importing material whose record was deleted — the module imports it again (no dedup across a delete), and every wire listed equalled the entries (no CRC-failed record on the module, so the slot rule is unit-proven only). Not done here: TRACE regeneration and REQ statuses (the lead's) — so the DoD box that ends 'TRACE regenerated' stays unticked; REQ-AUTH-006's last open criterion is now ticked (→ verified at the lead's regeneration); REQ-TEST-004 still holds the physical criterion (STEP-M14-310); every REQ-KEY-006 criterion is now ticked (→ verified at the lead's regeneration); REQ-API-013 keeps the cross-family ECDH leg (STEP-M14-170), the header half for update / derive / crypto / storage / system / auth and the physical criterion; REQ-OPS-005 keeps the ED25519 mode-0 leg (STEP-M14-310). docs/COVERAGE.md still states the 1.x limits and the search 404 / import 406 notes — rebuilt by STEP-M14-270. Cross-repo, not changed here: encedo-hem-tool `keys list` / `search` / `gen` / `get` and its classifier use (list / list_all flags 0, the search params struct, label 64 / descr 128, EXTAID refusal, the SHA1 family in a switch, PQC now a role bit) need the pin bump."
reopened: []
cancelled: null
---

**Goal:** the key-management bindings read and write firmware-1.3.1
records (D16): `ehem_key_get` returns the list-style record (label,
created, flag-set type, descr, pubkey or der); `ehem_key_list_all` walks by
the wire `listed` and the page reports `slots` / `deleted` / `invalid`;
search has no 404 → empty remap and bounds its pattern to 1..128 B;
create / import / derive / update take label ≤ 64 and descr ≤ 128 and refuse
the reserved `EXTAID` descr client-side; import caps the public key at
2592 B and reports a duplicate as STATE; the classifier knows SHA1,
ECDH_RAW, HPKE and PQC; and the 24-type generation matrix passes on the
virtual HEM (baseline root cause 8 and N6 / N7).

**Notes:**

*Device facts* — get: the list-style record `created`, flag-set `type`,
`label`, `descr`, `updated`, then `pubkey` or `der`, no kid (OAS
4551-4612; KeyObject 11218-11225); `PKEY,GENERIC_DER` (TLS / EPA
attestation private key) returns only `pubkey` (no private-key export, OAS
437, 4555-4557); `CERT,GENERIC_DER` returns `der`; symmetric keys metadata
only. list: `listed` counts page slots (entries + CRC-failed records), read
the next page from `offset + listed` until `offset + listed >= total`; the
envelope carries `deleted` and `invalid` (OAS 4149-4152, KeyListEnvelope
11332-11362; firmware `repo.c:3676-3704`); limit capped at 15; bad
offset/limit 400, repo failure 500, FLS / busy 409 (OAS 4140-4232). search:
no match = 200 with an empty list (OAS 4431); 404 only for a route mismatch;
410 gone (500 instead, OAS 4538-4542); the decoded pattern 1..128 B (OAS
4424); offset / limit JSON numbers 0..65535 (OAS 11437-11452). Limits:
label 1..64 printable (OAS 11397-11404), descr ≤ 128 decoded (OAS
11406-11415); a descr starting `EXTAID` → 400 in create / import / derive /
update (OAS 481-483). create: modes `ECDH`, `ExDSA`, `ECDH,ExDSA`, `HPKE`,
`ECDH_RAW`, `ECDH_RAW,ExDSA`; a NIST key without mode gets NO usage flag
(OAS 4742-4765); type `SHA1` = a 20-byte OTP seed (OAS 4757-4758); the full
user part → 409 (OAS 4784-4785). import: duplicate → 409 (OAS 5114-5118),
exact key formats and the X25519 public check → 400 (OAS 5021-5031), `HPKE`
/ `ECDH_RAW` modes → 400 (OAS 5036-5038), pubkey ≤ 2592 B (OAS 5091-5092).
Type strings: flags in the order ATT, PKEY, ECDH, ECDH_RAW, ExDSA, CERT,
PQC, HPKE, then the name (OAS 11264-11280); 24 creatable types (OAS
11417-11420).

*Public API (D16)* — `include/ehem/keymgmt.h`:
- `ehem_key_details` gains `char *label; int64_t created;` (freed by
  `ehem_key_details_free`).
- `ehem_key_page` keeps `listed` (= entries) and gains `size_t slots;
  int64_t deleted; int64_t invalid;` (`slots` = the wire `listed`; a merged
  page: slots and list-`invalid` summed, search-`invalid` the last value —
  it repeats per page — `total` / `deleted` the latest).
- `EHEM_API ehem_rc ehem_key_list(ehem_ctx *ctx, size_t offset, size_t
  limit, unsigned flags, ehem_key_page **out);` and `EHEM_API ehem_rc
  ehem_key_list_all(ehem_ctx *ctx, unsigned flags, ehem_key_page **out);` —
  every bit is ARG here; `EHEM_KEY_LIST_PUBKEY (1u << 0)` arrives with
  STEP-M14-240 (REQ-KEY-010); `offset` or `limit` above 999999999 (the
  device's path bound, OAS 4261, 4310) → ARG; limit 0 is never put in a
  path.
- `typedef struct ehem_key_search_params { const uint8_t *pattern; size_t
  pattern_len; ehem_key_search_mode match; } ehem_key_search_params;`
  `EHEM_API ehem_rc ehem_key_search(ehem_ctx *ctx, const
  ehem_key_search_params *p, size_t offset, size_t limit, ehem_key_page
  **out);` and `EHEM_API ehem_rc ehem_key_search_all(ehem_ctx *ctx, const
  ehem_key_search_params *p, ehem_key_page **out);` — STEP-M14-240 appends
  `type`, `mode`, `with_pubkey` (D16's field list; 2.0.0 is not released in
  between).
- `#define EHEM_KEY_LABEL_MAX 64`, `EHEM_KEY_DESCR_MAX 128`,
  `EHEM_KEY_SEARCH_PATTERN_MAX 128`, `EHEM_KEY_PUBKEY_MAX 2592`; the
  reserved prefix `EXTAID` (a constant if REQ-KEY-005 names one).
- Classifier: `EHEM_KEY_FAMILY_HMAC_SHA1` appended at the END of
  `ehem_key_family` (after `EHEM_KEY_FAMILY_DER_PKEY`; existing values keep
  their numbers); `#define EHEM_KEY_MODE_ECDH_RAW (1u << 2)`,
  `EHEM_KEY_MODE_HPKE (1u << 3)`, `EHEM_KEY_ROLE_PQC (1u << 4)`;
  `ehem_key_family_str` returns "SHA1".

*Code* — `src/proto_keymgmt.c`: `parse_entry` / `parse_key_page` (:121-212)
read `listed` / `deleted` / `invalid`; `ehem_key_list_all` (:322-345)
advances by the wire `listed` (fallback: the entry count when absent) and
ends on slots == 0 or offset >= total — fixing the duplicated entries and
the early stop a CRC-failed record causes today; `search_one_page`
(:838-883) drops the 404 → empty-page remap (:869-878), a 404 maps to
NOT_FOUND; `search_args_ok` (:889-902) checks pattern_len 1..128 and offset
/ limit ≤ 65535 → ARG; `KEYMGMT_LABEL_MAX 32` (:387) / `KEYMGMT_DESCR_MAX
64` (:410) → the public 64 / 128 in create (:443-450), update (:570-577),
import (:634-641) and derive (:730-754); one shared EXTAID check (descr_len
≥ 6 and the first 6 bytes `EXTAID` → ARG, no I/O) in the same four
functions — STEP-M14-110 / 120 change update's and derive's signatures and
keep the helper; import pubkey > 2592 → ARG; `parse_key_details`
(:992-1023) stores label and created. Modes stay a pass-through (no
allowlist): the docs list the six literals and their effect per family.
`src/keytype.c` (:34-61 FAMILIES, :95-115 tokens): the SHA1 family (pubkey
0, sig 0), the ECDH_RAW / HPKE / PQC tokens; bare-name parsing kept
(tolerant). `implements:` tags: REQ-KEY-001 list, REQ-KEY-002 search,
REQ-KEY-003 get, REQ-KEY-005 the limits / EXTAID helper, REQ-KEY-006
keytype.c, REQ-KEY-008 import.

*Headers* — keymgmt.h :30-93 (entry / page / list), :100-160 (create: the
label / descr bounds, modes, SHA1, 409 full → STATE), :175-215 (search: no
404 remap, `total` = all valid records, not the matches — OAS 4450-4452),
:216-257 (get record), :300-345 (import: 409 duplicate, ED25519 takes ECDH,
X25519 check, the 2592 cap — the "70-byte cap is dead code" text goes),
:405-505 (classifier).

*Unit tests* — `tests/unit/test_keymgmt.c`: get — `test_get_asymmetric` (a
1.3.1 fixture with created / label / flag-set type, OAS 4588-4596),
`test_get_cert` (CERT,GENERIC_DER, der), `test_get_der_pkey` →
PKEY,GENERIC_DER with pubkey and no der, `test_get_symmetric` (ATT,AES256 +
label); list — push_walk_page fixtures gain listed / deleted / invalid; new
`test_list_all_invalid_slots` (listed 10, 9 entries, invalid 1 → next
offset 10, no duplicate) and `test_list_all_all_invalid_page` (0 entries,
listed 10 → the walk continues); `test_list_406_device` →
`test_list_400_device` (ARG) / `test_list_500_device`; flags ≠ 0 and
offset / limit 1000000000 → ARG with zero requests, 999999999 sent; get —
404 / 406 / 409 / 500 / 403 per the table; search —
`test_search_404_empty` / `test_search_all_no_match` → 200-empty fixtures
plus a 404 → NOT_FOUND pass-through, `test_search_410_device` →
`test_search_500_device`, 400 → ARG, 409 → STATE, new
`test_search_pattern_bounds` (0 and 129 B, a NULL pattern, NULL params, an
out-of-range match → ARG with zero requests; 128 B sent), offset / limit
65536 → ARG and 65535 sent, a 3-entry page with limit 10 does not end
`ehem_key_search_all` and its merged `invalid` is the latest page's; limits —
`test_create_label_too_long` (65), `test_create_label_max_ok` (64),
`test_create_descr_too_long` (129), `test_create_descr_max_ok` (128), the
update / import / derive arg guards (big[129]); EXTAID — create / import /
derive / update with an `EXTAID…` descr → ARG, zero requests (`EXTAI` and
`xEXTAID` accepted); import — `test_import_406_device` →
`test_import_409_duplicate` (STATE) + a 406 storage case, 400 → ARG, 500 →
DEVICE, a 2593-byte pubkey → ARG and 2592 sent; create —
`test_create_409_full` (STATE), 400 / 406 / 500 per the table, a mode
`ECDH_RAW` and a type `SHA1` body byte-exact. `tests/unit/test_keytype.c`:
`SHA1` / `ATT,SHA1`; `ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1` → ECDH |
ECDH_RAW | EXDSA, roles ATT | PKEY; `ATT,PKEY,HPKE,CURVE25519` → HPKE only;
`ATT,PKEY,PQC,HPKE,MLKEM768` → HPKE, roles ATT | PKEY | PQC;
`ATT,PKEY,PQC,MLDSA65` → role PQC, `sig_len` 3309; `ECDH,CURVE25519`
(imported / pairing record) → ECDH, no role; `AES256` → no flag;
`ATT,PKEY,GENERIC_DER` → DER_PKEY; `CERT,GENERIC_DER` → CERT; `PKEY,` →
unknown with role PKEY; static assertions that every 1.x family value keeps
its number and `EHEM_KEY_FAMILY_HMAC_SHA1` is last; `test_family_str` loops
to `EHEM_KEY_FAMILY_HMAC_SHA1`. Tags `verifies: REQ-KEY-001 / 002 / 003 /
005 / 006 / 008`.

*Live tests (virtual HEM, EHEMTEST keys)* — `test_keymgmt_get_live.c`
`test_get_and_scope_probe` (:85-): the type check (:116 `"ED25519"`) → the
flag-set string / classifier family, descr == 11 22 33 44 (:125-126 pinned
"absent"), label, `created` and `updated` asserted equal to the list
entry's, a 32-byte pubkey and no der; an unknown well-formed KID → NOT_FOUND
/ 404; the keymgmt:get / keymgmt:gen probes assert 200 (OAS 4563-4566); a
read-only get of the module's `PKEY` + `GENERIC_DER` record (compressed SEC1
point 0x02 / 0x03 of 33 / 49 / 67 B, no der) and of its `CERT,GENERIC_DER`
record (der starting with an ASN.1 SEQUENCE, no pubkey), both found by type
in a list walk, nothing pinned or modified — not applicable (recorded) when
the module holds none (REQ-TEST-009). `test_keymgmt_live.c`: with at least
11 records present (the test creates `EHEMTEST` AES keys when the module
holds fewer), `ehem_key_list_all` returns every created kid exactly once,
`listed` equals the distinct kids, every entry has kid and type, `invalid
== 0` printed and asserted. `test_keymgmt_mutate_live.c`: a 64-char
EHEMTEST label and a 128-byte descr round trip through list and get; a
create through the internal request path with an `EXTAID` descr → 400 and no
new kid in the list walk; list types — SECP256R1 without mode →
`ATT,PKEY,SECP256R1`, SECP256R1 with `ECDH_RAW` →
`ATT,PKEY,ECDH,ECDH_RAW,SECP256R1`, CURVE25519 with `HPKE` →
`ATT,PKEY,HPKE,CURVE25519`, `SHA1` → `ATT,SHA1`; ED25519 with mode `HPKE` →
ARG / 400, no key created. `test_keymgmt_search_live.c`: a 128-byte descr
found by a 128-byte prefix and by a 128-byte suffix pattern; no match = OK
with an empty page. `test_update_import_live.c`
`test_import_x25519_ecdh_crosscheck` (:216-): `kid_dev` created with mode
ECDH_RAW so the raw ECDH at :268 works without the device policy (OAS
380-384; baseline N5); the duplicate import → STATE / 409 (:274-287, also
REQ-API-013's live leg) and `probe_import` (:334-341) treats 409 as the
dedup case; X25519 u = 0 / 1 → ARG / 400; a SECP256R1 import with mode
ECDH_RAW → ARG / 400; an ED25519 import with mode `ECDH` lists as
`ECDH,ExDSA,ED25519`; ML-KEM-768 and ML-DSA-44 public keys made on the
device, read, deleted and re-imported → OK, byte-identical get readback,
type with `PQC` and without `ATT` / `PKEY`; an arbitrary 800-byte MLKEM512
blob → 400 (recorded); the time-seeded import material (:207-214) gains
randomness (two runs within one second import the same key → 409).
`tests/integration/test_hmac_live.c`: `ehem_hmac` on an `EHEMTEST` SHA1 key
→ DEVICE / 406 (REQ-OPS-005's leg deferred from STEP-M14-040).
`tests/disruptive/test_keygen_matrix_live.c`: exactly the 24 create types
(SHA1 added as a symmetric row with no sign leg; the four NIST-P/K rows with
mode `ECDH,ExDSA`), the raw sign leg from STEP-M14-050, the get leg (type
equal to the list type, label, `created` / `updated` present, family and
`pubkey_len`), delete → get 404, the header text ("fw v1.2.2 vocabulary",
:56) naming firmware 1.3.1; the `disruptive` label stays (D20) and the
matrix runs explicitly here (`./dev test it -d --virtual`, or
`EHEM_ALLOW_DISRUPTIVE=1 ctest -R '^test_keygen_matrix_live$'` with the
virtual HEM's `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE`; disruptive runs on
the virtual HEM are allowed, D28), the 24 list type strings and the run time
recorded — REQ-TEST-004 (`verifies: REQ-TEST-004`). `tests/support/ehem_test_keys.h`:
the label comment (REQ-TEST-003 record).

*Docs* — API-GUIDE entries for `ehem_key_search_params`, the four limit
macros, `EHEM_KEY_MODE_ECDH_RAW`, `EHEM_KEY_MODE_HPKE`, `EHEM_KEY_ROLE_PQC`
(docs_coverage) and the SHA1 family; the keymgmt rows (:287-302: modes add
ECDH_RAW and HPKE). "Migrating from 1.x": `ehem_key_list` / `_all` gain
`flags`; `ehem_key_search` / `_all` take a params struct; the search 404
remap is gone; label 64 / descr 128; EXTAID refused; get record fields;
page fields; import duplicate → STATE; the new family value. Cross-repo:
encedo-hem-tool keys list / search / gen / get and its classifier use.

*Difference log* — the get record shape, the list counters (deleted grows
about 50 per suite run, baseline N8), search bounds, the 24 matrix type
strings, import dedup across a delete (the OAS is silent — re-probe).

*Size:* L.

**Definition of done**
- [x] get record, list walk / page fields / flags, search params / bounds /
      no 404 remap, the 64 / 128 limits, the EXTAID check, the import cap
      and the classifier vocabulary implemented; `implements:` tags at the
      six places.
- [x] Unit cases listed above green in `test_keymgmt.c` and
      `test_keytype.c` (`verifies:` REQ-KEY-001 / 002 / 003 / 005 / 006 /
      008).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_keymgmt.c` and `src/keytype.c`.
- [x] `./dev test it --virtual`: `test_keymgmt_get_live`,
      `test_keymgmt_live`, `test_keymgmt_mutate_live`,
      `test_keymgmt_search_live` green; in `test_update_import_live` the two
      import functions green (the update functions are STEP-M14-110's);
      `test_hmac_live` green with the SHA1 leg; no integration test green
      before this step fails after it.
- [x] `test_keygen_matrix_live` run explicitly on the virtual HEM
      (`./dev test it -d --virtual`): all 24 types create → list → get →
      classify → (sign + local raw verify) → delete → 404 green, at most one
      key alive, the 24 type strings and the run time recorded (`verifies:
      REQ-TEST-004`).
- [x] keymgmt.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written.
- [x] REQ-KEY-001 / 002 / 003 / 005 / 006 / 008 and REQ-TEST-004 criteria
      this step meets ticked with evidence (the create record and
      `return_pubkey` of REQ-KEY-005's statement are STEP-M14-240's,
      REQ-KEY-012; REQ-TEST-004's physical criterion STEP-M14-310's);
      the REQ-OPS-005 SHA1 leg and the REQ-API-013 import-409 leg recorded
      in those REQs' criteria with this step's evidence; difference-log rows
      added; TRACE regenerated.
      *(2026-11-27: every part but the last is done — the criteria ticked
      with evidence in REQ-KEY-001 / 002 / 003 / 005 / 006 / 008 and
      REQ-TEST-004, the two carried legs recorded in REQ-API-013 /
      REQ-OPS-005, seven difference-log rows; the TRACE regeneration and the
      REQ statuses are the lead's, so the box stays open for it.)*
- [x] Tracing (lead decision 2026-11-27): this step also carries the REQ-API-013 live leg it enables (a duplicate `ehem_key_import` → `EHEM_ERR_STATE`, http_status 409) and the REQ-OPS-005 SHA1-key leg (an HMAC verify on a SHA1 key → `EHEM_ERR_NOT_FOUND`, http_status 404, OAS 5491-5494) — both ticked here with the live run as evidence.
- [x] REQ-AUTH-006 (carried from STEP-M14-150): the label part of its live criterion — `ehem_key_get` of the EHEMTEST-extsim pairing record returns the label (with `ehem_key_details.label` from this step) — ticked; REQ-AUTH-006 → verified if nothing else is open.
