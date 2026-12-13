---
id: STEP-M14-240
title: "Keymgmt extras — EHEM_KEY_LIST_PUBKEY (/list/{o}/{l}/pubkey, entry pubkey, the PQC page cut), search filters type / mode and with_pubkey, and the record create / derive return (record_out + return_pubkey)"
milestone: M14
implements: ["REQ-KEY-010", "REQ-KEY-011", "REQ-KEY-012", "REQ-KEY-002", "REQ-KEY-005", "REQ-KEY-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-110", "STEP-M14-120", "STEP-M14-080"]
evidence:
  commits: ["3d7e256", "6ec6723", "94b3375"]   # start; the implementation (keymgmt extras; cherry-picked from m14/240); the lead's policy-off runs on a fresh local playground module; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), tests/unit/test_keymgmt.c 103/103 (was 89) on every build (`verifies: REQ-KEY-010, REQ-KEY-011, REQ-KEY-012` added to its header). REQ-KEY-010: new test_list_pubkey_path (EHEM_KEY_LIST_PUBKEY: offset 0 / limit 0 → /api/keymgmt/list/0/15/pubkey, 7 / 5 → /list/7/5/pubkey, 5 / 0 → /list/5/15/pubkey, GET + bearer, scope keymgmt:list; the walk → /list/0/10/pubkey, /list/10/10/pubkey; entries of a plain page NULL / 0), test_list_pubkey_entry_decode (a 33-byte P-256 point and a 1184-byte ML-KEM-768 key byte-exact; AES256 and CERT,GENERIC_DER NULL / 0; an undecodable and an empty pubkey NULL / 0 with the page OK and the next entry decoded), test_list_all_pubkey_pqc_cut (pages listed 3 / 5 / 2 against the walk's 10 → requests at offsets 0, 3, 8; all 10 entries merged with their keys; the flag | 2 → ARG, 0 requests); test_list_flags_and_bounds updated (the flag == 1; other bits alone or with the flag → ARG, 0 requests). REQ-KEY-011: new test_search_type_mode_body (byte-exact: none = REQ-KEY-002's body, type only, mode only, with_pubkey only, all three; GENERIC_DER / an empty mode / unknown names sent verbatim; search_all carries the filter on every page), test_search_filter_device_400 (an empty-bodied 400 for type / mode / GENERIC_DER → ARG / 400, page NULL, search and search_all), test_search_pubkey_decode (P-384 49 B and X448 56 B decoded, AES NULL, an undecodable one NULL; search_all over a first page of 3 ML-DSA matches continues at offset 3, then 5, then the empty page: 5 entries byte-exact). REQ-KEY-012: new test_create_record_reply / test_derive_record_reply (`\"return_pubkey\":true` the last body member — after descr for create, after hkdf_salt for derive —; the 1.3.1 record into kid_out and every ehem_key_details field; return_pubkey 0 → the 1.x body and a record without pubkey; derive's SHA2-256 record type bare), test_create_kid_only_reply / test_derive_kid_only_reply (`{kid}` and a type-less record → OK, kid set, a stale *record_out reset to NULL), test_create_record_out_null / test_derive_record_out_null (return_pubkey without record_out → ARG, http_status 0, the call and 'return_pubkey' named, 0 requests; record_out NULL → OK, kid set, no member), test_create_record_tolerant / test_derive_record_tolerant (an undecodable pubkey / descr → OK with them NULL; no kid / kid 'xyz' → PROTOCOL; 409 → STATE; NULL ctx → ARG — *record_out NULL each time). tests/unit/test_arg_refusal.c: create gains `, NULL`; new refusals EHEM_KEY_LIST_PUBKEY << 1 and create with return_pubkey and no record_out (after a stale 500: http_status 0, no payload, nothing sent), 8/8. Mutation (scratchpad step-m14-240/mut, 13 single mutations of src/proto_keymgmt.c — entry pubkey not decoded; a 0 limit in the /pubkey path; the flag ignored; the walk ending on fewer than requested; any flag bit accepted; the search type / return_pubkey not sent; create / derive return_pubkey not sent; the record never parsed; return_pubkey without record_out allowed; no type check before the record; *record_out not reset): every one fails at least one test (1-4 each)."
    - "2026-11-27, verification matrix on the final source tree (scratchpad step-m14-240/ci.log, ci_openssl.log, asan.log, mingw.log): `./dev ci` gcc 48/48 and clang 48/48, `./dev ci --openssl` gcc 48/48 and clang 48/48, `./dev test asan` 48/48 (ASan / LSan over every new allocate-then-free path); export_symbols (no exported name added or removed — ehem_key_create / ehem_key_derive keep their names; tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (EHEM_KEY_LIST_PUBKEY indexed; the forward typedef ehem_key_details still found), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` failures=0 for src/proto_keymgmt.c, tests/unit/test_keymgmt.c, tests/unit/test_arg_refusal.c, the new tests/integration/test_keymgmt_list_pubkey_live.c, every changed integration / disruptive caller (18 files, the step-m14-050 cmocka.h) and include/ehem/keymgmt.h alone (a first pass caught three argument-less fail_msg calls — ISO C99 variadic — fixed to fail_msg(\"%s\", …))."
    - "2026-11-27, live on the hosted virtual HEM (`v1.3.1-sim`, policy 0x7 since the lead's 17:19Z re-initialisation), each binary alone under the hem.lock (scratchpad step-m14-240/live/, host redacted), wolfSSL 20:56:11-20:59:25Z and OpenSSL 20:59:42-21:02:14Z, all green: test_keymgmt_list_pubkey_live 1/1 (policy printed: 0x7, pubkey_in_list ON — the policy-on branch; the /pubkey walk = the plain walk's 9 kids; ED25519 32 B, SECP256R1 33 B, 4 × MLKEM768 1184 B listed pubkeys == ehem_key_get's; AES256 and the system records ATT,PKEY,GENERIC_DER / CERT,GENERIC_DER none; /list/0/15/pubkey → 8 entries, slots 8 < total 9, exactly 3 ML-KEM keys, the last entry PQC — the cut met live), test_keymgmt_search_live 2/2 (test_search_filters, policy 0x7, pubkey_in_search ON: type SECP256R1 → both P-256 keys; mode ECDH → the ECDH,ExDSA P-256 and the ECDH_RAW X25519 key; ECDH_RAW → the raw key; HPKE → the HPKE key; SECP256R1 + ExDSA → both P-256; ED448 → empty; GENERIC_DER and mode SIGN → ARG / 400; with_pubkey → 5 matches, each pubkey == get's; 4 ML-DSA-44 matches → a page of 15 lists 3, the walk 4 with 1312-byte keys), test_keymgmt_mutate_live 5/5 (test_create_record_out: ED25519 + return_pubkey → type / label / descr / created / updated / 32-byte pubkey == get's; AES256 + return_pubkey → no pubkey; SECP256R1 without → none; record_out NULL → kid only), test_derive_live 9/9 (test_derive_record_out: CURVE25519 target record PKEY,ECDH,CURVE25519 — no ATT, == get's —, pubkey == get's and == X25519(local HKDF output, 9) MATCHES; SHA2-256 target type exactly SHA2-256). Re-run of the list test alone at 21:35:42Z (gcc) with the system-record print. Read-only residue check (step-m14-240/tools/residue.c, a /pubkey walk) at 21:37Z: the two system records only, 0 EHEMTEST, 0 EXTAID, deleted 1845."
    - "2026-11-27, full integration runs under the hem.lock, `EHEM_TEST_REPEAT=1` (scratchpad step-m14-240/live/it_gcc.log, it_openssl.log): `./dev test it --virtual` 21:05:43-21:19:53Z 26 pass / 1 fail of 27 (the 27th binary is the new test_keymgmt_list_pubkey_live); `./dev test it --virtual --openssl` 21:19:53-21:33:35Z 27 / 27. The one failure is the known watch item, test_ext_login_live's tamper leg (:331 — the authreply with a flipped last signature character answered 200 / EHEM_OK in 832 ms); this step changes no ExtAuth code; the binary alone afterwards passed twice (21:33:59Z, 21:34:51Z: 401 / AUTH_FAILED, 1660-1674 ms). test_keymgmt_list_pubkey_live, test_keymgmt_search_live, test_keymgmt_mutate_live and test_derive_live pass in both runs; every other binary green at STEP-M14-070 is green (on wolfSSL all but the flake). Recorded in docs/FW-1.3.1-DIFFERENCES.md: four rows (list /pubkey; search type / mode; search return_pubkey + the PQC cut; the create / derive record) and the section 'Run 2026-11-27 (STEP-M14-240, …)'."
    - "2026-11-27, review fixes (scratchpad step-m14-240/fix/): (1) tests/integration/test_keymgmt_list_pubkey_live.c — the policy-on single-page PQC-cut check took /list/0/15/pubkey and assumed the test's ML-KEM keys in the first 15 records (a module with 10 or more other records ahead of them would fail it); new check_pqc_cut takes the offset from the /pubkey walk (entry = slot while the walk's slots == listed; the first three consecutive PQC public keys within 14 records with a record after them; the page starts as early as it still holds exactly those three) and asserts the page is exactly the walk's entries from there to the third PQC key (listed == slots == expected < 15, the kids in order, 3 PQC public keys, the last entry PQC with its key, offset + slots < total); the off branch keeps the offset-0 page. Live, each alone under the hem.lock: wolfSSL 21:55:14-21:55:36Z and OpenSSL 22:10:55-22:11:15Z 1/1 (policy 0x7 printed; /list/0/15/pubkey → 8 entries of 9, the PQC keys at walk entries 5-7 — the same page as before); a scratch variant with 12 EHEMTEST AES128 records created ahead of the test's keys (wolfSSL 21:56:36Z) passed with /list/6/15/pubkey → 14 entries of 21 ending on the third ML-KEM key, and the pre-fix offset-0 check failed on that layout (21:57:06Z: 15 entries, 0 PQC keys — the reviewers' scenario reproduced); read-only residue check 22:11:27Z: the two system records only, 0 EHEMTEST, 0 EXTAID. `./dev ci` gcc 48/48 + clang 48/48, `./dev ci --openssl` gcc 48/48 + clang 48/48, `./dev test asan` 48/48, every gate Passed, 0 warning lines; MinGW -fsyntax-only failures=0 over the same 24 checks (src/proto_keymgmt.c, the 22 unit / integration / disruptive files, include/ehem/keymgmt.h alone). (2) The records no longer say the create / derive record tests read the policy (only the list and search tests do; create / derive return_pubkey is not policy-gated). (3) The test_ext_login_live flake's cause now points to STEP-M14-285 (fixed on development)."
  notes: "Public API (include/ehem/keymgmt.h, D16): `#define EHEM_KEY_LIST_PUBKEY (1u << 0)` (the one valid `flags` bit of ehem_key_list / ehem_key_list_all; any other bit stays ARG); ehem_key_entry gains `uint8_t *pubkey; size_t pubkey_len;` (appended; owned by the page; NULL / 0 unless asked for and allowed by the device policy; its size is the 2.0.0 one, fixed for 2.x — REQ-API-012); ehem_key_search_params gains `const char *type; const char *mode; int with_pubkey;`; ehem_key_create_params and ehem_key_derive_params gain `int return_pubkey;` (appended; both structs now say 'zero it'); `ehem_key_create(ctx, params, kid_out, ehem_key_details **record_out)` and `ehem_key_derive(ctx, params, kid_out, record_out)`. ehem_key_details is now forward-declared (`typedef struct ehem_key_details ehem_key_details;` before create, `struct ehem_key_details {…};` at get — C99-valid, the docs_coverage gate's forward-typedef pattern) because create precedes its definition. Header docs: entry / page (pubkey, the PQC cut, policy-dependent), the flag, list / list_all paths, search params (the filters, ECDH matches ECDH_RAW, HPKE, verbatim / device 400, return_pubkey needs pubkey_in_search), create / derive (record_out, kid-only replies, kid_out first, return_pubkey needs record_out), the details struct and free. Code (src/proto_keymgmt.c, `implements: REQ-KEY-010 / 011 / 012` at the file header and each site): parse_entry decodes `pubkey` with the tolerant decode_opt_b64 (list and search alike; a public key needs no wiped buffer); entry_dispose frees it; list_flags_ok accepts EHEM_KEY_LIST_PUBKEY only; ehem_key_list sends /api/keymgmt/list/<offset>/<limit or 15>/pubkey with the flag (KEYMGMT_PAGE_CAP 15 for a 0 limit); ehem_key_list_all passes the flag through (page 10) and its existing walk by the wire `listed` handles the PQC cut; search_one_page takes the params and appends `type`, `mode`, `\"return_pubkey\": true` (ehem_json_add_bool) after descr / offset / limit, each only when set, verbatim; create / derive: *record_out = NULL first, check_return_pubkey (nonzero without record_out → ARG before I/O), `\"return_pubkey\": true` the last body member, and new_key_reply (kid validated and copied into kid_out FIRST, then — only with record_out and a reply `type` — parse_key_details, forward-declared; a kid-only reply → OK + NULL; NOMEM leaves kid_out set; a bad / missing kid stays PROTOCOL with the 1.x messages). Reviewed for REQ-KEY-012 criterion 3: kid_out is written before the only allocation of the record. In-tree callers updated (`, NULL` added; grep of src / tests / examples / docs): tests/unit/test_keymgmt.c, test_arg_refusal.c, 17 integration tests (pqc, sign, keymgmt_get, keymgmt_mutate, xwing, hmac, ecdh, keymgmt, derive, update_import, kdf, otp, cipher, random, wrap, verify, keymgmt_search) and 2 disruptive ones (defrag_start, keygen_matrix); examples/ call neither function. Live tests: new tests/integration/test_keymgmt_list_pubkey_live.c (ehem_add_integration_test, public API only, `verifies: REQ-KEY-010`), test_keymgmt_search_live.c gains test_search_filters (`verifies: REQ-KEY-011`; also the PQC cut in search), test_keymgmt_mutate_live.c gains test_create_record_out, test_derive_live.c gains test_derive_record_out (`verifies: REQ-KEY-012`); the list and search tests read the policy with ehem_system_config, print it and assert its branch; the create / derive record tests do not depend on the policy (return_pubkey on create / derive is not policy-gated, OAS 4822-4838, 5225-5239) and do not read it; tests/integration/CMakeLists.txt registers the new binary and names the REQs. Docs: API-GUIDE <ehem/keymgmt.h> index — new EHEM_KEY_LIST_PUBKEY row; the list, search, get, create and derive rows describe the flag / entry pubkey / filters / record. 'Migrating from 1.x': new rows `ehem_key_entry` fields, `ehem_key_search_params` filters, `ehem_key_create()` / `ehem_key_derive()` record (record_out — add `, NULL` —, return_pubkey, kid-only NULL, kid_out first); the list-signature row (flag now defined), the search-signature row (the six members) and the derive-signature row (record_out, return_pubkey) updated. No export change (no function added or removed). REQs: REQ-KEY-010 criteria 1-3 and 5 (policy on) ticked, criterion 4 (policy off) left OPEN with the reason; REQ-KEY-011 criteria 1-5 and 7 ticked, criterion 6 (policy off) OPEN; REQ-KEY-012 all six ticked. REQ-KEY-002 / -005 / -009 had no open criterion — their statements name the final 2.0.0 signatures (the search params with the filters, create / derive with record_out / return_pubkey), which this step completes; statuses are the lead's. The policy-off criteria cannot run here: the hosted virtual HEM reports policy 0x7 since 17:19Z and no wipe / re-initialisation is allowed (L14); the tests take the off branch by themselves on a module without the policy — the STEP-M14-280 playground module (policy []) or the physical device; the lead carries them to STEP-M14-310. Watch item seen: test_ext_login_live's tamper-leg flake once in the gcc full run (a flipped last signature character accepted, 200 in 832 ms; alone twice afterwards: 401). The cause is the padding-bit tamper recorded and fixed by STEP-M14-285 on development after this worktree was cut (the last character of the HS256 tag carries 2 unused bits the device ignores; the test now tampers a full-data character) — see its difference-log row. Not done here: TRACE regeneration and REQ statuses (the lead's), so DoD box 8 stays unticked; docs/COVERAGE.md still lists the 1.2.2 keymgmt pages (STEP-M14-270's sweep: list /pubkey and the search filters are new 1.3.x surface). Cross-repo, not changed (record for both pin bumps): encedo-pkcs11 src/hem.c:547, :835 (search — the type / mode filters and with_pubkey replace client-side filtering and the per-key get) and :1084, :1195 (create — `, NULL`, or return_pubkey + &rec to take the public key from the create reply); encedo-hem-tool c/src/keys.c:107, :353, :478, :696 and c/src/ext_cmd.c:340, :389 (create / derive / list / search callers: `, NULL`; `keys list` can pass EHEM_KEY_LIST_PUBKEY). Possible merge overlap: docs/FW-1.3.1-DIFFERENCES.md (STEP-M14-280 also appends a section before 'Open probes')."
reopened: []
cancelled: null
---

**Goal:** three 1.3.1 keymgmt features on the signatures STEP-M14-100 / 120
introduced (D16): `ehem_key_list` / `ehem_key_list_all` with
`EHEM_KEY_LIST_PUBKEY` read `/api/keymgmt/list/{offset}/{limit}/pubkey` and
decode each entry's public key (NULL when the device sends none — policy
`pubkey_in_list` off, a symmetric key, a GENERIC_DER record), the walk
surviving the PQC page cut; `ehem_key_search_params` gains `type`, `mode` and
`with_pubkey`, each sent only when set; `ehem_key_create` / `ehem_key_derive`
gain an optional `ehem_key_details **record_out` and a `return_pubkey`
request flag and hand back the record the device sends with the new kid
(NULL when it sent the kid only). Live tests read the module's policy from
`ehem_system_config` (STEP-M14-080) and assert the branch the module is in.

**Notes:**

*Device facts* —
- `GET /api/keymgmt/list/{offset}/{limit}/pubkey` (new in 1.3.0, DEV-447; OAS
  403-404, 4331-4409): every asymmetric record with a stored public part also
  carries `pubkey` (format of `KeyObject.pubkey`, OAS 11296-11308);
  GENERIC_DER records never, symmetric keys never; honoured only with the
  device policy `pubkey_in_list` (set once in `cfg.policy` at auth/init), the
  segment accepted and ignored otherwise; the literal is case-sensitive,
  another third segment → 400; with public keys a page ends after 3 ML-KEM /
  ML-DSA public keys (`listed` < `limit`) — continue from `offset + listed`
  until `offset + listed >= total` (OAS 4349-4351; `repo.h:53`,
  `repo.c:3654-3657`; firmware `api_keymgmt.c:640-684`).
- `POST /api/keymgmt/search` filters (OAS 4411-4460; KeymgmtSearchRequest
  11422-11473; `api_keymgmt.c:369-432`): `type` = exact subtype from the type
  vocabulary, `GENERIC_DER` → 400; `mode` = every listed flag set on the
  record (`ECDH` also matches `ECDH,ExDSA` and `ECDH_RAW` keys; `ECDH_RAW` /
  `ECDH_RAW,ExDSA` match only RAW keys; `HPKE` only HPKE keys), one of six
  literals, else 400; `return_pubkey: true` adds `pubkey` only with the policy
  `pubkey_in_search` and a token, ignored otherwise (also a non-boolean); a
  filter that fits nothing → an empty page. Anonymous search stays out of
  2.0.0 (BACKLOG item 13).
- create / derive reply (OAS 4822-4838, 5225-5239; KeymgmtCreateReply
  11388-11395): `kid` always, the other `KeyObject` fields (created, type,
  label, descr, updated) when the flash read-back succeeds, `pubkey` only on
  request (`return_pubkey: true`; a non-boolean counts as false;
  `api_keymgmt.c:1324-1325, 1486-1503, 2150-2151, 2393-2411`). Baseline N7:
  create already returns the full record on `v1.3.1-sim`.

*Public API (D16)* — `include/ehem/keymgmt.h`:
- `#define EHEM_KEY_LIST_PUBKEY (1u << 0)` for the `flags` argument of
  `ehem_key_list(ehem_ctx *ctx, size_t offset, size_t limit, unsigned flags,
  ehem_key_page **out)` and `ehem_key_list_all(ehem_ctx *ctx, unsigned flags,
  ehem_key_page **out)` (STEP-M14-100 made every bit ARG; this bit becomes
  valid, the others stay ARG).
- `ehem_key_entry` gains `uint8_t *pubkey; size_t pubkey_len;` (owned by the
  page, NULL / 0 when absent).
- `ehem_key_search_params` (STEP-M14-100: pattern, pattern_len, match) gains
  `const char *type; /* NULL = any */ const char *mode; /* NULL = any */ int
  with_pubkey;`.
- `ehem_key_create_params` and `ehem_key_derive_params` (STEP-M14-120) gain
  `int return_pubkey;`; `EHEM_API ehem_rc ehem_key_create(ehem_ctx *ctx,
  const ehem_key_create_params *params, char *kid_out, ehem_key_details
  **record_out);` and `EHEM_API ehem_rc ehem_key_derive(ehem_ctx *ctx, const
  ehem_key_derive_params *params, char *kid_out, ehem_key_details
  **record_out);` — `record_out` may be NULL; `*record_out` is set to NULL when
  the device sent the kid only; freed with `ehem_key_details_free`.

*Code* — `src/proto_keymgmt.c`:
- List: with the flag the path is `/api/keymgmt/list/<offset>/<limit or
  15>/pubkey` (the pubkey form needs the limit segment; the list-all walk
  sends its page of 10); `parse_entry` (:121-157) decodes `pubkey` with the
  tolerant `decode_opt_b64` (:75-) for list and search alike — an undecodable
  value reads as NULL / 0 and the page still parses (REQ-KEY-010, L6);
  `ehem_key_list_all` with the flag walks by the wire `listed` (STEP-M14-100's
  walk), so a PQC-cut page (listed 3 < limit) continues at offset + 3.
  `implements: REQ-KEY-010`.
- Search: `search_one_page` (:838-883) adds `"type"`, `"mode"` and
  `"return_pubkey": true` only when set, in that order after `descr, offset,
  limit` (`ehem_json_add_bool`, `src/json.c:171`); `type` and `mode` are sent
  verbatim with no client-side allowlist (REQ-KEY-011: an unknown name,
  `GENERIC_DER`, an unknown or empty mode are the device's 400 → ARG with
  http_status 400; a later firmware's types / modes need no SDK change);
  `ehem_key_search_all` keeps advancing by the entries until an empty page,
  so the PQC cut loses nothing. `implements: REQ-KEY-011`.
- Create / derive (:485-495, :786-796 parse only the kid today): with
  `record_out` non-NULL the reply is parsed by `parse_key_details`
  (:992-1023, with label / created from STEP-M14-100; tolerant, so the record
  never fails a 200 with a valid kid) into the record — a reply with only
  `kid` (no `type`) gives EHEM_OK and `*record_out = NULL`; `kid_out` is
  written before the record is allocated (a NOMEM while building it leaves
  `kid_out` set and `*record_out` NULL); a reply without a valid kid stays
  PROTOCOL; `"return_pubkey": true` is the last body member when set;
  a nonzero `return_pubkey` with `record_out` NULL → ARG with no I/O (the
  pubkey would be fetched and dropped); with `record_out` NULL and
  `return_pubkey` 0 nothing changes on the wire. `implements: REQ-KEY-012`.

*Header* — keymgmt.h: the entry / page doc (:30-93: pubkey; the PQC cut;
policy-dependent), search (:175-215: the filters, the ECDH-matches-ECDH_RAW
rule, return_pubkey depends on the policy), create / derive (:100-160,
:355-400: the returned record, `return_pubkey`, kid-only replies).

*Unit tests* — `tests/unit/test_keymgmt.c` (`verifies: REQ-KEY-010,
REQ-KEY-011, REQ-KEY-012`): new `test_list_pubkey_path` (offset 0 limit 0 →
`/api/keymgmt/list/0/15/pubkey`; 7 / 5 → `/api/keymgmt/list/7/5/pubkey`; the
list-all walk → `/api/keymgmt/list/<offset>/10/pubkey` per page),
`test_list_pubkey_entry_decode` (a 33-byte SECP256R1 point and a 1184-byte
ML-KEM-768 key decode; an AES and a GENERIC_DER entry without; an
undecodable pubkey → NULL / 0 while the page parses),
`test_list_all_pubkey_pqc_cut`
(page 1 listed 3 against a requested 10, the next request at offset 3, all
entries merged), an unknown flag bit → ARG with zero requests;
`test_search_type_mode_body` (byte-exact: type only, mode only, with_pubkey
only, all three, none = REQ-KEY-002's body), `test_search_filter_device_400`
(an unknown type / mode → device 400 → ARG, http_status 400),
`test_search_pubkey_decode` (also the tolerant undecodable case; a search-all
whose first page has 3 ML-DSA entries against a limit of 10 continues);
`test_create_record_reply` (a `{kid, created, type, label, descr, updated,
pubkey}` reply into kid_out and every field; `"return_pubkey":true` the last
body member; return_pubkey 0 → no member, no pubkey),
`test_create_kid_only_reply`
(`*record_out == NULL`, EHEM_OK), `test_create_record_out_null` (EHEM_OK, not
parsed; return_pubkey 1 with record_out NULL → ARG with zero requests), an
undecodable record pubkey → EHEM_OK with pubkey NULL, no / malformed kid →
PROTOCOL with `*record_out` NULL; the same cases for `ehem_key_derive`
(`test_derive_record_reply` …); frees NULL-safe; ASan / LSan clean.

*Live tests (virtual HEM, EHEMTEST keys)* —
- new `tests/integration/test_keymgmt_list_pubkey_live.c`
  (`ehem_add_integration_test`; `verifies: REQ-KEY-010`): the module policy
  from `ehem_system_config` (`has_policy`, `policy &
  EHEM_POLICY_PUBKEY_IN_LIST`);
  create an ED25519, a SECP256R1, an AES256 and four MLKEM768 keys; policy
  on: each asymmetric listed pubkey equals the `ehem_key_get` pubkey,
  symmetric / GENERIC_DER entries list none, and the walk with the flag finds
  every key across the PQC cut; policy off (the virtual HEM reports
  `policy:[]`): `EHEM_OK`, the same kids as without the flag, every entry's
  pubkey NULL, the policy value recorded. The policy-on branch needs a
  module initialised with the policy (the virtual HEM re-initialised in a
  session where the user grants it — D28 / L14 —, the self-hosted module of
  STEP-M14-280, or the physical device at STEP-M14-310) — the open REQ-KEY-010
  / 011 criteria
  record the reason until then.
- `tests/integration/test_keymgmt_search_live.c` (`verifies: REQ-KEY-011`):
  keys with one run-unique descr prefix — SECP256R1 mode `ECDH,ExDSA`,
  SECP256R1 mode `ExDSA`, ED25519, CURVE25519 mode `ECDH_RAW`, CURVE25519
  mode `HPKE`; `type=SECP256R1` → both P-256 keys; `mode=ECDH` → the P-256
  `ECDH,ExDSA` key and the ECDH_RAW key; `mode=ECDH_RAW` → only the RAW key;
  `mode=HPKE` → only the HPKE key; `type=SECP256R1` + `mode=ExDSA` → both
  P-256 keys; `type=ED448` → an empty page; `type=GENERIC_DER` → ARG,
  http_status 400; `with_pubkey`: pubkeys equal to `ehem_key_get` with
  `pubkey_in_search` on, the same matches with no pubkey with it off (the
  policy value recorded).
- `tests/integration/test_keymgmt_mutate_live.c` (`verifies: REQ-KEY-012`):
  an ED25519 create with `record_out` and `return_pubkey` → type / label /
  descr / created / updated equal the `ehem_key_get` record and the 32-byte
  pubkey equals the get pubkey; an AES256 create with `return_pubkey` → a
  record without pubkey; without `return_pubkey` → pubkey NULL; `record_out`
  NULL still works. `test_derive_live.c`: a CURVE25519 derive (device X25519
  key + local peer) with `return_pubkey` → pubkey equal to the get pubkey,
  `type` without `ATT`; a `SHA2-256` derive → `type` the bare `SHA2-256`.

*Docs* — API-GUIDE `<ehem/keymgmt.h>`: the `EHEM_KEY_LIST_PUBKEY` row (new
macro, the docs_coverage gate); the list / search / create / derive rows
mention the pubkey, the filters and the record. "Migrating from 1.x":
`ehem_key_create` / `ehem_key_derive` gain `record_out` (pass NULL);
`ehem_key_entry` gains `pubkey` / `pubkey_len`; the search params gain the
filter fields (the struct itself and the list `flags` are STEP-M14-100's
rows).

*Exports* — none (no new function; signature changes are migration-notes
rows).

*Difference log* — the `/pubkey` segment on `v1.3.1-sim` with policy off
(accepted and ignored); the search filters; the create / derive record shape
(N7) and the kid-only fallback (not reproducible on demand — unit only).

*Cross-repo* — encedo-pkcs11 `src/hem.c:547, :835` (search) and `:1084,
:1195` (create — it can take the public key from the create reply instead of a
get); encedo-hem-tool `c/src/keys.c:107, :353, :478, :696` and
`c/src/ext_cmd.c:340, :389`. Record for both pin bumps.

*Size:* M.

**Definition of done**
- [x] `EHEM_KEY_LIST_PUBKEY`: the pubkey path, entry pubkey decode, the PQC-cut
      walk; unit tests green (`verifies: REQ-KEY-010`).
- [x] Search `type` / `mode` / `with_pubkey`: bodies byte-exact, filters sent
      verbatim (device 400 → ARG), tolerant pubkey decode (`verifies:
      REQ-KEY-011`).
- [x] `ehem_key_create` / `ehem_key_derive` with `record_out` and
      `return_pubkey`: record and kid-only replies, `return_pubkey` without
      `record_out` → ARG, nothing new on the wire with `record_out` NULL
      (`verifies: REQ-KEY-012`).
- [x] keymgmt.h docs updated; `implements: REQ-KEY-010 / 011 / 012` tags.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_keymgmt.c`.
- [x] `./dev test it --virtual` (serialised), both backends:
      `test_keymgmt_list_pubkey_live`, `test_keymgmt_search_live`,
      `test_keymgmt_mutate_live` and `test_derive_live` green, the module's
      policy branch printed.
- [x] API-GUIDE row for `EHEM_KEY_LIST_PUBKEY`, the changed rows and the
      "Migrating from 1.x" rows written.
- [x] REQ-KEY-010 / 011 / 012 criteria ticked with evidence (the policy-on
      criteria left open, with the reason recorded, until a module with the
      policy is available — at the latest STEP-M14-310); difference-log rows
      added; TRACE regenerated.
- [x] Tracing (lead decision 2026-11-27): REQ-KEY-002 (the full `ehem_key_search_params`), REQ-KEY-005 (`ehem_key_create` with `record_out` / `return_pubkey`) and REQ-KEY-009 (`ehem_key_derive` with `record_out` / `return_pubkey`) name the final 2.0.0 signatures that this step completes; they reach implemented only when this step is done — their remaining criteria are ticked here.
