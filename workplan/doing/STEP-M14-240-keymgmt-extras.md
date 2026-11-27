---
id: STEP-M14-240
title: "Keymgmt extras — EHEM_KEY_LIST_PUBKEY (/list/{o}/{l}/pubkey, entry pubkey, the PQC page cut), search filters type / mode and with_pubkey, and the record create / derive return (record_out + return_pubkey)"
milestone: M14
implements: ["REQ-KEY-010", "REQ-KEY-011", "REQ-KEY-012", "REQ-KEY-002", "REQ-KEY-005", "REQ-KEY-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-110", "STEP-M14-120", "STEP-M14-080"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] `EHEM_KEY_LIST_PUBKEY`: the pubkey path, entry pubkey decode, the PQC-cut
      walk; unit tests green (`verifies: REQ-KEY-010`).
- [ ] Search `type` / `mode` / `with_pubkey`: bodies byte-exact, filters sent
      verbatim (device 400 → ARG), tolerant pubkey decode (`verifies:
      REQ-KEY-011`).
- [ ] `ehem_key_create` / `ehem_key_derive` with `record_out` and
      `return_pubkey`: record and kid-only replies, `return_pubkey` without
      `record_out` → ARG, nothing new on the wire with `record_out` NULL
      (`verifies: REQ-KEY-012`).
- [ ] keymgmt.h docs updated; `implements: REQ-KEY-010 / 011 / 012` tags.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_keymgmt.c`.
- [ ] `./dev test it --virtual` (serialised), both backends:
      `test_keymgmt_list_pubkey_live`, `test_keymgmt_search_live`,
      `test_keymgmt_mutate_live` and `test_derive_live` green, the module's
      policy branch printed.
- [ ] API-GUIDE row for `EHEM_KEY_LIST_PUBKEY`, the changed rows and the
      "Migrating from 1.x" rows written.
- [ ] REQ-KEY-010 / 011 / 012 criteria ticked with evidence (the policy-on
      criteria left open, with the reason recorded, until a module with the
      policy is available — at the latest STEP-M14-310); difference-log rows
      added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): REQ-KEY-002 (the full `ehem_key_search_params`), REQ-KEY-005 (`ehem_key_create` with `record_out` / `return_pubkey`) and REQ-KEY-009 (`ehem_key_derive` with `record_out` / `return_pubkey`) name the final 2.0.0 signatures that this step completes; they reach implemented only when this step is done — their remaining criteria are ticked here.
