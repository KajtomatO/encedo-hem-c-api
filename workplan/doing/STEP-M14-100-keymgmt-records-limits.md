---
id: STEP-M14-100
title: "Keymgmt records, limits and vocabulary — get returns the list-style record, list walks by the wire listed (slots / deleted / invalid, flags), search without the 404 remap and with pattern bounds, label 64 / descr 128 / EXTAID reserved, import 409 and the 2592 B cap, SHA1 / ECDH_RAW / HPKE / PQC in the classifier, the 24-type matrix"
milestone: M14
implements: ["REQ-KEY-001", "REQ-KEY-002", "REQ-KEY-003", "REQ-KEY-005", "REQ-KEY-006", "REQ-KEY-008", "REQ-TEST-004", "REQ-API-013", "REQ-OPS-005", "REQ-AUTH-006"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-050"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] get record, list walk / page fields / flags, search params / bounds /
      no 404 remap, the 64 / 128 limits, the EXTAID check, the import cap
      and the classifier vocabulary implemented; `implements:` tags at the
      six places.
- [ ] Unit cases listed above green in `test_keymgmt.c` and
      `test_keytype.c` (`verifies:` REQ-KEY-001 / 002 / 003 / 005 / 006 /
      008).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_keymgmt.c` and `src/keytype.c`.
- [ ] `./dev test it --virtual`: `test_keymgmt_get_live`,
      `test_keymgmt_live`, `test_keymgmt_mutate_live`,
      `test_keymgmt_search_live` green; in `test_update_import_live` the two
      import functions green (the update functions are STEP-M14-110's);
      `test_hmac_live` green with the SHA1 leg; no integration test green
      before this step fails after it.
- [ ] `test_keygen_matrix_live` run explicitly on the virtual HEM
      (`./dev test it -d --virtual`): all 24 types create → list → get →
      classify → (sign + local raw verify) → delete → 404 green, at most one
      key alive, the 24 type strings and the run time recorded (`verifies:
      REQ-TEST-004`).
- [ ] keymgmt.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written.
- [ ] REQ-KEY-001 / 002 / 003 / 005 / 006 / 008 and REQ-TEST-004 criteria
      this step meets ticked with evidence (the create record and
      `return_pubkey` of REQ-KEY-005's statement are STEP-M14-240's,
      REQ-KEY-012; REQ-TEST-004's physical criterion STEP-M14-310's);
      the REQ-OPS-005 SHA1 leg and the REQ-API-013 import-409 leg recorded
      in those REQs' criteria with this step's evidence; difference-log rows
      added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): this step also carries the REQ-API-013 live leg it enables (a duplicate `ehem_key_import` → `EHEM_ERR_STATE`, http_status 409) and the REQ-OPS-005 SHA1-key leg (an HMAC verify on a SHA1 key → `EHEM_ERR_NOT_FOUND`, http_status 404, OAS 5491-5494) — both ticked here with the live run as evidence.
- [ ] REQ-AUTH-006 (carried from STEP-M14-150): the label part of its live criterion — `ehem_key_get` of the EHEMTEST-extsim pairing record returns the label (with `ehem_key_details.label` from this step) — ticked; REQ-AUTH-006 → verified if nothing else is open.
