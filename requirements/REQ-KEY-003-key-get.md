---
id: REQ-KEY-003
title: Binding for /api/keymgmt/get — public material and metadata by KID
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-100 done): needs-reverify → verified — every criterion ticked (c20a285: the list-style record with label, created, descr and the flag-set type; 404 / 406). Rev 2: 2026-11-26 (M14): meaning change — get returns the list-style record: `created`, `type` in the flag-set form, `label`, `descr` when stored, `updated`, then `pubkey` (asymmetric keys, and the compressed EC point of a PKEY,GENERIC_DER record) or `der` (CERT,GENERIC_DER only); ehem_key_details gains `label` and `created`; a missing KID is 404 → EHEM_ERR_NOT_FOUND and 406 is a storage failure → EHEM_ERR_DEVICE (map_406_not_found removed); the scope paragraph records the exact match; the 1.2.2 records move to History; verified → needs-reverify until STEP-M14-100
source: ARCHITECTURE.md §6; encedo-hem-api-doc keymgmt/get.md; encedo-hem-python-api keymgmt.py (OQ-16 scope finding on fw v1.2.2-DIAG); HEM-SDK-5 (public-key read); approved 2026-07-16; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (404 → EHEM_ERR_NOT_FOUND, 406 → EHEM_ERR_DEVICE, map_406_not_found removed) and D16 (get returns the list-style record; ehem_key_details gains `label`, `created`) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2-3 ("`get` returns the list-style record"); OAS 1.3.1 437 (no private-key export), 4546-4648 (get: shapes, access, routing, check order, 404 / 406 / 500), 11218-11312 (KeyObject: field order, type string, label, descr, pubkey, der) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:716-750 (`__keymgmt_key2json`: created, flag-set type, label, descr, updated), :1091-1109 (exact scopes), :1139 (404 / 500 / 406) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items get-record-shape, get-scope, status-404-not-found-406-storage; SDK include/ehem/keymgmt.h:216-239, src/proto_keymgmt.c:992-1023, :1043-1049); baseline run 2026-11-26 on the virtual HEM (test_keymgmt_get_live fails on the flag-set type "ATT,PKEY,ExDSA,ED25519" and the now returned descr; test_ext_pair_live on the returned EXTAID descr)
depends_on: ["REQ-KEY-001", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/get — public material and metadata by KID

The SDK SHALL provide `ehem_key_get(ctx, kid, &out)` over
`GET /api/keymgmt/get/{kid}`, returning a caller-owned
`ehem_key_details` that carries the device's list-style record — `type`
(the flag-set string, e.g. `ATT,PKEY,ExDSA,ED25519`), `label`, `created`,
`updated`, `descr` when the key has one, and at most one material field:
`pubkey` (asymmetric keys, generated or imported, in the algorithm-native
encoding; for a private-key DER record — `PKEY,GENERIC_DER` /
`ATT,PKEY,GENERIC_DER` — the compressed SEC1 point of its EC key) or `der`
(a `CERT,GENERIC_DER` record's certificate DER), with no
material for symmetric keys (AES, HMAC, the SHA1 OTP seed).

- **Struct:** `ehem_key_details` gains `char *label` and `int64_t
  created`, both released by `ehem_key_details_free`. `type` is required
  (missing → `EHEM_ERR_PROTOCOL`); the other fields are optional and read
  as NULL / 0 when absent (tolerant parsing); an undecodable base64
  `pubkey`, `der` or `descr` reads as absent, as in 1.x (`decode_opt_b64`,
  src/proto_keymgmt.c:75-99 — one odd blob does not sink the record). The
  reply carries no `kid` (it is the path argument).
- **Material formats** (OAS 11296-11312): SECP* compressed SEC1 point 33 /
  49 / 67 / 33 B; X25519 32 B; X448 56 B; Ed25519 32 B; Ed448 57 B; ML-KEM
  800 / 1184 / 1568 B; ML-DSA 1312 / 1952 / 2592 B. A `PKEY,GENERIC_DER`
  record (TLS private key, EPA attestation key) returns only its public
  point, whose length follows its curve; the private DER is never returned
  (OAS 437, 4555-4557); a `PKEY,GENERIC_DER` record whose DER is not an EC
  key returns metadata only.
- **Scope:** the SDK requests the exact `keymgmt:use:<kid>`, built from the
  caller's kid string — the same text the path carries, which the device
  compares case-sensitively (OAS 4563-4566). One cached token per kid
  serves get and the crypto operations on that key (REQ-AUTH-002).
- `kid` is pre-validated client-side (exactly 32 hex chars, else
  `EHEM_ERR_ARG` with no network I/O).
- **Status codes** (REQ-API-013): 404 (no record with this KID) →
  `EHEM_ERR_NOT_FOUND`; 406 (the record fails its CRC, its material does
  not import, the repository is not ready, or a corrupted walk / a storage
  full to its last chunk — the last two also for a KID that does not exist)
  → `EHEM_ERR_DEVICE`; 409 (FLS, not initialised, busy) → `EHEM_ERR_STATE`;
  500 (out of memory) → `EHEM_ERR_DEVICE`; 401 / 403 per REQ-AUTH-003.

**Scope — doc/device conflict (fw 1.2.2, history):** the doc accepts prefix `keymgmt:get`,
prefix `keymgmt:gen`, or exact `keymgmt:use:<kid>`. On fw v1.2.2-DIAG the
python client found only `keymgmt:use:<kid>` accepted (OQ-16; 403
otherwise). Precedence device > doc: the binding requests scope
`keymgmt:use:<kid-hex>` per call; the scope-keyed token cache
(REQ-AUTH-002) turns this into one cache entry per KID, acceptable at
tens of keys. This is the first concrete per-KID-scope fact for §12
risk 3 — record the live result there at implementation.

**Rationale:** public-key read by KID is HEM-SDK-5 (serves
`CKA_VALUE`/`CKA_EC_POINT` queries); M3 binds it alongside the rest of
the keymgmt group per the milestone definition, M4 builds signing on it.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** 1.3.1 builds the get
reply with the same code and fields as a list entry (`__keymgmt_key2json`,
api_keymgmt.c:716-750: `created`, the full flag-set `type`, `label`,
`descr`, `updated`, then the material; OAS 11221-11225), so the 1.2.2
statements "type is the bare algorithm name", "label is never returned"
and "descr is not returned" (the fw 1.2.2 readback bug) no longer hold —
the baseline run of 2026-11-26 failed on exactly these. The bare
`CERT` / `DER_PKEY` type literals are gone, and the `DER_PKEY` material
changed: 1.3.x exports no private key at all (OAS 437) — a
`PKEY,GENERIC_DER` record returns its public point as `pubkey`
(DEV-472), and `der` is set only for a certificate. A missing KID answers
404 (api_keymgmt.c:1139 "DEV-438: 404 key not found"); 406 now means a
storage failure, so the 1.x remap of 406 to `EHEM_ERR_NOT_FOUND`
(`map_406_not_found`) would report a flash fault as "no such key" and is
removed (user decision D2, REQ-API-013). A get on a full or corrupted
storage answers 406 for a KID that does not exist (OAS 4635-4637); the
SDK cannot tell that case from a CRC failure and reports
`EHEM_ERR_DEVICE`. Scopes are matched exactly on 1.3.x (OAS 248-251):
`keymgmt:get`, `keymgmt:gen` and `keymgmt:use:<kid>` are all accepted; the
SDK keeps `keymgmt:use:<kid>`, which it shares with the per-key crypto
tokens (study item get-scope).

**Acceptance criteria:**
- [x] Requests exact scope `keymgmt:use:<kid>`; two gets of different kids
      acquire two cache entries, a repeat get reuses its entry (unit test
      asserting token-request count). — test_get_per_kid_scope_cache
      (7 requests: login+get, cache-hit get, login+get; scopes decoded).
- [x] Rev 2, unit (fake transport): 1.3.1 fixtures parse — an asymmetric
      key (`ATT,PKEY,ECDH,ExDSA,SECP256R1` with label, descr, created,
      updated, pubkey), a `CERT,GENERIC_DER` record (`der`, no `pubkey`), a
      `PKEY,GENERIC_DER` record (`pubkey` only, no `der`) and a symmetric
      key (`ATT,AES256` with a label, no material) — with every field in the
      struct, absent fields NULL / 0; a missing `type` →
      `EHEM_ERR_PROTOCOL`; `_free` NULL-safe; ASan / LSan clean.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keymgmt.c
      `test_get_asymmetric` (the OAS 4588-4596 shape: type, label `k1`,
      created / updated, descr `hello`, 3-byte pubkey, der NULL, an unknown
      field ignored, scope `keymgmt:use:<kid>`), `test_get_cert`
      (`CERT,GENERIC_DER`, label, descr `DNS:my.ence.do`, der starting 0x30,
      pubkey NULL / 0), `test_get_der_pkey` (`PKEY,GENERIC_DER`, a 33-byte
      pubkey starting 0x02, der NULL / 0, descr NULL), `test_get_symmetric`
      (`ATT,AES256`, label `data key`, timestamps, no material), new
      `test_get_minimal` (type only → label NULL, created / updated 0, no
      material), `test_get_missing_type` (PROTOCOL), `test_free_null_safe`;
      `./dev test asan` 40/40. Mutation (the 1.x parse without label /
      created): the four shape tests fail.
- [x] Rev 2, unit: malformed kid → `EHEM_ERR_ARG` without any transport
      call; 404 → `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE`, 409 →
      `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE`, 403 →
      `EHEM_ERR_SCOPE_DENIED`, each with `http_status` set.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_get_arg_guards`
      (short, 33 chars, NULL ctx / kid / out → ARG, 0 requests),
      `test_get_404_not_found_406_device` (404 → NOT_FOUND / 404, 406 →
      DEVICE / 406), new `test_get_409_state_500_device` (409 → STATE /
      409, 500 → DEVICE / 500), `test_get_403_scope` (SCOPE_DENIED / 403).
- [x] Rev 2, live on the virtual HEM: get of a created `EHEMTEST` ED25519
      key with a 4-byte descr returns `type` `ATT,PKEY,ExDSA,ED25519`, the
      created label, the descr bytes, `created` and `updated` present and
      equal to the list entry's, and a 32-byte `pubkey`; `der` NULL; a get
      of an unknown well-formed KID → `EHEM_ERR_NOT_FOUND` with
      http_status 404; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, alone under the hem.lock
      (10:17Z, again 10:18Z) and in the full run: test_keymgmt_get_live
      `test_get_and_scope_probe` — type `ATT,PKEY,ExDSA,ED25519` (classified
      ED25519, modes EXDSA, roles ATT | PKEY), the label, descr 11 22 33 44,
      created = updated = the list entry's, a 32-byte pubkey (= the
      classifier's `pubkey_len`), der NULL; an unknown KID
      `00112233…eeff` → NOT_FOUND / 404; the key deleted in the teardown.
- [x] Rev 2, live: a read-only get of the module's private-key DER record
      (`type` carrying `PKEY` and `GENERIC_DER` — `ATT,PKEY,GENERIC_DER` on
      the virtual HEM of 2026-11-26, `PKEY,GENERIC_DER` when imported, OAS
      11241) returns a `pubkey` that is a compressed SEC1 point (first byte
      0x02 / 0x03, length 33, 49 or 67) and no `der`, and a get of its
      `CERT,GENERIC_DER` record returns a `der` that starts with an ASN.1
      SEQUENCE and no `pubkey` — both records found by their `type` in a
      list walk, no kid or label pinned (REQ-TEST-009), nothing modified
      (REQ-TEST-003); when the module holds no such record the case is
      recorded as not applicable.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_keymgmt_get_live
      `test_get_der_records_read_only` — the list walk found an
      `ATT,PKEY,GENERIC_DER` record (get type equal) → a 33-byte `pubkey`
      starting 0x02, der NULL; and a `CERT,GENERIC_DER` record → a 643-byte
      `der` starting 0x30, pubkey NULL; neither record modified (the store
      held the same two system records after the runs).
- [x] Rev 2, live: `keymgmt:get` and `keymgmt:gen` bearers are each
      accepted (200) by the get endpoint through the internal request path,
      as OAS 4563 states (the probe asserts instead of only printing).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_keymgmt_get_live
      `probe_scope` asserts `EHEM_OK` and the record's `type`
      (`ATT,PKEY,ExDSA,ED25519`) for `keymgmt:get` and for `keymgmt:gen`
      (both "EHEM_OK (HTTP 200)").

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Parses all four documented response shapes (asymmetric / CERT /
      DER_PKEY / symmetric) into the struct with correct absent-field
      semantics; unknown fields ignored; `_free` NULL-safe; ASan/LSan
      clean (fake-transport unit tests). — test_get_asymmetric / _cert /
      _der_pkey / _symmetric / _missing_type (shared decode_opt_b64).
- [x] Malformed kid → `EHEM_ERR_ARG` without any transport call; 406 →
      `EHEM_ERR_NOT_FOUND`; 403 → `EHEM_ERR_SCOPE_DENIED` (unit tests). —
      test_get_arg_guards, test_get_406_not_found, test_get_403_scope.
- [x] Live: get of a created `EHEMTEST` ED25519 key returns a 32-byte
      pubkey ~~and its descr~~ (integration test). — test_keymgmt_get_live:
      returns type + **32-byte pubkey** + updated. **DEVICE > DOC:** fw
      v1.2.2 does NOT return `descr` on get (the wire body is
      `{type,pubkey,updated}`), even for a key that has one — `descr` is
      retrievable via list/search only. Confirmed against firmware source
      (`REPO_GetKey_byKID(...,0,...)` → descr_len 0). The binding decodes
      descr if present, so it is future-proof.
- [x] OPEN (live probe): does current firmware accept the documented
      `keymgmt:get` / `keymgmt:gen` scopes for this endpoint, or still only
      `keymgmt:use:<kid>`? Record the observation here and in §12 risk 3. —
      **BOTH `keymgmt:get` and `keymgmt:gen` are accepted** on fw
      v1.2.2-DIAG (each returned 200 in the live probe), alongside the exact
      `keymgmt:use:<kid>`; the python OQ-16 "only per-kid" is stale. Firmware
      source `api_get_keymgmt_getkey` confirms the three-way scope check. The
      SDK still ships `keymgmt:use:<kid>` (max compatibility); recorded in
      ARCHITECTURE §12 risk 3.
