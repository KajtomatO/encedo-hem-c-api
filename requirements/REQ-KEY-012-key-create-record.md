---
id: REQ-KEY-012
title: Create and derive return the stored record
status: verified
priority: must
revision: 3   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt and test_keymgmt_mutate_live; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 2: 2026-11-27 (STEP-M14-240 done): approved → implemented — every criterion ticked (6ec6723: ehem_key_create / ehem_key_derive record_out + return_pubkey, the record equal to ehem_key_get, the kid-only fallback unit-proven). Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decisions D3 — create / derive returning the stored record are in 2.0.0 — and D16 — `ehem_key_create` / `ehem_key_derive` gain an optional `ehem_key_details **record_out` and `return_pubkey`; ehem_key_details gains `label`, `created`); ARCHITECTURE.md §11 M14 phase 4 (new endpoint features, step STEP-M14-240) and its decomposition record (2.0.0 binds "create / derive returning the record"); OAS 1.3.1 4735-4740 (create: the reply carries the KID and the attributes read back from flash), 4822-4838 (create 200: `kid` always, the other attributes when the read-back succeeds, `pubkey` only with `return_pubkey: true`), 4875-4879 (500: the key is stored already), 5137-5140 and 5225-5239 (derive 200, the same rule), 5283-5286 (derive 500), 11388-11395 (KeymgmtCreateReply), 11504-11507 and 11637-11640 (`return_pubkey`, a non-boolean counts as false) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:1320-1325 and :2148-2152 (return_pubkey parse), :1484-1503 (create reply: kid, then `__keymgmt_key2json`, kid only on a failed read-back), :2390-2411 (derive reply, the same) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (item create-derive-record-reply; SDK src/proto_keymgmt.c:485-495, :786-796); baseline run 2026-11-26 on the virtual HEM (new finding N7: keymgmt/create returns {kid, created, updated, type, label, descr})
depends_on: ["REQ-KEY-003", "REQ-KEY-005", "REQ-KEY-009"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Create and derive return the stored record

When the caller passes a non-NULL `record_out` to `ehem_key_create` or
`ehem_key_derive`, the SDK SHALL return in `*record_out` the key record
that the device's reply carries next to the new `kid` — parsed into a
caller-owned `ehem_key_details` exactly as `ehem_key_get` parses a get
reply (REQ-KEY-003) — and NULL when the reply carries the `kid` only.

- **Signatures:** `ehem_rc ehem_key_create(ehem_ctx *ctx, const
  ehem_key_create_params *params, char *kid_out, ehem_key_details
  **record_out /* may be NULL */);` and `ehem_rc ehem_key_derive(ehem_ctx
  *ctx, const ehem_key_derive_params *params, char *kid_out,
  ehem_key_details **record_out /* may be NULL */);`.
- **`return_pubkey`** (`int`) in `ehem_key_create_params` and
  `ehem_key_derive_params`: nonzero adds `"return_pubkey": true` to the
  body, and the record then carries `pubkey` for an asymmetric type; 0
  sends no member. A nonzero `return_pubkey` with a NULL `record_out` is
  `EHEM_ERR_ARG` with no network I/O (the public key would be fetched and
  dropped).
- **Record contents** (OAS 11388-11395): `created`, `type` (the flag-set
  string — a derived key carries no `ATT`, a derived symmetric key no flag
  at all), `label`, `descr` when stored, `updated`, and `pubkey` on
  request; never `der` (no certificate is created or derived). The record
  is present exactly when the reply has a `type`; a reply of `kid` only
  (the device's read-back from flash failed; the key is stored, OAS
  4824-4826, 5226-5229) gives `*record_out` NULL and `EHEM_OK`.
- **The key exists once the device answered 200:** `kid_out` is written
  from the reply before the record is built, so a failure while building
  it (out of memory → `EHEM_ERR_NOMEM`) leaves `*record_out` NULL but
  `kid_out` holding the new KID — the caller can still use or delete the
  key. The record follows REQ-KEY-003's tolerant parsing (an undecodable
  base64 `pubkey` or `descr` reads as absent), so its content never fails
  a 200 that carries a valid `kid`. A reply without a valid `kid` is
  `EHEM_ERR_PROTOCOL`, as in 1.x. On every failure `*record_out` is NULL.
- Ownership: the caller frees the record with `ehem_key_details_free`
  (REQ-API-005).

**Rationale:** 1.3.0 made create and derive answer with the stored record
(DEV-435) and, on request, the public key (DEV-421) (OAS 4736-4738,
4822-4838, 5225-5239; api_keymgmt.c:1484-1503, 2390-2411); the baseline of
2026-11-26 shows the record live (finding N7). The 1.x bindings read only
the `kid`, so a caller that needs the public key of a new key pair — a
PKCS#11 `C_GenerateKeyPair`, encedo-hem-tool's `keys gen`, the X-Wing
and HPKE flows of REQ-OPS-014 / REQ-OPS-015 — paid a second round trip and a second
per-kid token for `ehem_key_get`. Reusing `ehem_key_details` keeps one
record type and one parser for get, create and derive (user decision D16).
The out-parameter is optional so a caller who wants only the KID keeps the
1.x cost. Writing `kid_out` before the record is built matters because the
device has already stored the key; losing its KID on a client-side failure
would strand it. The firmware takes any non-boolean `return_pubkey`
as false (OAS 11507, 11640), so the SDK sends a JSON `true` or nothing.

**Acceptance criteria:**
- [x] Unit (fake transport): `ehem_key_create` with `return_pubkey` 1 and a
      `record_out` sends `"return_pubkey":true` as the last body member and
      parses a 1.3.1 reply `{kid, created, type, label, descr, updated,
      pubkey}` into `kid_out` and every record field; with `return_pubkey`
      0 the body has no such member and the record has no `pubkey`.
      — 2026-11-27 (STEP-M14-240): tests/unit/test_keymgmt.c
      `test_create_record_reply` — body exactly
      `{"type":"ED25519","label":"sign key","mode":"ECDH","descr":"AQID","return_pubkey":true}`
      (scope `keymgmt:gen`), `kid_out` the reply kid, the record's `type`
      `ATT,PKEY,ExDSA,ED25519`, `label`, `created`, `updated`, the 3-byte
      `descr` and the 32-byte `pubkey` byte-exact, `der` NULL; then
      `return_pubkey` 0 with a `record_out` → body exactly
      `{"type":"AES256","label":"k"}` and a record `ATT,AES256` without
      `pubkey` / `descr`; freed with `ehem_key_details_free`. Mutation
      (scratchpad step-m14-240/mut: `return_pubkey` never sent; the record
      never parsed): the test fails.
- [x] Unit: a reply of `{"kid": …}` only → `EHEM_OK`, `kid_out` set,
      `*record_out` NULL; `record_out` NULL → `EHEM_OK` with the record not
      parsed; `return_pubkey` 1 with `record_out` NULL → `EHEM_ERR_ARG` with
      zero transport calls.
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_create_kid_only_reply`
      (`{"kid"}` → OK, kid set, a stale `*record_out` overwritten with NULL,
      the body ending `,"return_pubkey":true}`; a reply with `kid`,
      `created`, `label` but no `type` → OK and NULL too),
      `test_create_record_out_null` (`return_pubkey` 1, `record_out` NULL →
      ARG, http_status 0, "keymgmt/create: return_pubkey needs a
      record_out…", 0 requests — no login either; `record_out` NULL with a
      record reply whose pubkey is not base64 → OK, kid set, no
      `return_pubkey` in the body), and tests/unit/test_arg_refusal.c (the
      same refusal after a stale device 500: http_status 0, no payload,
      nothing sent). Mutation (the guard removed; the record built without
      the `type` check; `*record_out` not reset): the tests fail.
- [x] Unit: a reply whose record has an undecodable base64 `pubkey` →
      `EHEM_OK`, `kid_out` set and a record with `pubkey` NULL / 0; a 200
      without `kid` (or with a malformed one) → `EHEM_ERR_PROTOCOL` with
      `*record_out` NULL; the code writes `kid_out` before it allocates the
      record (reviewed in the step — the test support has no allocation
      seam for the out-of-memory path); ASan / LSan clean on every path.
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_create_record_tolerant`
      (a record with pubkey `not base64!` and descr `*bad*` → OK, kid set,
      `type` kept, `pubkey` / `descr` NULL / 0; no `kid` → PROTOCOL "missing
      'kid'", kid `xyz` → PROTOCOL "32 hex", a device 409 → STATE / 409, a
      NULL ctx → ARG — each with a stale `*record_out` overwritten by
      NULL). Reviewed: src/proto_keymgmt.c `new_key_reply` copies the kid
      into `kid_out` and only then calls `parse_key_details` (the one
      allocation of the record), whose NOMEM path frees the partial record
      and leaves `*record_out` NULL; `*record_out = NULL` is the first
      statement of both calls. `./dev test asan` green.
- [x] Unit: the cases of the three criteria above, repeated for
      `ehem_key_derive` (a 1.3.1 derive reply with `return_pubkey`; `kid`
      only; `record_out` NULL; `return_pubkey` without `record_out`; an
      undecodable `pubkey`; no or a malformed `kid`).
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_derive_record_reply`
      (a pubkey peer + salt + `return_pubkey` → body ending
      `,"hkdf_salt":"c2FsdA==","return_pubkey":true}`, the record
      `PKEY,ECDH,CURVE25519` with its 32-byte pubkey; `return_pubkey` 0 →
      body exactly `{"kid","label","type":"SHA2-256"}`, the record's type the
      bare `SHA2-256`, no pubkey), `test_derive_kid_only_reply`,
      `test_derive_record_out_null` (ARG naming "keymgmt/derive" and
      "return_pubkey", 0 requests), `test_derive_record_tolerant` — the
      shared case bodies of the create tests through `ehem_key_derive`.
      Mutation (derive's `return_pubkey` never sent): the derive tests
      fail.
- [x] Live on the virtual HEM (`EHEMTEST` keys, cleanup per REQ-TEST-003):
      an ED25519 create with `return_pubkey` returns a record whose `type`,
      `label`, `descr`, `created`, `updated` and 32-byte `pubkey` equal
      those `ehem_key_get` returns for the KID; an AES256 create with
      `return_pubkey` returns a record without `pubkey`.
      — 2026-11-27 (STEP-M14-240), `v1.3.1-sim`, alone under the hem.lock
      (wolfSSL 20:57Z, OpenSSL 21:00Z) and in both full runs:
      tests/integration/test_keymgmt_mutate_live.c `test_create_record_out`
      — ED25519 with a 6-byte descr and `return_pubkey` → `type`
      `ATT,PKEY,ExDSA,ED25519`, label, descr, `created`, `updated` and the
      32-byte pubkey equal to `ehem_key_get`'s; AES256 with `return_pubkey`
      → the record `ATT,AES256` without pubkey, equal to get's; SECP256R1
      (`ExDSA`) with a `record_out` but no `return_pubkey` → pubkey NULL;
      `record_out` NULL → the kid only; every key deleted.
- [x] Live: a CURVE25519 derive (from a device X25519 key and a local
      peer) with `return_pubkey` returns a record whose `pubkey` equals the
      get pubkey and whose `type` carries no `ATT`; a `SHA2-256` derive
      returns a record whose `type` is the bare `SHA2-256`.
      — 2026-11-27 (STEP-M14-240), `v1.3.1-sim`, both builds, alone and in
      both full runs: tests/integration/test_derive_live.c
      `test_derive_record_out` — a fresh CURVE25519 parent and a random local
      X25519 key: the CURVE25519 target's record `type`
      `PKEY,ECDH,CURVE25519` (no ATT, equal to get's), label / created /
      updated equal to get's, the 32-byte pubkey equal to the get pubkey and
      to X25519(the local HKDF-SHA512 output, 9) ("MATCHES"); the SHA2-256
      target's record type exactly `SHA2-256`, no pubkey.
