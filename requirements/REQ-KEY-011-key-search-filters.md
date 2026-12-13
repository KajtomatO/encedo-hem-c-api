---
id: REQ-KEY-011
title: Key search filters (type, mode) and public keys
status: verified
priority: must
revision: 3   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 2: 2026-11-27 (STEP-M14-240 done): approved → implemented — every criterion ticked (6ec6723: search filters type / mode sent verbatim, device 400 → ARG, with_pubkey under pubkey_in_search on the hosted module; 94b3375: the policy-off branch on a fresh local module). Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decisions D3 — keymgmt search filters (type, mode) and public keys in search are in 2.0.0, anonymous key search is not (BACKLOG) — and D16 — `ehem_key_search` takes `const ehem_key_search_params *` with `type`, `mode`, `with_pubkey`; ehem_key_entry gains pubkey / pubkey_len); ARCHITECTURE.md §11 M14 phase 4 (new endpoint features, step STEP-M14-240) and its decomposition record (2.0.0 binds "search filters and public keys"); OAS 1.3.1 380-384 (device policy), 472-474 (ECDH_RAW in the search mode filter), 4416-4460 (search: filters, anonymous access, check order, paging, public keys and the PQC cut), 4508-4517 (400 causes incl. `mode` / `type`), 11453-11473 (KeymgmtSearchRequest `mode`, `type`, `return_pubkey`), 11417-11420 (KeymgmtTypeName) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:369-408 (mode filter literals), :410-426 (type filter), :428-432 (return_pubkey only with POLICY_PUBKEY_IN_SEARCH) and Firmware/src/repo.c:3426-3441 (subtype exact, every requested flag set) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (item search-filters-pubkey; SDK src/proto_keymgmt.c:852-866, src/json.c:171); baseline run 2026-11-26 on the virtual HEM (`policy: []`)
depends_on: ["REQ-KEY-002", "REQ-KEY-010", "REQ-KEY-006", "REQ-SYS-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Key search filters (type, mode) and public keys

`ehem_key_search` and `ehem_key_search_all` SHALL send the
`ehem_key_search_params` filters only when the caller sets them —
`"type"` for a non-NULL `type` (exact subtype), `"mode"` for a non-NULL
`mode` (every listed usage flag set on the record) and
`"return_pubkey": true` for a nonzero `with_pubkey` — and decode each
matched entry's `pubkey` into `ehem_key_entry.pubkey` / `pubkey_len`
like REQ-KEY-010.

- **Body:** `{descr, offset, limit[, type][, mode][, return_pubkey]}` in
  that order; with every filter unset the body is REQ-KEY-002's exactly.
- **`type`** — one of the 24 type names of OAS 11417-11420 (`SHA1`
  included), passed verbatim (no allowlist): the device matches the exact
  subtype, telling the ECC and HMAC subtypes apart by the asymmetric flag;
  an unknown name or `GENERIC_DER` is a device 400 → `EHEM_ERR_ARG`.
- **`mode`** — one of `ECDH`, `ExDSA`, `ECDH,ExDSA`, `HPKE`, `ECDH_RAW`,
  `ECDH_RAW,ExDSA`, passed verbatim: every flag of the value has to be set
  on the record, so `ECDH` also matches `ECDH,ExDSA` and `ECDH_RAW` keys,
  `ECDH_RAW` / `ECDH_RAW,ExDSA` match only keys with the raw flag, and
  `HPKE` matches HPKE-only keys (OAS 4427-4431, 11453-11460); any other
  value, an empty one included, is a device 400 → `EHEM_ERR_ARG`.
- **`with_pubkey`** — the device adds `pubkey` to asymmetric matches only
  when its policy `pubkey_in_search` is on (REQ-AUTH-011, readable through
  `ehem_system_config`, REQ-SYS-004) and silently ignores the request
  otherwise; never for `GENERIC_DER` records. With public keys a page ends
  after 3 ML-KEM / ML-DSA matches; `ehem_key_search_all` advances by the
  entries and ends only on an empty page (REQ-KEY-002), so the cut loses
  nothing.
- Combined filters narrow the match; a filter that fits nothing is an
  `EHEM_OK` empty page.
- Every search authenticates (scope `keymgmt:search`). The anonymous
  prefix search — which would also force `return_pubkey` off — is not bound
  in 2.0.0 (BACKLOG.md, decision D3).

**Rationale:** HEM-SDK-4's DESCR-prefix search serves a PKCS#11 consumer's
`C_FindObjects`, whose templates name a key type and usage (`CKA_KEY_TYPE`,
`CKA_SIGN`, `CKA_DERIVE`); 1.3.0 added server-side `type` and `mode`
filters and public keys in the reply (OAS 4427-4460; api_keymgmt.c:369-432),
which turn a search-then-get-per-key loop into one walk. The SDK passes
the values through instead of keeping its own lists, as for create
(REQ-KEY-005) — the device's 400 is deterministic and maps to
`EHEM_ERR_ARG` (REQ-API-013), and a later firmware can add types or modes
without an SDK release. The filter semantics ("every listed flag",
`ECDH` matching raw keys) are the device's and are documented, not
re-implemented. `return_pubkey` follows the device's own JSON boolean
(`ehem_json_add_bool`, src/json.c:171); like REQ-KEY-010 the policy
decides, and the SDK reports what the device returned. These fields are a
separate obligation from the pattern search itself (REQ-KEY-002, atomic
rule); both use the one params struct of decision D16.

**Acceptance criteria:**
- [x] Unit (fake transport): byte-exact bodies — `type` only, `mode` only,
      `with_pubkey` only, all three, and none (equal to REQ-KEY-002's
      body); a NULL `type` / `mode` and a zero `with_pubkey` add no member.
      — 2026-11-27 (STEP-M14-240): tests/unit/test_keymgmt.c
      `test_search_type_mode_body` — none → exactly
      `{"descr":"^RVhUQUlE","offset":0,"limit":10}`; `,"type":"SECP256R1"}`
      only; `,"mode":"ECDH,ExDSA"}` only; `with_pubkey` 7 →
      `,"return_pubkey":true}` only; all three (a suffix pattern) →
      `…,"type":"MLDSA65","mode":"ECDH_RAW","return_pubkey":true}`;
      verbatim, no allowlist: `GENERIC_DER` + an empty mode and
      `SECP999R9` + `ecdh` sent as given; `ehem_key_search_all` carries the
      filter on both pages (offsets 0 and 2). Mutation (the `type` member
      dropped; `return_pubkey` never sent): the test fails.
- [x] Unit: matched entries with `pubkey` decode to the expected bytes,
      entries without one have NULL / 0, an undecodable base64 `pubkey`
      gives NULL / 0 for that entry while the page parses (`EHEM_OK`, the
      tolerant rule of REQ-KEY-010); a search-all whose first page returns 3
      ML-DSA entries against a limit of 10 continues to the next page.
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_search_pubkey_decode`
      (`with_pubkey`: a 49-byte P-384 point and a 56-byte X448 key
      byte-exact, an AES256 match NULL / 0, an undecodable `"@@@@"` NULL / 0
      with the page `EHEM_OK`; `ehem_key_search_all` over a first page of 3
      ML-DSA-44 / -65 / -87 matches (1312 / 1952 / 2592 B) against the walk's
      10 → the next body at offset 3, then offset 5, ending on the empty
      page: 5 entries, every public key byte-exact). ASan / LSan green.
- [x] Unit: a device 400 for an unknown `type` or `mode` → `EHEM_ERR_ARG`
      with http_status 400.
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_search_filter_device_400`
      (an empty-bodied 400 for type `NOT_A_TYPE` and mode `SIGN` through
      `ehem_key_search`, and for type `GENERIC_DER` through
      `ehem_key_search_all` → ARG, http_status 400, the page NULL).
- [x] Live on the virtual HEM (`EHEMTEST` keys with one run-unique descr
      prefix: SECP256R1 mode `ECDH,ExDSA`, SECP256R1 mode `ExDSA`, ED25519,
      CURVE25519 mode `ECDH_RAW`; cleanup per REQ-TEST-003): the prefix
      search with `type` `SECP256R1` finds both P-256 keys; with `mode`
      `ECDH` the P-256 `ECDH,ExDSA` key and the CURVE25519 key; with `mode`
      `ECDH_RAW` only the CURVE25519 key; with `type` `SECP256R1` and `mode`
      `ExDSA` both P-256 keys; with `type` `ED448` none (an empty page).
      — 2026-11-27 (STEP-M14-240), `v1.3.1-sim`, alone under the hem.lock
      (wolfSSL 20:56-20:57Z, OpenSSL 21:00Z) and in both full runs:
      tests/integration/test_keymgmt_search_live.c `test_search_filters` —
      those four keys plus a CURVE25519 mode `HPKE` key under one run-unique
      descr prefix: no filter → all 5; `type` SECP256R1 → exactly the two
      P-256 keys; `mode` `ECDH` → exactly the `ECDH,ExDSA` P-256 key and the
      `ECDH_RAW` CURVE25519 key (not ED25519, not the HPKE key); `mode`
      `ECDH_RAW` → only the raw key; `mode` `HPKE` → only the HPKE key;
      `type` SECP256R1 + `mode` `ExDSA` → both P-256 keys; `type` ED448 →
      `EHEM_OK`, an empty page; teardown cleanup.
- [x] Live: `type` `GENERIC_DER` → `EHEM_ERR_ARG` with http_status 400.
      — 2026-11-27 (STEP-M14-240), `v1.3.1-sim`, both builds:
      `test_search_filters` — `type` `GENERIC_DER` → ARG / 400, the page
      NULL; also `mode` `SIGN` → ARG / 400.
- [x] Live, policy `pubkey_in_search` off (the virtual HEM of 2026-11-26):
      `with_pubkey` returns the same matches with no `pubkey`; the policy
      value read with `ehem_system_config` is recorded.
      — 2026-11-27 (STEP-M14-240): OPEN — the hosted virtual HEM has
      reported policy 0x7 (`pubkey_in_search` on) since the lead's wipe and
      re-initialisation of 17:19Z, so the off branch cannot run on it, and
      no wipe / re-initialisation is allowed in this run (L14).
      `test_search_filters` reads the policy (`EHEM_POLICY_PUBKEY_IN_SEARCH`),
      prints it and takes the off branch by itself on a module without it
      (the same five matches with every pubkey NULL / 0; a page of 15 over
      four ML-DSA-44 matches lists all four): the STEP-M14-280 playground
      module (policy `[]`) or the physical device — carried to STEP-M14-310
      by the lead. — 2026-11-27/28, lead — a FRESH local hem-playground module (f475f49, loopback only, the user's grant for this session) initialised with policy 0x0 by the replay's helper; the development tree at 6ec6723; scratchpad step-m14-280/ci/replay.sh: test_keymgmt_search_live printed "module
      policy 0x0 (has_policy 1): pubkey_in_search OFF — the policy-off
      branch runs"; no filter with `with_pubkey` → the same 5 matches (mask
      0x1f), each "pubkey none" (the P-256 ECDH,ExDSA and ExDSA keys, the
      ED25519, the CURVE25519 ECDH_RAW and HPKE keys); a page of 15 over four
      ML-DSA-44 matches listed 4; green in the full run (27 / 27) and verbose
      alone (22:25Z).
- [x] Live on a module initialised with `EHEM_POLICY_PUBKEY_IN_SEARCH`
      (REQ-AUTH-011 — the virtual HEM re-initialised with the user's grant,
      the self-hosted module of STEP-M14-280, or the physical device at
      STEP-M14-310): each asymmetric match carries a `pubkey` byte-identical
      to its `ehem_key_get` pubkey. Until such a module is available this
      criterion stays open and the reason is recorded here.
      — 2026-11-27 (STEP-M14-240), the hosted virtual HEM re-initialised by
      the lead at 17:19Z with policy 0x7 (`ehem_system_config` `has_policy`
      1, `pubkey_in_search` ON, printed by the test), both builds, alone and
      in both full runs: `test_search_filters` with `with_pubkey` → the same
      five matches, each `pubkey` byte-identical to its `ehem_key_get`
      pubkey (the two P-256 points, the Ed25519 key, the `ECDH_RAW` and the
      HPKE-only X25519 keys); and four ML-DSA-44 matches under a second
      prefix: one page of 15 → 3 entries (the PQC cut met live), the
      `ehem_key_search_all` walk → all four, each with its 1312-byte key.
