---
id: REQ-KEY-008
title: Binding for /api/keymgmt/import — import an external public key
status: verified
priority: must
revision: 6   # 2026-11-27 (STEP-M14-100 done): needs-reverify → verified — every criterion ticked (c20a285: 409 duplicate live, ECDH_RAW / HPKE refused, the 2592-byte cap, the limits). Rev 5: 2026-11-26 (M14): meaning change — a key already stored (same KID) is 409 → EHEM_ERR_STATE (was 406 "dedup"); 406 is a flash write / repository read failure; a wrong length, a key wolfSSL or the public-key check rejects (X25519 u = 0 / 1 / ≥ p-1 / bit 255), an unsupported type and the modes HPKE / ECDH_RAW / ECDH_RAW,ExDSA are device 400 → EHEM_ERR_ARG; ED25519 takes the ECDH mode; pubkey capped client-side at EHEM_KEY_PUBKEY_MAX 2592 B; label / descr limits and the reserved EXTAID prefix per REQ-KEY-005; the statement names the params-struct call that exists; the dead-70-byte-cap record and the "arbitrary ML-KEM bytes accepted" record move to History; verified → needs-reverify until STEP-M14-100. Rev 4 = 2026-08-06 (M9-060 gate probe resolves the dedup-across-reboot criterion)
source: ARCHITECTURE.md §11 (M7: keymgmt import); encedo-hem-api-doc keymgmt/import.md; encedo_firmware api_keymgmt.c:1123 api_post_keymgmt_import (fw v1.2.2; REPO_ImportKey body not in the source checkout); encedo-hem-python-api keymgmt.py import_key (406 = dedup finding); approved 2026-07-17; rev bump 2026-08-06 = M9-060 gate probe resolves the dedup-across-reboot criterion; rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping: 409 → EHEM_ERR_STATE, 400 → EHEM_ERR_ARG), D8 (pre-validation) and D16 (EHEM_KEY_PUBKEY_MAX 2592, "EXTAID" reserved, limits 64 / 128) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2-3; OAS 1.3.1 437-439 (no private-key export; ML-DSA / ML-KEM on imported keys), 474 (import refuses ECDH_RAW), 565-569 (X25519 public-key check), 4738-4740 (create KID rule), 5009-5130 (import: public keys only, exact formats, resulting flags, HPKE / ECDH_RAW refused, EXTAID, access, check order, 400 / 406 / 409), 11540-11574 (KeymgmtImportRequest: 14 types, pubkey ≤ 2592 B, mode ECDH / ExDSA / ECDH,ExDSA) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:1783-1816 (pubkey bound = ML-DSA-87's 2592 B; the three mode literals) and Firmware/src/repo.c:1234-1261 (REPO_ImportKey_status: same KID → 409) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (item import-changes; SDK include/ehem/keymgmt.h:297-350, src/proto_keymgmt.c:619-700); baseline run 2026-11-26 on the virtual HEM (test_update_import_live: a duplicate import answered 409; an arbitrary 800-byte MLKEM512 key 400; SECP256R1 33 B and ED25519 accepted)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-KEY-005", "REQ-KEY-006", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#2-context--constraints", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/import — import an external public key

The SDK SHALL provide `ehem_key_import(ctx, params, kid_out)` over
`POST /api/keymgmt/import` (exact scope `keymgmt:imp`), sending
`{type, label, pubkey(base64)[, mode][, descr(base64)]}` from
`ehem_key_import_params` after refusing with `EHEM_ERR_ARG`, without
network I/O, a NULL or empty `pubkey`, a `pubkey_len` above
`EHEM_KEY_PUBKEY_MAX` (2592), and any label or descr outside REQ-KEY-005's
policy, and returning the new key's 32-hex KID from the `{"kid"}` reply.

- **Public keys only** — the endpoint stores the peer half for `ext_kid`
  flows (ECDH and derive peers, ExDSA and ML-DSA verify, ML-KEM / X-Wing
  encapsulation, HPKE seal, OAS 5016-5018); there is no private or
  symmetric key import. The record carries neither `ATT` nor `PKEY`.
- **`type`** — one of the 14 asymmetric names (`SECP256R1/384R1/521R1/
  256K1`, `CURVE25519/448`, `ED25519/448`, `MLKEM512/768/1024`,
  `MLDSA44/65/87`), passed verbatim (no allowlist); anything else is a
  device 400.
- **`pubkey`** — raw bytes, base64-encoded by the SDK; the device requires
  the exact length for the type (OAS 5021-5031): SECP* compressed SEC1
  point 33 / 49 / 67 / 33 B with a full SP 800-56A public-key check;
  CURVE25519 32 B that pass `wc_curve25519_check_public` (u = 0, u = 1,
  u ≥ p − 1 or bit 255 set → 400, OAS 565-569, 5025-5028); CURVE448 56 B;
  ED25519 32 B; ED448 57 B; ML-KEM 800 / 1184 / 1568 B; ML-DSA 1312 /
  1952 / 2592 B. The SDK checks only the 2592-byte ceiling — the
  per-type lengths and point checks stay the device's (a wrong one is a
  device 400).
- **`mode`** — optional, passed verbatim; the device accepts `ECDH`,
  `ExDSA`, `ECDH,ExDSA` for SECP* (the key gets exactly those flags) and
  for ED25519 (`ECDH` added to the fixed `ExDSA`), ignores it for the
  other types, and refuses `HPKE`, `ECDH_RAW` and `ECDH_RAW,ExDSA` with
  400 for every type (raw ECDH needs the private key; `hpke/seal` takes an
  imported KEM key without a flag) (OAS 5033-5040, 11560-11567).
- **KID:** the first 16 bytes of SHA-1 of the decoded `pubkey` as sent
  (OAS 5018-5019) — content-derived, so re-importing the same bytes while
  they are stored is a 409.
- **Status codes** (REQ-API-013): 400 (body; unsupported type; wrong
  length; key rejected by wolfSSL or the public-key check; a refused mode)
  → `EHEM_ERR_ARG`; 406 (flash write failed, or the repository could not
  be read for the same-KID check) → `EHEM_ERR_DEVICE`; 409 (FLS, busy, not
  initialised, the key already stored, repository not ready, the user part
  of the storage full) → `EHEM_ERR_STATE`; 500 (out of memory) →
  `EHEM_ERR_DEVICE`; 401 / 403 per REQ-AUTH-003. Sub != M.

**Rationale:** M7 milestone item; feeds `ext_kid` peers to REQ-OPS-004
(ecdh), REQ-OPS-003 (verify) and REQ-OPS-009 (wrap). *(fw 1.2.2,
history:)* **Doc/firmware CONFLICT to arbitrate live:** the handler validates the pubkey with
`isvalid_base64(pubkey_base64, 66+4)` — nominally capping decoded length
at 70 bytes, which would make the doc's ML-KEM/ML-DSA rows impossible
(pubkeys 800-2592 B) — but that length check is **dead code** (misc.c
isvalid_base64 tests length after its loop decremented the counter to
−1; same bug REQ-KEY-005 pinned for DESCR). Which types actually import
is decided by `REPO_ImportKey`, whose source is not in the checkout —
the device arbitrates.

**Revision 5 (2026-11-26, M14 — firmware 1.3.1):** the 1.2.2 dedup
answer (406, empty payload) is a 409 on 1.3.1 — "the key is already
stored (same KID — checked again under the repository lock right before
the write)" (OAS 5114-5118; repo.c:1234-1261; baseline 2026-11-26: 409)
— and maps to `EHEM_ERR_STATE` with the other "already exists" states
(user decision D2). 406 keeps only the storage failures (OAS 5110-5113).
The length check is real now: the pubkey is validated as strict base64 of
at most 2592 decoded bytes (api_keymgmt.c:1785-1791, the size of
ML-DSA-87's public key), and each type needs its exact length (OAS
5021-5031), so the 1.x "no client-side cap" rationale is obsolete; the SDK
refuses above 2592 B itself (decision D16) and leaves the per-type rules to
the device. ML-KEM keys are now decoded by wolfSSL: the baseline's
arbitrary 800-byte MLKEM512 key answered 400, reversing the 2026-07-18
record. Raw ECDH needs the private key, so the `ECDH_RAW` modes are
refused (DEV-520), and `HPKE` is not a flag an imported key needs (OAS
5036-5037); the SDK keeps its no-allowlist rule for `type` and `mode`
(a later firmware can extend them; the device's 400 maps to
`EHEM_ERR_ARG`). An X25519 key with a degenerate u-coordinate is refused
since DEV-519 (it was stored). A device-generated key pair and the import
of its exported public key may share a KID (both KIDs are SHA-1 prefixes
of the public key, OAS 4738-4740, 5018-5019 — inferred, the hashed
encodings are not verified to be equal), so live import probes use fresh
material or delete the generated key first.

**Acceptance criteria:**
- [x] Rev 5, unit (fake transport): body carries `{type, label,
      pubkey(b64)}` + `mode` / `descr` only when given (bytes asserted);
      `{"kid"}` parsed to `kid_out`; scope `keymgmt:imp` declared; a NULL /
      empty type, label or pubkey → `EHEM_ERR_ARG` with zero transport
      calls.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keymgmt.c
      `test_import_minimal` (body `{"type":"CURVE25519","label":"peer",
      "pubkey":"AQID"}`, kid parsed, the token eJWT `keymgmt:imp`),
      `test_import_full_body` (+ mode, descr in order),
      `test_import_arg_guards` (NULL params, NULL / "" type — the empty
      type is a new check —, NULL / "" label, NULL pubkey, pubkey_len 0 →
      ARG, 0 requests; a kid-less 200 → PROTOCOL);
      `test_arg_refusal_clears_detail` (after a device 409, the "" type
      and the NULL params refusals read http_status 0 and a
      "keymgmt/import" message, not the stale 409).
- [x] Rev 5, unit: `pubkey_len` 2593 → `EHEM_ERR_ARG` with zero transport
      calls and 2592 is sent; a 65-byte label, a 129-byte descr and a descr
      `EXTAID…` → `EHEM_ERR_ARG` with zero calls; `EHEM_KEY_PUBKEY_MAX` is
      2592 in `include/ehem/keymgmt.h`.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_import_pubkey_cap`
      (2593 → ARG, http_status 0, "2592", 0 requests; 2592 → the body with
      the 3456-character base64), `test_import_arg_guards` (65-byte label,
      129-byte descr, `EXTAID` → ARG, 0 requests), `test_limit_macros`
      (2592). Mutation (no cap): `test_import_pubkey_cap` fails.
- [x] Rev 5, unit: 400 → `EHEM_ERR_ARG`, 406 → `EHEM_ERR_DEVICE`, 409 →
      `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE`, each with `http_status`
      set; the header no longer calls 406 "dedup".
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_import_409_duplicate`
      (STATE / 409, "HTTP 409", one request) and `test_import_status_table`
      (400 → ARG / 400 "rejected input", 406 → DEVICE / 406 with the
      payload, 500 → DEVICE / 500); the 1.x `test_import_406_device` is
      gone. include/ehem/keymgmt.h import doc: 409 = the key already stored
      → `EHEM_ERR_STATE`, 406 = flash write / repository read; `grep -in
      dedup include/ehem/keymgmt.h` finds only the derive paragraph
      (STEP-M14-120's).
- [x] Live: imported a shim-generated X25519 public key → readback via get
      is byte-identical → `ehem_ecdh` via `ext_kid` against a device key
      matches the shim-computed shared secret byte-exact; cleanup clean —
      the device key is created with mode `ECDH_RAW` so the raw output does
      not depend on the device policy (REQ-OPS-004) (re-prove on fw 1.3.1,
      virtual HEM).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, alone under the hem.lock
      (10:19:31-10:20:31Z) and in the full run: test_update_import_live
      `test_import_x25519_ecdh_crosscheck` — a random-seeded shim X25519 key
      imported, the get readback byte-identical, the CURVE25519 device key
      created with mode `ECDH_RAW`, `ehem_ecdh` by `ext_kid` → the 32-byte
      secret equal to the shim's (the 1.x run failed there with 403 —
      baseline root cause 6, N5); every key deleted in the teardown.
- [x] Rev 5, live on the virtual HEM: re-importing the identical
      `EHEMTEST` public key → `EHEM_ERR_STATE` with http_status 409; an
      X25519 key with u = 0 and one with u = 1 → `EHEM_ERR_ARG` with
      http_status 400; a SECP256R1 import with mode `ECDH_RAW` → 400; an
      ED25519 import with mode `ECDH` lists as `ECDH,ExDSA,ED25519`.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_update_import_live —
      the duplicate import → STATE / 409 (empty payload);
      `test_import_type_support_probe`: u = 0 and u = 1 → ARG / 400,
      SECP256R1 + `ECDH_RAW` → ARG / 400, a device-made ED25519 public key
      (the pair deleted first) imported with `ECDH` → listed
      `ECDH,ExDSA,ED25519`; also asserted: the compressed P-256 point with
      `ECDH,ExDSA` lists as `ECDH,ExDSA,SECP256R1`, the RFC 8032 key without
      a mode as `ExDSA,ED25519`; `probe_import` reads a 409 as the dedup
      case.
- [x] Rev 5, live: real ML-KEM-768 and ML-DSA-44 public keys (made on the
      device, read with get, the generated key deleted, then imported)
      import → `EHEM_OK`, the get readback is byte-identical, and the
      record's `type` carries `PQC` without `ATT` / `PKEY`; an arbitrary
      800-byte MLKEM512 blob → 400 (recorded).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`:
      `test_import_type_support_probe` `pqc_reimport` — MLKEM768 (1184 B)
      and MLDSA44 (1312 B) → OK, get type `PQC,MLKEM768` / `PQC,MLDSA44`
      (role PQC, neither ATT nor PKEY), readback byte-identical; the
      800-byte MLKEM512 pattern → ARG / 400 (asserted). Dedup across a
      delete: none observed — the differences log row.

**History (fw 1.2.2, SDK ≤ 1.2.1):** the 1.x statement named the call
`ehem_key_import(ctx, type, label, pubkey, pubkey_len, mode, descr,
descr_len, out_kid)` (the header always took the params struct); `mode`
was NIST-only (handler strcmp, api_keymgmt.c:1207-1219); the
pre-validation was label > 32 printable and descr_len > 64 with no pubkey
cap; 406 was "repo rejected — known cause: the key already exists".
- [x] Unit (fake transport): body carries `{type, label, pubkey(b64)}` +
      `mode`/`descr` only when given (bytes asserted); `{"kid"}` parsed
      to out_kid; 400/403/406 mapping; `EHEM_ERR_ARG` pre-validation
      with zero transport calls.
- [x] Live (2026-07-18): imported a shim-generated X25519 public key →
      readback via get is byte-identical → `ehem_ecdh` via `ext_kid`
      against a device key matched the shim-computed shared secret
      byte-exact; cleanup clean.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-18):** re-import of the identical
      pubkey → HTTP 406 with an EMPTY payload — the dedup rejection
      (python finding confirmed; the device gives no error body to
      distinguish dedup from other repo rejects).
- [x] ~~OPEN~~ **RESOLVED (M9-060 gate probe, 2026-08-06):** on the
      post-wipe HEALTHY repo the hypothesis does NOT hold — scripted
      probe (RFC 8032 §7.1 Ed25519 pubkey, deterministic): import →
      200; delete → 200; re-import SAME boot → 200; delete → reboot →
      check-in → re-import → **200** (and every import returned the
      SAME kid, so kids are content-derived). Verdict: the 2026-07-18
      dedup-across-reboot observations were a property of the
      DEBRIS-laden pre-wipe repo state (~1560 non-compacted deleted
      slots), not general firmware behavior. Dedup (406) applies only
      to material that currently EXISTS in the repo. Tests keep
      per-run-unique material as belt-and-braces against future repo
      degradation.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18):** type support on fw
      v1.2.2-DIAG — SECP256R1 (SEC1 COMPRESSED point, 33 B, mode
      ECDH,ExDSA) ACCEPTED; ED25519 (raw 32 B) ACCEPTED; **MLKEM512 with
      an 800-byte pubkey ACCEPTED** — the nominal 70-byte decoded cap is
      confirmed dead code (no length rejection whatsoever; the repo did
      not validate the ML-KEM key material either — arbitrary bytes of
      the right shape stored fine). NIST encoding = the compressed x963
      form `ehem_key_get` exports.
