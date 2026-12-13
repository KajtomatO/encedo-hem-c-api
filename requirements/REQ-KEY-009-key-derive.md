---
id: REQ-KEY-009
title: Binding for /api/keymgmt/derive — ECDH+HKDF derived key stored on device
status: verified
priority: must
revision: 6   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt and test_derive_live; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 5: 2026-11-27 (STEP-M14-240 done): needs-reverify → implemented — the 2.0.0 ehem_key_derive with record_out / return_pubkey (6ec6723); every criterion ticked, live. Rev 4: 2026-11-26 (M14): meaning change — 1.3.x redesigned derive: IKM = the full ECDH Z of the parent and an optional peer, or (no peer) an HMAC SHA2-256/384/512 parent's secret; KDF = HKDF-SHA512 with the optional `hkdf_salt` and info "encedo-derive:v1:<target type lowercase>", the output stored as is (SECP*: reduced to a scalar) — externally reproducible; the binding takes `const ehem_key_derive_params *` (kid, label, type, ext_kid | pubkey | none, mode, descr, hkdf_salt; record output per REQ-KEY-012); 18 targets (SHA1 added); deriving the same key twice is 409 → EHEM_ERR_STATE; limits per REQ-KEY-005; the 1.2.2 "not reproducible" conflict, the dedup 406 and the "secret < target rejected" records move to History; verified → needs-reverify until STEP-M14-120. Rev 3 = 2026-10-28 (M13 decomposition): annotation only — hem-tool and the REQ-TOOL ids it cites live in encedo-hem-tool since the split (user decision 2026-10-27); no meaning change, status kept.
source: ARCHITECTURE.md §11 (M7: keymgmt derive); encedo-hem-api-doc keymgmt/derive.md + discrepancies/DISCREPANCIES-OFFICIAL-DOCS.md §"derive vs ecdh"; encedo_firmware api_keymgmt.c:1285 api_post_keymgmt_derive (fw v1.2.2 — NOT prototyped in api.h; hem-api-tester test_10.php runs it green on real hardware); encedo-hem-python-api keymgmt.py derive (OQ-23: keymgmt:gen scope reuse); approved 2026-07-17; rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping), D8 (pre-validation; hkdf_salt 1..128), D13 (tests/support/crypto_ref gains HKDF-SHA512) and D16 (`ehem_key_derive_params` with an optional peer — none = HMAC-SHA2 parent — and `hkdf_salt`; HKDF-SHA512 info "encedo-derive:v1:<type lowercase>", reproducible; "EXTAID" reserved) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3 ("`derive` redesigned"); OAS 1.3.1 439-441 (derive from an HMAC key), 472-474 (ECDH_RAW in derive), 481-483 (EXTAID), 5132-5288 (derive: IKM, KDF, target flags, access, check order, audit, 400 / 406 / 409), 11576-11640 (KeymgmtDeriveRequest: 18 targets, peer forms, hkdf_salt 1..128 B, return_pubkey) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:47-75 (the KDF and its info strings), :2025-2056 (peer forms: both → 400, none → HMAC parent), :2148-2152 (return_pubkey), :2390-2420 (reply record; same KID or no space → 409) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (item derive-redesign; SDK src/proto_keymgmt.c:699-796, include/ehem/keymgmt.h:355-404, tests/integration/test_derive_live.c:117-171, :181-261); baseline run 2026-11-26 on the virtual HEM (test_derive_live passes only by construction — its not-equal pin cannot fail against HKDF-SHA512; a repeated derive answered 409)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-KEY-005", "REQ-OPS-004", "REQ-API-013", "REQ-OPS-006"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/derive — ECDH+HKDF derived key stored on device

The SDK SHALL provide `ehem_key_derive(ctx, params, kid_out, record_out)`
over `POST /api/keymgmt/derive`, taking a `const ehem_key_derive_params *`
whose peer is at most one of `ext_kid` and `pubkey` — none selects an HMAC
SHA2 parent — and sending `{kid, label, type[, ext_kid | pubkey][, mode][,
descr][, hkdf_salt]}`, so that the device stores the key
HKDF-SHA512(salt = `hkdf_salt`, IKM, info =
`"encedo-derive:v1:" ‖ <target type, lowercase>`) and returns its KID in
`kid_out` (the optional `record_out` and `return_pubkey` are REQ-KEY-012).

- **Params struct:** `typedef struct ehem_key_derive_params { const char
  *kid; const char *label; const char *type; const char *ext_kid; const
  uint8_t *pubkey; size_t pubkey_len; const char *mode; const uint8_t
  *descr; size_t descr_len; const uint8_t *hkdf_salt; size_t
  hkdf_salt_len; int return_pubkey; } ehem_key_derive_params;` —
  `return_pubkey` is REQ-KEY-012's.
- **IKM** (OAS 5142-5153): with `ext_kid` (a stored key) or `pubkey` (raw
  peer bytes) the IKM is the ECDH shared secret Z of `kid` and the peer,
  exactly as long as Z (SP 800-56A x-coordinate, or the RFC 7748 X25519 /
  X448 output); `kid` is then a stored private key with the `ECDH` flag
  (SECP*, CURVE25519, CURVE448, or ED25519 with `ECDH`), the peer of the
  same curve (X25519 and Ed25519+ECDH mixable). With neither peer `kid` is
  an HMAC `SHA2-256` / `SHA2-384` / `SHA2-512` key and its secret is the
  IKM (a key hierarchy diversified by `hkdf_salt`; SHA3, SHA1 and other
  parents → 406).
- **KDF and output** (OAS 5155-5162): HKDF-SHA512 (RFC 5869) with the salt
  (absent = none) and the info above (e.g. `encedo-derive:v1:sha2-256`,
  `…:secp256r1`, `…:sha1`, `…:aes256`). SECP* targets reduce L + 8 bytes
  to a scalar in [1, n − 1] (FIPS 186-5 A.2.1); every other target stores
  the HKDF output as is (X25519 32, X448 56, Ed25519 32, Ed448 57, HMAC =
  digest size, SHA1 seed 20, AES 16 / 24 / 32 B) — so an external party
  with the same inputs reproduces the key. Keys derived by 1.2.x are not
  reproduced by 1.3.x.
- **Targets:** the 18 names of OAS 11592 — `SECP256R1/384R1/521R1/256K1`,
  `CURVE25519/448`, `ED25519/448`, `SHA2-256/384/512`, `SHA3-256/384/512`,
  `SHA1`, `AES128/192/256`; ML-KEM, ML-DSA and unknown names are a device
  400 (reported after the IKM, so an IKM failure answers 406 first).
- **`mode`** — optional, verbatim (the six literals of REQ-KEY-005):
  SECP* targets take the mode's flags (or `HPKE` alone for P-256 / P-384 /
  P-521), CURVE25519 / CURVE448 take `ECDH_RAW` or `HPKE`, ED25519 takes
  `ECDH` / `ECDH_RAW`, the others ignore it (OAS 5164-5169, 11616-11621),
  except that `HPKE` with any other target (SECP256K1, Edwards, symmetric)
  is a device 400 after the IKM (OAS 5250-5252); another printable value
  of 1..16 characters is a device 400 before the IKM, and an empty,
  non-printable or longer-than-16-character mode is silently ignored (the
  key is derived without those flags — a SECP* target then has none), as
  for create; a derived key never carries `ATT`, and a derived symmetric
  key carries no flag.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`,
  `params` or `kid_out`; `kid` or a given `ext_kid` not 32 hex; both
  `ext_kid` and `pubkey`; `pubkey` NULL with a nonzero length, or given
  with a length of 0 or above 67 (the largest peer, a P-521 compressed
  point); `type` NULL, empty, above 16 chars or not printable; the label
  and descr policy of REQ-KEY-005 (1..64 printable; ≤ 128 B; no `EXTAID`
  prefix); `hkdf_salt` NULL with a nonzero length, or given with a length
  of 0 or above `EHEM_HKDF_SALT_MAX` (128, the shared HKDF cap of
  REQ-OPS-006).
- **Scope:** the SDK requests the exact `keymgmt:gen`, shared with create
  (REQ-KEY-005; import uses `keymgmt:imp`); the device also accepts
  `keymgmt:derive`, and no
  `keymgmt:use:<kid>` is needed for the parent (OAS 5174-5176).
- **Status codes** (REQ-API-013): 400 → `EHEM_ERR_ARG`; 406 (IKM failed —
  `kid` not found or not a private key with `ECDH` (an HPKE-only or an
  imported key), `ext_kid` not found / another curve / no `ECDH`, a peer
  of the wrong length or not a valid point, an unsuitable HMAC parent; or
  an HKDF / storage / memory failure) → `EHEM_ERR_DEVICE`; 409 (the derived
  key already stored — same KID — the user part of the storage full, FLS,
  busy, not initialised) → `EHEM_ERR_STATE`; 500 (out of memory for the
  reply; the key is stored) → `EHEM_ERR_DEVICE`; 401 / 403 per
  REQ-AUTH-003.

**Pipeline, peer rule and scope (fw 1.2.2, history):** shared =
ECDH(`kid` private, peer) via CRYPTO_DeriveKey → HKDF-SHA256(shared,
salt=∅, info = `"encedo-<type>"`, api_keymgmt.c:20-36) → REPO_GenKey_* with
the output as seed; the peer was **exactly one** of `ext_kid` / `pubkey`;
17 non-PQC targets; `mode` NIST-only; errors 406 (ECDH / HKDF / repo
failure, including dedup) → `EHEM_ERR_DEVICE`. The handler accepted
`keymgmt:derive` OR `keymgmt:gen` (api_keymgmt.c:1329); the SDK requested
`keymgmt:gen`, proven live by the hem-api-tester and shared with
REQ-KEY-005's cached token (python OQ-23). The 1.x call was
`ehem_key_derive(ctx, kid, label, type, ext_kid, pubkey, pubkey_len,
mode, descr, descr_len, out_kid)`.

**Rationale:** M7 milestone item; the Manager relies exclusively on
derive (not raw ecdh) for key agreement — two parties that share pubkeys
and a `type` deterministically converge on the same key, giving
pair-wise symmetric channels without transporting key material.
*(fw 1.2.2, history:)* **Firmware quirk to arbitrate live:** the handler fed wc_HKDF an input
length equal to the TARGET key length, not the actual ECDH secret length
(`wc_HKDF(WC_SHA256, tmpbuf, outlen, …)` with `outlen` already
overwritten by the target size, api_keymgmt.c:1465-1600) — when the
ECDH secret is shorter than the target (e.g. X25519 32 B → SECP521R1
66 B) the HKDF input includes stale stack bytes, potentially making the
doc's determinism claim false for those combos.

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** 1.3.0 fixed the IKM
length (IKM = Z, exactly as long as the secret) and moved the KDF to
HKDF-SHA512 with a versioned info string and an optional salt (DEV-428,
DEV-429; api_keymgmt.c:47-75, OAS 5155-5162); the stored key is the HKDF
output itself (SECP*: the FIPS 186-5 scalar reduction), so the 1.2.2
finding "the repo applies an undisclosed transformation; derive is
device-side key agreement only" no longer holds and the rationale's
"two parties converge" holds for external implementations too — the
live test becomes a byte-exact reproduction (the baseline's
not-equal pin passed only because the local side still used
HKDF-SHA256). 1.3.0 also added the HMAC parent (DEV-481, OAS 5150-5152):
no peer is now a valid request, so the 1.x "exactly one peer" rule is
replaced by "at most one" — both are still a device 400
(api_keymgmt.c:2031-2034). The salt is new input with deterministic
bounds (1..128 B, OAS 11629-11636), the `SHA1` target is new (DEV-481),
and the `ECDH_RAW` / `HPKE` modes apply to derived keys (OAS 5164-5169).
A repeated derive answers 409 — the derived key's KID is already stored
(api_keymgmt.c:2416 "derived key stored already -> 409 (as import, was
406)"; baseline 2026-11-26) — and maps to `EHEM_ERR_STATE` (decision D2).
Ten positional arguments became a params struct with the new optional
fields (decision D16); the scope stays `keymgmt:gen` (exact match on
1.3.x, OAS 282). The stale-stack quirk is gone with the IKM fix, so
"secret shorter than the target" derives (e.g. X25519 → SECP521R1).

**Acceptance criteria:**
- [x] Rev 4, unit (fake transport): byte-exact bodies for an `ext_kid`
      peer, a `pubkey` peer, no peer (no `ext_kid` / `pubkey` member), a
      given `hkdf_salt` (base64), and `mode` / `descr` only when given;
      `{"kid"}` parsed into `kid_out`; scope `keymgmt:gen` declared.
      — 2026-11-27 (STEP-M14-120): tests/unit/test_keymgmt.c
      `test_derive_ext_kid_body` (`{"kid","label","type","ext_kid"}` —
      no mode / descr member when not given —, kid parsed, the token eJWT
      `keymgmt:gen`), `test_derive_pubkey_full_body` (`pubkey`, `mode`,
      `descr` as std base64, in order), `test_derive_hmac_parent_body`
      (no peer: exactly `{"kid","label","type"}`, no `ext_kid` / `pubkey`
      member, scope `keymgmt:gen`), `test_derive_salt_body` (`hkdf_salt`
      last, `"c2FsdA=="` for the OAS example salt — with a pubkey peer,
      mode and descr, and with the HMAC parent).
- [x] Rev 4, unit: every pre-validation case above → `EHEM_ERR_ARG` with
      zero transport calls (both peers; a 68-byte pubkey; a NULL pubkey
      with a length; a 17-char type; a 65-byte label; a 129-byte or
      `EXTAID…` descr; a salt of length 0 given, a NULL salt with a length,
      a 129-byte salt; a malformed `ext_kid`); neither peer, a 67-byte
      pubkey and a 128-byte salt reach the device.
      — 2026-11-27 (STEP-M14-120): test_keymgmt `test_derive_arg_guards`
      (NULL ctx / params / kid_out / kid / label / type; both peers — also
      an ext_kid with a NULL pubkey that has a length; a 68-byte pubkey, a
      NULL pubkey with a length, a given pubkey of length 0; kid `xyz` and
      33 chars, ext_kid `xyz` and a non-hex 32; type 17 chars, empty, a TAB,
      0x7F; a 65-byte label; a 129-byte and an `EXTAID…` descr; a given
      salt of length 0, a NULL salt with a length, a 129-byte salt → ARG,
      http_status 0, each with its own message, 0 requests; after a device
      409 a refusal carries http_status 0 and a `keymgmt/derive` message; a
      kid-less or malformed-kid 200 → PROTOCOL); `test_derive_bounds_sent`
      (a 67-byte pubkey with a 128-byte salt and a 1-byte salt with a
      64-byte label sent byte-exact) and `test_derive_hmac_parent_body`
      (neither peer sent). Mutation (scratchpad step-m14-120/mut: the 1.x
      exactly-one-peer rule, no salt in the body, no type printable check,
      a zero-length salt accepted): 4 of 81 fail
      (`test_derive_arg_guards`, `_bounds_sent`, `_hmac_parent_body`,
      `_salt_body`).
- [x] Rev 4, unit: 400 → `EHEM_ERR_ARG`, 406 → `EHEM_ERR_DEVICE`, 409 →
      `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE`, 403 →
      `EHEM_ERR_SCOPE_DENIED`, each with `http_status` set.
      — 2026-11-27 (STEP-M14-120): test_keymgmt `test_derive_409_duplicate`
      (STATE / 409, "HTTP 409", one request), `test_derive_status_table`
      (400 → ARG / 400 "rejected input", 500 → DEVICE / 500, 403 →
      SCOPE_DENIED / 403 naming the declared scope `keymgmt:gen`) and
      `test_derive_406_device` (DEVICE / 406 with the payload).
- [x] Rev 4, live on the virtual HEM (byte-exact, `EHEMTEST` keys,
      cleanup per REQ-TEST-003): derive a `SHA2-256` key from a device
      CURVE25519 key and a local X25519 public key, with and without a
      `hkdf_salt`; the device's HMAC over a message with the derived key
      (`ehem_hmac`) equals HMAC-SHA256 keyed with
      HKDF-SHA512(Z, salt, "encedo-derive:v1:sha2-256", 32) computed
      locally (`tests/support/crypto_ref` HKDF-SHA512, decision D13).
      — 2026-11-27 (STEP-M14-120), `v1.3.1-sim`, test_derive_live alone
      under the hem.lock, wolfSSL build (11:33-11:35Z) and OpenSSL build
      (11:36-11:38Z), and in both full runs: `test_hkdf_pipeline_byteexact`
      — a random local X25519 key, a fresh EHEMTEST CURVE25519 parent, Z =
      X25519(local, the parent's get pubkey); the derived SHA2-256 key's
      `ehem_hmac` over a message equals HMAC-SHA256 keyed with
      `ref_hkdf(REF_SHA512, Z, none, "encedo-derive:v1:sha2-256", 32)`, and
      the KID is the first 16 bytes of SHA-1 of that output (`ref_sha1`);
      with a random 16-byte salt the same, a different KID and output.
      Failure injection (a scratch copy with info `…:v2:`): the function
      fails at the HMAC assert (`DIFFERS FROM`); every key deleted.
- [x] Rev 4, live: an HMAC-parent derive — a `SHA2-256` parent derived as
      above (secret known locally), then a `SHA2-256` child from it with no
      peer and a salt — is byte-exact against
      HKDF-SHA512(parent secret, salt, "encedo-derive:v1:sha2-256", 32); an
      HMAC parent of `SHA3-256` → `EHEM_ERR_DEVICE` with http_status 406.
      — 2026-11-27 (STEP-M14-120), `v1.3.1-sim`, both builds:
      `test_hmac_parent_byteexact` — the parent SHA2-256 derived as above
      (its KID = SHA-1 of the local output), a child with no peer member and
      a random 24-byte salt: device HMAC = local HMAC-SHA256 under
      HKDF-SHA512(parent secret, salt, "encedo-derive:v1:sha2-256", 32),
      KID = SHA-1 of it; an EHEMTEST `SHA3-256` parent with no peer →
      DEVICE / 406.
- [x] Rev 4, live: a CURVE25519 target derived from an X25519 agreement has
      the public key X25519(HKDF output, 9) computed locally (via the crypto
      shim's keypair-from-seed), compared through `ehem_key_get`; SECP*
      targets are checked for determinism only (a second identical derive →
      `EHEM_ERR_STATE` with http_status 409) — the shim has no local
      scalar × G.
      — 2026-11-27 (STEP-M14-120), `v1.3.1-sim`, both builds:
      `test_curve25519_target` (with a 32-byte salt) — get type
      `PKEY,ECDH,CURVE25519` (no ATT), the 32-byte public key equal to
      `ehem_x25519_keypair_from_seed(HKDF output)`'s, KID = SHA-1 of it;
      `test_secp_targets_determinism` — SECP256R1 / 384R1 / 521R1 / 256K1
      (mode ExDSA, a salt): points of 33 / 49 / 67 / 33 B, the second
      identical derive (another label) → STATE / 409, and after a delete
      the same KID and point again. Also `test_sha1_target` (the 20-byte
      seed: KID = SHA-1 of HKDF-SHA512(Z, salt, "encedo-derive:v1:sha1",
      20), get type `SHA1`) and `test_ext_kid_peer_byteexact` (AES256 by
      `ext_kid` = the imported local key, KID byte-exact; the same derive
      by `pubkey` → STATE / 409).
- [x] Rev 4, live: SECP521R1 derived from an X25519 agreement succeeds
      (1.2.2 refused it with 406); an HPKE-only parent → `EHEM_ERR_DEVICE`
      with http_status 406; a target `MLKEM768` → `EHEM_ERR_ARG` with
      http_status 400.
      — 2026-11-27 (STEP-M14-120), `v1.3.1-sim`, both builds:
      `test_secp_targets_determinism` (SECP521R1 from a 32-byte X25519 Z
      → OK, a 67-byte point); `test_derive_refusals` — a CURVE25519
      `HPKE` parent → DEVICE / 406, target `MLKEM768` → ARG / 400, mode
      `HPKE` with target AES256 → ARG / 400, no peer with a CURVE25519
      parent → DEVICE / 406, an AES128 derive twice → STATE / 409.
- [x] Live: the exact scope `keymgmt:derive` is accepted (200) by the
      derive endpoint through the internal request path; the SDK keeps
      `keymgmt:gen` for token sharing with create (re-prove on fw
      1.3.1, virtual HEM; the baseline run of 2026-11-26 saw 200).
      — 2026-11-27 (STEP-M14-120), `v1.3.1-sim`, both builds:
      `test_exact_derive_scope_probe` — a derive body through
      `ehem_proto_request_json` with the scope `keymgmt:derive` → 200 (the
      probe key tracked and deleted); the binding's token is `keymgmt:gen`
      (the unit bodies' eJWT).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): body carries `{kid, label, type}` + exactly
      one peer field + `mode`/`descr` only when given; `{"kid"}` parsed;
      error mapping; `EHEM_ERR_ARG` pre-validation (incl. both-peers)
      with zero transport calls.
- [x] ~~byte-exact~~ **RESOLVED AS A CONFLICT (live 2026-07-18, rev2):**
      the documented pipeline is NOT externally reproducible. The device's
      derived SHA2-256 key produced a MAC matching NONE of 85 candidate
      local reconstructions (incl. the doc-exact RFC 5869 HKDF over the
      raw wolfCrypt X25519 secret that CRYPTO_DeriveKey provably outputs —
      crypto.c:363 wc_curve25519_shared_secret_ex, source verified). The
      repo's key-generation step (`REPO_GenKey_*`, source ABSENT from the
      firmware checkout — repo.c defines no REPO_* functions) applies an
      undisclosed extra transformation to the seed. Consequence recorded
      in the header doc: derive is device-side key agreement only; the
      doc's "two parties converge" holds at most between HEM devices, not
      for external implementations. Pinned by assert_memory_not_equal in
      test_derive_live (a doc-conformant firmware change would surface as
      a test failure). Upstream doc filing candidate.
- [x] Live (determinism, equal-length combo, 2026-07-18): derive ED25519
      twice from identical inputs → the repo DEDUP-rejected the second
      derive with 406 — identical material, determinism proven (and a new
      fact: derived keys join the same dedup domain as imports).
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18):** secret < target is
      REJECTED device-side — SECP521R1 from an X25519 source → 406 on the
      first derive; the stale-stack HKDF read is unreachable in practice
      for cross-family derives. (Same-family long targets, e.g. P-521
      source → P-521 derive, remain untested — the source secret is 66 B
      there, so no stale read occurs anyway.)
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18):** the exact scope
      `keymgmt:derive` IS accepted (200) on fw v1.2.2-DIAG, matching
      api_keymgmt.c:1329; the SDK keeps `keymgmt:gen` for token sharing
      with create/import.
