---
id: REQ-KEY-005
title: Binding for /api/keymgmt/create — generate a key on the device
status: verified
priority: must
revision: 5   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt and test_keymgmt_mutate_live; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 4: 2026-11-27 (STEP-M14-240 done): needs-reverify → implemented — the 2.0.0 ehem_key_create with record_out / return_pubkey (6ec6723); every criterion ticked, live. Rev 3: 2026-11-26 (M14): meaning change — label 1..64 printable ASCII and descr ≤ 128 B (public EHEM_KEY_LABEL_MAX / EHEM_KEY_DESCR_MAX); a descr starting with the 6 bytes "EXTAID" is refused client-side (the descr policy create / import / derive / update share); the mode vocabulary is the six 1.3.1 literals and a NIST key without a mode gets no usage flag (the 1.2.2 "ECDH-only default" is gone); the type vocabulary has 24 literals (SHA1 added); a full user storage is 409 → EHEM_ERR_STATE, 406 a keygen / storage failure, a device 400 → EHEM_ERR_ARG (REQ-API-013); the 1.2.2 limit records move to History; verified → needs-reverify until STEP-M14-100. Rev 2: see source and git history
source: ARCHITECTURE.md §6, §11 (M3 integration tests create EHEMTEST keys); encedo-hem-api-doc keymgmt/create.md; encedo-hem-python-api keymgmt.py (label ≤31, NIST-ECC mode default, descr cap); HEM-SDK-6 (generate); approved 2026-07-16; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping), D8 (label / descr limits 64 / 128 and the reserved descr prefix "EXTAID" checked client-side) and D16 (EHEM_KEY_LABEL_MAX 64, EHEM_KEY_DESCR_MAX 128, "EXTAID" reserved, 24 creatable types with SHA1) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 472-483 (ECDH_RAW mode, reserved EXTAID prefix), 4730-4880 (create: flags per type, ECDH_RAW, reserved descr, access, check order, 400 / 406 / 409, storage reserve), 11227-11241 (type / mode table), 11397-11420 (KeymgmtLabel, KeymgmtDescr, KeymgmtTypeName), 11475-11507 (KeymgmtCreateRequest) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:39-45 (is_reserved_descr), :1230-1265 (the six mode literals; an empty, longer than 16 or non-printable mode is skipped), :1327-1335 (HPKE type check), :1410-1418 (SHA1 seed), :1505-1509 (REPO_ERR_NO_SPACE → 409) and Firmware/src/repo.h:80-81 (label 64, descr 128), :84-86 (8128 B system reserve) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items label-descr-limits, reserved-descr-extaid, create-modes-and-flags; SDK src/proto_keymgmt.c:387, :410, :443-468, include/ehem/keymgmt.h:112-145); baseline run 2026-11-26 on the virtual HEM (N5: mode ECDH_RAW through the pass-through creates a raw-ECDH key)
depends_on: ["REQ-AUTH-003", "REQ-API-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/create — generate a key on the device

The SDK SHALL provide `ehem_key_create(ctx, params, kid_out, record_out)`
over `POST /api/keymgmt/create` (exact scope `keymgmt:gen`), sending
`{type, label[, mode][, descr(base64)]}` from `ehem_key_create_params`
after refusing with `EHEM_ERR_ARG`, without network I/O, a label that is
not 1..`EHEM_KEY_LABEL_MAX` (64) printable ASCII bytes and a descr that is
longer than `EHEM_KEY_DESCR_MAX` (128) bytes or starts with the 6 bytes
`EXTAID`, and returning the new 32-hex `kid` in `kid_out` (the optional
`record_out` and `return_pubkey` are REQ-KEY-012).

- `type` — the 24 creatable literals of OAS 11417-11420:
  `SECP256R1/384R1/521R1/256K1`, `CURVE25519/448`, `ED25519/448`,
  `MLKEM512/768/1024`, `MLDSA44/65/87`, the HMAC names
  `SHA2-256/384/512`, `SHA3-256/384/512`, `SHA1` (a 20-byte HOTP / TOTP
  seed, usable only by `crypto/hmac/otp`, REQ-OPS-012) and
  `AES128/192/256` (AES has no dash; HMAC uses the raw hash name;
  `AES256` also serves ChaCha20-Poly1305). Passed through as given — the
  SDK keeps no allowlist (a later firmware may extend the set); an unknown
  type, `GENERIC_DER` included, is a device 400 → `EHEM_ERR_ARG`.
- `label` — 1..64 bytes of 0x20..0x7E (OAS 11397-11404); NULL, empty,
  longer or with another byte → `EHEM_ERR_ARG`, no I/O.
- optional `mode` — passed through verbatim, no default; the 1.3.1
  literals are `ECDH`, `ExDSA`, `ECDH,ExDSA`, `ECDH_RAW`,
  `ECDH_RAW,ExDSA`, `HPKE` (case-sensitive). Resulting flags (OAS
  4742-4760): SECP* get exactly the mode's flags and **none** when `mode`
  is absent — a NIST key created without a mode can neither sign nor agree;
  `ECDH_RAW` is `ECDH` plus the raw flag (the raw ECDH secret without the
  `raw_ecdh_enabled` policy, REQ-OPS-004); `HPKE` alone for P-256 / P-384
  / P-521, CURVE25519 / CURVE448 and ML-KEM (any other type → device 400);
  CURVE25519 / CURVE448 get `ECDH` (plus `ECDH_RAW` with an `ECDH_RAW`
  mode), or `HPKE` alone with mode `HPKE`; ED25519 always gets `ExDSA`
  (plus `ECDH` / `ECDH_RAW`); ED448,
  ML-DSA and the symmetric types ignore `mode`. The device silently
  ignores an empty, non-printable or longer-than-16-character mode (the
  key is then created without its flags, OAS 11494-11496) — the header
  says so.
- optional `descr` — raw bytes, base64-encoded by the SDK, omitted when
  NULL / 0; above 128 bytes or starting with `EXTAID` (the descr of a paired
  authenticator app, OAS 481-483, 4767-4768) → `EHEM_ERR_ARG`, no I/O.
  This descr policy (bound, reserved prefix) is shared by update, import
  and derive (REQ-KEY-007, REQ-KEY-008, REQ-KEY-009); a 5-byte `EXTAI` or a
  descr with `EXTAID` later than byte 0 is accepted.
- **Status codes** (REQ-API-013): 400 → `EHEM_ERR_ARG` (http_status 400);
  406 (RNG / keygen error, out of memory, flash write or repository read
  failure, repository not ready) → `EHEM_ERR_DEVICE`; 409 (FLS, busy, not
  initialised, or the user part of the storage full — the last 8128 B are
  reserved for system records, OAS 4784-4785) → `EHEM_ERR_STATE`; 500
  (out of memory; the key may already be stored) → `EHEM_ERR_DEVICE`; 401 /
  403 per REQ-AUTH-003.
- The KID is the first 16 bytes of SHA-1 of the public key (asymmetric) or
  the secret (symmetric) (OAS 4738-4740).

**Rationale:** M3's milestone definition requires integration tests that
*create and delete* `EHEMTEST` keys end-to-end, and `keys rm` needs
disposable live targets — so the create binding lands in M3. M3 verifies
it live for at least ED25519; the per-family generation matrix (every
family created, used, deleted) plus hardware `random` remain M5 (its
placeholder stands).

**Limits and mode default (fw 1.2.2, history):** the label max was 32
(firmware repo.h:64 `STOREDKEY_LABEL_MAX_LENGTH 32`; live probe
2026-07-16 — 32 accepted, 33 → 400; the python client's ≤ 31 was
over-strict), and the descr was capped at 64 client-side because fw
1.2.2 stored it with `STOREDKEY_DESCR_MAX_LENGTH == 64` and read it back
into a fixed 64-byte buffer with a clamped copy — a longer descr was
silently truncated on read, while the create side's broken
`isvalid_base64` length check (misc.c:577/597) accepted it. A NIST-P key
defaulted to ECDH-only, so a signing key had to pass a mode containing
`ExDSA` (python OQ-19).

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.x doubled both
limits (repo.h:80-81, DEV-424: label 64, descr 128), validates the descr
with a strict base64 check bounded at 128 decoded bytes, and reads it
back in full (study item label-descr-limits); the SDK's caps follow and
become public constants (user decision D16) so callers size their
buffers from the header, not from a REQ. The descr prefix `EXTAID` marks a
paired authenticator; 1.3.1 refuses it in create, import, derive and
update with 400 and an audit ERROR entry (api_keymgmt.c:39-45, DEV-519) —
a deterministic rejection the SDK makes locally instead (decision D8),
which also keeps the audit log clean. The mode set grew (`ECDH_RAW`,
`ECDH_RAW,ExDSA`, DEV-520; `HPKE`, DEV-503) and the NIST default changed:
a SECP* key without a mode gets no usage flag at all (OAS 4743-4745), so
"the device defaults to ECDH" is now wrong and the header says what
happens per family. The SDK still keeps no mode or type allowlist (a later
firmware can extend both; an unknown value is a deterministic device 400
that REQ-API-013 maps to `EHEM_ERR_ARG`). The type vocabulary gains `SHA1`
(api_keymgmt.c:1410-1418, DEV-481). A full user storage is now 409
(api_keymgmt.c:1508 "DEV-457: no space for user keys -> 409") and maps to
`EHEM_ERR_STATE` with the other storage-state conditions (decision D2).

**Acceptance criteria:**
- [x] Request body carries exactly the given `{type, label[, mode][,
      descr(b64)]}`; kid parsed from the reply (fake-transport unit tests
      asserting body bytes). — test_create_minimal, test_create_full_body
      (byte-exact `{"type":...,"label":...,"mode":...,"descr":"AQID"}`).
- [x] Declares scope `keymgmt:gen` (unit test). — test_create_minimal decodes
      the token-acquisition eJWT and asserts `"scope":"keymgmt:gen"`.
- [x] Rev 3, unit (fake transport): a 65-byte label, an empty or NULL
      label, a label with a byte outside 0x20..0x7E, a 129-byte descr, and a
      descr `EXTAID…` (6 bytes and longer) → `EHEM_ERR_ARG` with zero
      transport calls; a 64-byte label, a 128-byte descr, a 5-byte `EXTAI`
      descr and a descr `xEXTAID` reach the device with the expected body.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keymgmt.c
      `test_create_label_too_long` (65 bytes and "" → ARG, http_status 0,
      "1..64"), `test_create_arg_guards` (NULL label),
      `test_create_label_nonprintable` (TAB, 0x7F, UTF-8 `0xC3 0xA9`, 0x1F),
      `test_create_descr_too_long` (129 → ARG, "128"),
      `test_create_extaid_reserved` (`EXTAID` and `EXTAID` + 32 bytes →
      ARG "…reserved for paired authenticators", 0 requests; `EXTAI` body
      `"descr":"RVhUQUk="`, `xEXTAID` body `"descr":"eEVYVEFJRA=="`),
      `test_create_label_max_ok` (the 64-byte label byte-exact in the body),
      `test_create_descr_max_ok` (128 bytes, the body byte-exact). The same
      shared helpers (`check_label`, `check_descr` in src/proto_keymgmt.c)
      guard import, derive and update: `test_import_arg_guards`,
      `test_derive_arg_guards`, `test_update_arg_guards` (65-byte label,
      129-byte descr, `EXTAID…` → ARG, 0 requests; update with a 64-byte
      label + 128-byte descr sent). Mutation (scratchpad step-m14-100/mut:
      the 1.x 32 / 64 limits, no EXTAID check): the max_ok, EXTAID and the
      update / import / derive guard tests fail.
- [x] Rev 3, unit: `EHEM_KEY_LABEL_MAX` is 64 and `EHEM_KEY_DESCR_MAX` is
      128 in `include/ehem/keymgmt.h`; a mode `ECDH_RAW` and a type `SHA1`
      pass through byte-exact.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_limit_macros` (64,
      128, and `EHEM_KEY_SEARCH_PATTERN_MAX` 128, `EHEM_KEY_PUBKEY_MAX`
      2592), `test_create_raw_mode_and_sha1_body` (bodies exactly
      `{"type":"SECP256R1","label":"raw","mode":"ECDH_RAW"}`,
      `{"type":"SHA1","label":"otp seed"}`, and `ECDH_RAW,ExDSA` / `HPKE`
      likewise).
- [x] Rev 3, unit: device 400 → `EHEM_ERR_ARG`, 406 → `EHEM_ERR_DEVICE`,
      409 → `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE`, each with
      `http_status` set.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_create_400_arg` (ARG /
      400, "rejected input"), `test_create_406_device` (DEVICE / 406), new
      `test_create_409_full` (409 → STATE / 409, 500 → DEVICE / 500, one
      request each).
- [x] Live: create an `EHEMTEST`-labeled ED25519 key with a descr →
      returned kid appears in list with that label/descr (integration
      test; cleanup per REQ-TEST-003) — tests/integration/test_keymgmt_mutate_live.c
      (re-prove on fw 1.3.1, virtual HEM).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, alone under the hem.lock
      (10:18-10:19Z) and in the full run: test_keymgmt_mutate_live
      `test_create_list_delete` — the 6-byte descr and the label in the list
      entry; delete, second delete → NOT_FOUND / 404, get → NOT_FOUND / 404.
- [x] Rev 3, live on the virtual HEM: a 64-character `EHEMTEST` label and
      a 128-byte descr round-trip unchanged through list and get; a create
      through the internal request path with a descr starting `EXTAID` →
      400 and no key is created (the list walk finds no new kid).
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_keymgmt_mutate_live
      `test_label_descr_limits_roundtrip` (an AES256 key, label =
      `EHEMTEST-…` padded to 64 characters, descr = 128 bytes: both equal in
      the list entry and in get) and `test_extaid_descr_refused` (the public
      call → ARG, http_status 0; the body `{"type":"AES256","label":…,
      "descr":<base64 of "EXTAID" + 32 bytes>}` through
      `ehem_proto_request_json` → ARG / 400; every kid of the walk after it
      was in the walk before it). The test now links the internal request
      path (tests/integration/CMakeLists.txt).
- [x] Rev 3, live: the list `type` of created keys is `ATT,PKEY,SECP256R1`
      for SECP256R1 without a mode, `ATT,PKEY,ECDH,ECDH_RAW,SECP256R1` with
      mode `ECDH_RAW`, `ATT,PKEY,HPKE,CURVE25519` for CURVE25519 with mode
      `HPKE`, and `ATT,SHA1` for `SHA1`; ED25519 with mode `HPKE` →
      `EHEM_ERR_ARG`, http_status 400, no key created. Each string, and any
      difference from the OAS, is recorded in docs/FW-1.3.1-DIFFERENCES.md.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`: test_keymgmt_mutate_live
      `test_create_mode_type_strings` — exactly those four strings (each
      classified: modes 0; ECDH | ECDH_RAW; HPKE; family HMAC_SHA1 with role
      ATT), ED25519 + `HPKE` → ARG / 400 and no new kid in the walk. The
      differences log row "`POST /api/keymgmt/create` — modes, `SHA1`,
      limits, the reserved `EXTAID`" records them: no difference from the
      OAS.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Label over 32 bytes, descr over 64 bytes, or a non-printable label
      → `EHEM_ERR_ARG` without any transport call; a 32-byte label and a
      64-byte descr are accepted and reach the device; device 400
      (unsupported type/invalid mode) → `EHEM_ERR_DEVICE` with payload;
      406 (repo full) → `EHEM_ERR_DEVICE` (unit tests). —
      test_create_label_too_long (33) / _descr_too_long (65) /
      _nonprintable (0 requests), test_create_label_max_ok (32) /
      _descr_max_ok (64) assert the body reaches the device,
      test_create_400_device, test_create_406_device.
- [x] RESOLVED (live probe, STEP-M5-010, 2026-07-16): actual label max is
      **32** (32 accepted, 33 → device 400) and descr max is **64** (both
      64 and 65 accepted on create — the device's create-side length check
      is broken — but the get-side readback buffer is 64 bytes with a
      clamped copy, so >64 truncates silently). SDK now enforces label ≤32
      and descr ≤64 client-side (both `EHEM_ERR_ARG`). Probe via the
      internal request path to bypass client validation; keys deleted
      immediately (EHEMTEST prefix, REQ-TEST-003).
