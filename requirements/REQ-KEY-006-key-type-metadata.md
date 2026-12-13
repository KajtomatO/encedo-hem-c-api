---
id: REQ-KEY-006
title: Client-side key-type classifier — typed metadata from device type strings
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-100 done): needs-reverify → verified — its steps 050 and 100 are done and every criterion is ticked (c20a285 adds SHA1, ECDH_RAW, HPKE and PQC; the 24-type matrix on the virtual HEM). Rev 2: 2026-11-26 (M14): meaning change — ECDSA signatures are raw r||s of exact length (64 / 96 / 132 / 64 B), so ehem_key_type_info drops `sig_der` and renames `sig_max_len` to `sig_len` (the exact length of every signing family); family EHEM_KEY_FAMILY_HMAC_SHA1 ("SHA1") appended at the end of the enum; the 1.3.1 tokens ECDH_RAW and HPKE become mode bits (1u<<2, 1u<<3) and PQC a role bit (1u<<4); the flag-set form is now also get's; the bare names stay for imported and derived keys; the 1.2.2 size and vocabulary records move to History; verified → needs-reverify until STEP-M14-050 (raw sizes) and STEP-M14-100 (vocabulary)
source: ARCHITECTURE.md §11 (M4: "key-type metadata exposed so consumers can build local length tables"); HEM-OP-2, HEM-OBJ-5 (consumer mapping table); encedo-hem-api-doc keymgmt/list.md + get.md (type vocabulary); live my.ence.do fw v1.2.2-DIAG 2026-07-16 (flag-set form, STEP-M3-010); encedo_firmware api_keymgmt.c (per-family type emission); approved 2026-07-16; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D1 (removed public fields listed in the 2.0 migration notes), D6 (raw r||s; `sig_der` removed, `sig_max_len` renamed `sig_len`) and D16 (EHEM_KEY_FAMILY_HMAC_SHA1 at the end of the enum; EHEM_KEY_MODE_ECDH_RAW (1u<<2), EHEM_KEY_MODE_HPKE (1u<<3), EHEM_KEY_ROLE_PQC (1u<<4); 24 creatable types) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 2 ("ECDSA signatures are raw r || s … keytype.c") and phase 3; OAS 1.3.1 436 (raw r||s), 5743-5744 and 11949-11953 (exdsa/sign output sizes), 11982-11985 (verify input exactly 2 × the curve size), 11227-11241 (type / mode table), 11264-11280 (type string: flag order, ECDH_RAW only with ECDH, HPKE-only keys, no ATT on imported / derived keys, an unknown subtype leaves the name empty, at most 47 chars), 5164-5169 (derived symmetric keys carry no flag), 11417-11420 (24 type names) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/repo.h:30-32 (PQC bit 8, HPKE bit 7, RAW bit 6), :63-64 (SHA1 = 16, a 20-byte seed) and Firmware/src/repo.c:3115-3261 (`__repo_keytype2string`), Firmware/src/api_keymgmt.c:738 (get emits the flag-set form) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items keytype-ecdsa-raw, keytype-vocabulary), classic study (item ecdsa-raw-rs) and PQC study (item hpke-key-mode-classifier) (SDK src/keytype.c:10-13, :28-61, :95-115, include/ehem/keymgmt.h:422-488); baseline run 2026-11-26 on the virtual HEM (test_sign_live: P-256 64 B and P-384 96 B raw signatures; "ATT,PKEY,ExDSA,ED25519" from get)
depends_on: ["REQ-KEY-001", "REQ-KEY-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Client-side key-type classifier — typed metadata from device type strings

The SDK SHALL provide a pure, network-free classifier
`ehem_key_type_parse(type_str, &out)` that decomposes a device `type`
string into typed metadata: algorithm family (enum), mode flags
(`ExDSA` / `ECDH` / `ECDH_RAW` / `HPKE`), role flags (`ATT` / `PKEY` /
`CERT` / `GENERIC_DER` / `PQC`), and — for families with fixed geometry —
the public-key length as returned by `ehem_key_get` (REQ-KEY-003) and the
exact signature length as returned by `ehem_sign` (REQ-OPS-001, raw
`r || s` for ECDSA) or `ehem_mldsa_sign` (REQ-OPS-008).

- **Struct** (`ehem_key_type_info`): `family`, `modes`, `roles`,
  `pubkey_len`, `sig_len` — `sig_der` is removed and `sig_max_len` is
  renamed `sig_len` (every signing family's length is exact on 1.3.x);
  both changes are in the 2.0 migration notes (REQ-API-012).
- **Sizes:** `sig_len` — SECP256R1 64, SECP384R1 96, SECP521R1 132,
  SECP256K1 64 (raw `r || s`, each half zero-padded to the curve size),
  ED25519 64, ED448 114, MLDSA44 2420, MLDSA65 3309, MLDSA87 4627, 0 for
  every family that cannot sign. `pubkey_len` (unchanged) — SECP*
  compressed SEC1 point 33 / 49 / 67 / 33, CURVE25519 32, CURVE448 56,
  ED25519 32, ED448 57, ML-KEM 800 / 1184 / 1568, ML-DSA 1312 / 1952 /
  2592; 0 for the symmetric families and for `CERT` / `DER_PKEY`, whose
  material varies (a certificate DER; the compressed point of the EC key
  behind a private-key DER record).
- **Families:** the 24 creatable types (OAS 11417-11420) plus the two DER
  record kinds `CERT` and `DER_PKEY`. `EHEM_KEY_FAMILY_HMAC_SHA1` (device
  token `SHA1`, the HOTP / TOTP seed) is appended **after** the last
  existing value, so no existing enum value changes;
  `ehem_key_family_str` returns `"SHA1"` for it.
- **Bits:** modes `EHEM_KEY_MODE_EXDSA (1u<<0)`, `EHEM_KEY_MODE_ECDH
  (1u<<1)`, `EHEM_KEY_MODE_ECDH_RAW (1u<<2)`, `EHEM_KEY_MODE_HPKE (1u<<3)`;
  roles `EHEM_KEY_ROLE_ATT (1u<<0)`, `_PKEY (1u<<1)`, `_CERT (1u<<2)`,
  `_GENERIC_DER (1u<<3)`, `EHEM_KEY_ROLE_PQC (1u<<4)` — each set exactly
  when its token is present in the string.
- **Input shapes** (both handled):
  - the **comma-separated flag set** — `ATT`, `PKEY`, `ECDH`, `ECDH_RAW`,
    `ExDSA`, `CERT`, `PQC`, `HPKE` in that order, then the type name, at
    most 47 chars (OAS 11264-11280) — which list, search, get and the
    create / derive replies all send on 1.3.x, e.g.
    `ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1`, `ATT,PKEY,HPKE,CURVE25519`,
    `ATT,PKEY,PQC,HPKE,MLKEM768`, `ATT,SHA1`, `ECDH,CURVE25519` (an
    imported key or a pairing record), `ATT,PKEY,GENERIC_DER`,
    `CERT,GENERIC_DER`;
  - the **bare algorithm name**, which 1.3.x still sends for keys that
    carry no flag at all — a derived symmetric key (`AES256`) or an
    imported SECP* key without a mode (`SECP256R1`) (OAS 5169, 11270-11271).
    The 1.2.2 get literals `CERT` / `DER_PKEY` are still parsed (tolerance);
    1.3.x no longer sends them.
- **DER records** classify by their role tokens: `CERT` + `GENERIC_DER` →
  `CERT`; `GENERIC_DER` without `CERT` → `DER_PKEY`, independent of token
  order.

Tolerant parsing (ARCHITECTURE §6): unrecognized tokens are skipped
without error (firmware may add flags); a string with no recognizable
algorithm token — including 1.3.x's empty name for an unknown subtype,
e.g. `PKEY,` (OAS 11278-11279) — classifies as family *unknown* with
whatever flags were recognized — never a hard failure. The classifier
allocates nothing and performs no I/O, so consumers can run it per list
entry for free (HEM-OP-2's zero-round-trip length table; HEM-OBJ-5's
attribute mapping).

**Rationale:** M4 milestone item. The PKCS#11 consumer must answer length
queries locally (HEM-OP-2) and map search records to attributes
(HEM-OBJ-5: `CKA_KEY_TYPE`, `CKA_SIGN` from ExDSA, `CKA_DERIVE` from
ECDH) without re-deriving the device's string vocabulary itself.
REQ-KEY-001 deliberately preserves `type` verbatim; this REQ is the typed
view on top. *(fw 1.2.2, history: signature sizes were wire-format sizes —
DER for ECDSA per REQ-OPS-001 — and fixed r‖s sizes after conversion were
the consumer's table.)*

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** 1.3.x returns ECDSA
signatures as raw `r || s`, each half zero-padded big-endian to the curve
size — 64 / 96 / 132 / 64 bytes for P-256 / P-384 / P-521 / secp256k1 —
and `exdsa/verify` takes exactly that length (OAS 436, 5743-5744,
11949-11953, 11982-11985); the baseline run of 2026-11-26 received 64 and
96 bytes. Every signing family's length is now exact, so a DER flag is
meaningless and a "maximum" is misleading: the field goes and the length
is renamed `sig_len` (user decision D6). The removal is deliberate — a
consumer that relied on DER gets a compile error rather than a silent
format change — and the raw form is exactly PKCS#11 `CKM_ECDSA`'s output,
so the 1.x note "fixed-size r‖s conversions are the consumer's" is gone.
The 1.3.1 vocabulary adds the `SHA1` type (OTP seed; repo.h:63-64), the
`ECDH_RAW` flag (repo.h:32, only ever with `ECDH`) and the `HPKE` flag
(repo.h:31, an HPKE-only key with neither `ECDH` nor `ExDSA`); `PQC` was
already sent by 1.2.2 and skipped as unknown. Without the new bits a
consumer cannot tell a raw-ECDH key or an HPKE-only key from the type
string, so they become typed (decision D16; the PQC study proposed the
reverse order for the two mode bits — the decision fixes ECDH_RAW = bit 2,
HPKE = bit 3). The new family goes at the end of the enum so the values
callers may have stored stay valid (keymgmt study design question 6).
get now emits the full flag-set form for every record
(api_keymgmt.c:738); the bare names remain a real 1.3.x shape for
flagless keys, not only a tolerance.

**Acceptance criteria:**
- [x] Every documented bare algorithm name and all four live-observed
      flag-set strings classify to the correct family, modes, and roles
      (unit tests, no fake transport needed). — test_keytype
      test_bare_names (25 names) + test_live_flag_sets. NEW live
      observations (M4 tool demo, 2026-07-16): freshly created keys list
      as `ATT,PKEY,ExDSA,ED25519` and `ATT,PKEY,ExDSA,SECP256R1` — the
      ExDSA token appears on ED25519 too, and created keys carry ATT+PKEY;
      both classified correctly with no parser change.
- [x] Unknown tokens (e.g. a fabricated `NEWFLAG,ED25519`) are skipped:
      classification succeeds with the known tokens honored; a string with
      no algorithm token yields family unknown without error (unit tests).
      — test_tolerant_parsing (incl. stray commas, GENERIC_DER order
      independence, prefix-of-token rejection).
- [x] Rev 2, unit (tests/unit/test_keytype.c): `sig_len` is 64 / 96 / 132
      / 64 for SECP256R1 / 384R1 / 521R1 / 256K1, 64 for ED25519, 114 for
      ED448, 2420 / 3309 / 4627 for MLDSA44 / 65 / 87 and 0 for every other
      family; `pubkey_len` as listed above; `ehem_key_type_info` has no
      `sig_der` and no `sig_max_len` member (the header and
      docs/API-GUIDE.md "Migrating from 1.x" say so).
      — 2026-11-27 (STEP-M14-050): src/keytype.c FAMILIES (ECDSA 64 / 96 /
      132 / 64, the DER column gone); test_keytype `test_bare_names` (all
      25 names: `sig_len` 64 / 96 / 132 / 64, 64, 114, 2420 / 3309 / 4627
      and 0 for CURVE*, AES*, SHA2-* / SHA3-*, MLKEM*, CERT, DER_PKEY;
      `pubkey_len` unchanged), `test_live_flag_sets` (the ECDH,ExDSA
      SECP256R1 string → 64), `test_tolerant_parsing`, new
      `test_struct_layout` (`sig_len` right after `pubkey_len` and the last
      member: sizeof == offsetof(sig_len) + sizeof(size_t); a dirty struct
      fully rewritten) — 5/5 on every `./dev ci` leg and ASan; the 1.x
      member names no longer compile (every in-tree user was moved:
      test_sign_live, test_keygen_matrix_live). include/ehem/keymgmt.h
      documents `sig_len` and the removal; the API-GUIDE row
      "`ehem_key_type_info` signature fields" lists `sig_der` removed and
      `sig_max_len` → `sig_len`. (The `SHA1` family is STEP-M14-100's
      vocabulary change.)
- [x] Rev 2, unit: `ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1` → SECP256R1 with
      modes ECDH | ECDH_RAW | EXDSA and roles ATT | PKEY;
      `ATT,PKEY,HPKE,CURVE25519` → CURVE25519 with modes HPKE only;
      `ATT,PKEY,PQC,HPKE,MLKEM768` → MLKEM768 with mode HPKE and roles ATT |
      PKEY | PQC; `ATT,PKEY,PQC,MLDSA65` → MLDSA65 with role PQC and
      `sig_len` 3309; `ATT,SHA1` and `SHA1` → `EHEM_KEY_FAMILY_HMAC_SHA1`;
      `ECDH,CURVE25519` → CURVE25519 with mode ECDH and no role;
      `AES256` → AES256 with no flag; `ATT,PKEY,GENERIC_DER` → `DER_PKEY`;
      `CERT,GENERIC_DER` → `CERT`; `PKEY,` → unknown with role PKEY.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keytype.c new
      `test_fw131_flag_sets` — each of those strings with its exact family,
      modes and roles (plus `ATT,PKEY,ECDH,ECDH_RAW,SECP256R1`,
      `ATT,PKEY,SECP256R1` → no mode, `PQC,MLDSA44` → PQC without ATT /
      PKEY, `ECDH,ExDSA,ED25519`, `ATT,PKEY,PQC,HPKE,MLKEM768` pubkey_len
      1184 / sig_len 0, MLDSA65 pubkey_len 1952, `PKEY,` pubkey_len /
      sig_len 0, and the prefixes `ECDH_RA` / `HPK` / `PQ` not taken for the
      tokens); `test_bare_names` gains `SHA1` (26 names, pubkey 0, sig 0).
      src/keytype.c: the SHA1 row and the ECDH_RAW / HPKE / PQC tokens.
      Mutation (scratchpad step-m14-100/mut, tokens and row removed):
      `test_bare_names`, `test_fw131_flag_sets` and `test_family_str`
      fail.
- [x] Rev 2, unit: `EHEM_KEY_FAMILY_HMAC_SHA1` is the enum's last value and
      every earlier value is unchanged (static assertions against the 1.x
      numbering); `ehem_key_family_str` returns `"SHA1"` for it and the
      family-string loop of the test covers it.
      — 2026-11-27 (STEP-M14-100): test_keytype.c file-scope compile-time
      checks (C99 negative-array typedefs) pin UNKNOWN 0 … DER_PKEY 25 and
      HMAC_SHA1 = DER_PKEY + 1, the mode bits 1 / 2 / 4 / 8 and the role
      bits 1 / 2 / 4 / 8 / 16; `test_family_str` — `"SHA1"` for
      HMAC_SHA1, `"unknown"` for HMAC_SHA1 + 1 (nothing after it), the
      round-trip loop now runs SECP256R1 … HMAC_SHA1. The header appends
      the value after `EHEM_KEY_FAMILY_DER_PKEY`.
- [x] Rev 2, live on the virtual HEM: the generation matrix (REQ-TEST-004)
      records the list and get `type` string of each of the 24 created types
      here, and each classifies to its family; every signature it receives
      from `ehem_sign` (six ExDSA families) is exactly `sig_len` bytes.
      *(2026-11-27, STEP-M14-050 — partly: the matrix with its 23-row 1.2.2
      table ran green on `v1.3.1-sim` (alone, `EHEM_ALLOW_DISRUPTIVE=1`,
      89 s): the six ExDSA rows' signatures were exactly `sig_len` — 64 /
      96 / 132 / 64 / 64 / 114 B — and verified locally; all 23 list and
      get `type` strings were the flag-set form, equal to each other, and
      classified to their family. The 24th type (`SHA1`) and recording the
      24 strings here are STEP-M14-100's.)*
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, test_keygen_matrix_live
      alone (`EHEM_ALLOW_DISRUPTIVE=1`, under the hem.lock, wolfSSL build,
      10:23:00-10:24:32Z, 89 s in the test): the 24 list `type` strings,
      each equal to get's and classified to its row's family —
      `ATT,PKEY,ECDH,ExDSA,SECP256R1`, `ATT,PKEY,ECDH,ExDSA,SECP384R1`,
      `ATT,PKEY,ECDH,ExDSA,SECP521R1`, `ATT,PKEY,ECDH,ExDSA,SECP256K1`
      (created with mode `ECDH,ExDSA`), `ATT,PKEY,ExDSA,ED25519`,
      `ATT,PKEY,ExDSA,ED448`, `ATT,PKEY,ECDH,CURVE25519`,
      `ATT,PKEY,ECDH,CURVE448`, `ATT,SHA2-256`, `ATT,SHA2-384`,
      `ATT,SHA2-512`, `ATT,SHA3-256`, `ATT,SHA3-384`, `ATT,SHA3-512`,
      `ATT,SHA1`, `ATT,AES128`, `ATT,AES192`, `ATT,AES256`,
      `ATT,PKEY,PQC,MLKEM512`, `ATT,PKEY,PQC,MLKEM768`,
      `ATT,PKEY,PQC,MLKEM1024`, `ATT,PKEY,PQC,MLDSA44`,
      `ATT,PKEY,PQC,MLDSA65`, `ATT,PKEY,PQC,MLDSA87`; the six ExDSA rows'
      signatures 64 / 96 / 132 / 64 / 64 / 114 B, each = `sig_len`,
      verified locally. Every string matches OAS 11227-11280 (the
      differences log row "create vocabulary — the 24 type strings").
- [x] Rev 2, live: test_sign_live signs with SECP256R1, SECP384R1 and
      SECP521R1 keys created with mode `ECDH,ExDSA`, and each signature
      length equals the classifier's `sig_len` (64 / 96 / 132) for the
      key's get `type`.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, test_sign_live
      `test_sign_ecdsa_raw_verifies_locally` (wolfSSL and OpenSSL builds):
      get types `ATT,PKEY,ECDH,ExDSA,SECP256R1` / `…SECP384R1` /
      `…SECP521R1` classify to `sig_len` 64 / 96 / 132 and the signatures
      were 64 / 96 / 132 B (verified locally); the `ExDSA`-only keys
      (`ATT,PKEY,ExDSA,<curve>`) and SECP256K1 agree likewise.

**History (fw 1.2.2, SDK ≤ 1.2.1):** the classifier's input shapes
under 1.2.2 were the bare algorithm name — the doc's `list.md` / `get.md`
form and the `get` wire reality (`SECP256R1/384R1/521R1/256K1`,
`ED25519`, `ED448`, `CURVE25519`, `CURVE448`, `CERT`, `DER_PKEY`,
AES / HMAC / `MLKEM*` / `MLDSA*`) — and the comma-separated flag set of
`list` / `search` (observed 2026-07-16: `ATT,PKEY,ECDH,ExDSA,SECP256R1`,
`PKEY,GENERIC_DER`, `CERT,GENERIC_DER`, `ECDH,CURVE25519`); the metadata
carried the signature wire format (DER-variable vs. raw-fixed) and a
maximum signature length.
- [x] Size/format metadata matches the wire reality for the asymmetric
      families: SECP256R1/384R1/521R1/256K1 → compressed-x963 pubkey
      (1+⌈bits/8⌉ bytes), DER signature with documented per-curve maximum;
      ED25519 → 32-byte pubkey, raw 64-byte signature; ED448 → 57-byte
      pubkey, raw 114-byte signature; CURVE25519/448 → 32/56-byte pubkey,
      no signature (unit tests against the constants; live cross-check at
      the M4 gate for the families the dev device creates). — test_keytype
      constants; LIVE cross-check green (test_sign_live + M4 gate,
      2026-07-16): ED25519 pubkey 32 == classifier 32, SECP256R1 pubkey
      33 (compressed) == classifier 33, DER sig 71 ≤ max 72.
- [x] RESOLVED (live, M5 per-family matrix, STEP-M5-020, 2026-07-17): the
      live `list` flag-set strings for every fw create type, captured by
      test_keygen_matrix_live against the dev device:
      - HMAC: `ATT,SHA2-256` / `ATT,SHA2-384` / `ATT,SHA2-512` /
        `ATT,SHA3-256` / `ATT,SHA3-384` / `ATT,SHA3-512`
      - AES:  `ATT,AES128` / `ATT,AES192` / `ATT,AES256`
      - ML-KEM: `ATT,PKEY,PQC,MLKEM512` / `…MLKEM768` / `…MLKEM1024`
      - ML-DSA: `ATT,PKEY,PQC,MLDSA44` / `…MLDSA65` / `…MLDSA87`
      - (for reference, the asymmetric non-PQC families:
        `ATT,PKEY,ECDH,ExDSA,SECP256R1/384R1/521R1/256K1`,
        `ATT,PKEY,ExDSA,ED25519`/`…ED448`,
        `ATT,PKEY,ECDH,CURVE25519`/`…CURVE448`)
      A NEW token `PQC` appears on ML-KEM/ML-DSA; the tolerant token walk
      classifies every string correctly WITH NO parser change (`PQC` is an
      unrecognized token, ignored; the family resolves from the algorithm
      token) — the classifier cross-check in the matrix passed for all 23
      types, confirming the tolerance criterion. `get` returns the bare
      algorithm name for asymmetric families and the flag-set form
      (`ATT,<hash|aes>`) for symmetric ones; both parse to the right family.
