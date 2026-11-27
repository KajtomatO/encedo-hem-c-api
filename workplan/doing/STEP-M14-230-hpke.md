---
id: STEP-M14-230
title: "HPKE seal / open — one ehem_hpke_params struct (abi_size + init) for both, exactly one recipient for seal (kid[+ext_kid] xor pubkey+kem), device suite names as macros with IANA ids in the outputs, plaintext zeroized; checked against an RFC 9180 reference proven on the RFC vectors"
milestone: M14
implements: ["REQ-OPS-015", "REQ-OPS-016", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-160", "STEP-M14-100", "STEP-M14-200", "STEP-M14-210", "STEP-M14-220"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_hpke_seal` seals a message (RFC 9180 Base mode, single shot)
to exactly one recipient — a stored key (`kid`, plus `ext_kid` for X-Wing)
or an external HPKE public key (`pubkey` + `kem`) — and returns the suite
(device names and IANA ids), `enc` and `ct`; `ehem_hpke_open` opens it with
an HPKE-mode key pair on the device and returns the plaintext (zeroized on
free). Both take one `ehem_hpke_params` struct with `abi_size` and
`ehem_hpke_params_init` (D23). The stored-key recipient authenticates with
`keymgmt:use:<kid>` (a two-value scope set for X-Wing, STEP-M14-160), the
external one with the any-token posture (STEP-M14-200); a 403 names both
possible causes. The device's outputs are checked independently: a
backend-free RFC 9180 key schedule in the test support, itself proven on RFC
9180 Appendix A vectors, opens what the device seals and seals what the
device opens.

**Notes:**

*Device facts* —
- `POST /api/crypto/hpke/seal` (OAS 396, 7333-7486; schemas 12541-12653;
  firmware `api_crypto.c:4401-4535`, `hem_hpke.c:764-814`): Base mode only,
  sequence 0; suites (OAS 7347-7368): KEMs `DHKEM-P256` 0x0010,
  `DHKEM-P384` 0x0011, `DHKEM-P521` 0x0012, `DHKEM-X25519` 0x0020,
  `DHKEM-X448` 0x0021, `MLKEM512` 0x0040, `MLKEM768` 0x0041, `MLKEM1024`
  0x0042, `X-Wing` 0x647A; KDFs `HKDF-SHA256` / `-SHA384` / `-SHA512`
  (0x0001-3); AEADs `AES128-GCM`, `AES256-GCM`, `CHACHA20-POLY1305`
  (0x0001-3); per-KEM defaults (MLS suites). Recipient, exactly one of (OAS
  7374-7386): `kid` (+ `ext_kid` for X-Wing: kid MLKEM768 + ext_kid
  CURVE25519), scope `keymgmt:use:<kid>` (+ ext_kid), role M refused, a key
  pair needs the `HPKE` mode flag (else 403, `hem_hpke.c:716-730`), an
  imported public key needs no flag; or `pubkey` + `kem` (SerializePublicKey:
  NIST uncompressed or compressed, X25519 / X448 little-endian, ML-KEM
  encoded, X-Wing pk_M ‖ pk_X), any valid token, role M → 403 since 1.3.1
  (OAS 250-257). Fields: `info` 1..128 B (the raw key-schedule info, no
  Encedo label, so no `encedo-` check), `aad` 1..256, `msg` 1..2048, an empty
  string → 400, `pubkey` 1..1568 and exactly the KEM's Npk (OAS 12559-12622).
  Reply {mode "base", suite "kkkk-dddd-aaaa", kem, kdf, aead, enc, ct}, ct =
  ciphertext ‖ 16-byte tag (OAS 12624-12653). Errors OAS 7450-7486: 400
  fields / recipients / types, 403 scope / role / missing HPKE flag, 404 a key
  not found, 406 encapsulation / key schedule (invalid or low-order point),
  409 state, 500 memory / DRBG. The worst-case body (5446 B) stays under 7300
  B, so msg ≤ 2048 binds.
- `POST /api/crypto/hpke/open` (OAS 7488-7588; schemas 12655-12701;
  `api_crypto.c:4538-4646`, `hem_hpke.c:816-848`): `kid` required, `ext_kid`
  for X-Wing; both private keys with the HPKE flag (without → 403; public-only
  or non-HPKE type → 400); `kdf` / `aead` / `info` / `aad` must equal the
  sealing values; `pubkey` / `kem` ignored; `enc` 1..1568 then exactly Nenc,
  `ct` 17..2064; reply {mode, suite, kem, kdf, aead, plaintext} (plaintext =
  ct − 16, wiped on the device after sending); 406 = authentication failure
  (differing ct / info / aad / suite / key, a bad or low-order DHKEM enc, the
  ML-KEM / X-Wing implicit rejection shows as a tag failure).
- Creating HPKE keys: `keymgmt/create` / `derive` with mode `HPKE` (alone)
  for SECP256R1 / 384R1 / 521R1, CURVE25519, CURVE448, MLKEM512 / 768 /
  1024; the type string carries `HPKE` (`ATT,PKEY,HPKE,CURVE25519`); import
  refuses the mode (OAS 4742-4760, 5036-5037, 11267). The classifier's
  `EHEM_KEY_MODE_HPKE` is STEP-M14-100's.

*Public API (D23)* — `include/ehem/crypto.h` (an HPKE section):
- Names: `EHEM_HPKE_KEM_P256 "DHKEM-P256"`, `EHEM_HPKE_KEM_P384`,
  `EHEM_HPKE_KEM_P521`, `EHEM_HPKE_KEM_X25519 "DHKEM-X25519"`,
  `EHEM_HPKE_KEM_X448`, `EHEM_HPKE_KEM_MLKEM512 "MLKEM512"`,
  `EHEM_HPKE_KEM_MLKEM768`, `EHEM_HPKE_KEM_MLKEM1024`, `EHEM_HPKE_KEM_XWING
  "X-Wing"`; `EHEM_HPKE_KDF_SHA256 "HKDF-SHA256"`, `EHEM_HPKE_KDF_SHA384`,
  `EHEM_HPKE_KDF_SHA512`; `EHEM_HPKE_AEAD_AES128_GCM "AES128-GCM"`,
  `EHEM_HPKE_AEAD_AES256_GCM`, `EHEM_HPKE_AEAD_CHACHA20_POLY1305
  "CHACHA20-POLY1305"`.
- Limits: `EHEM_HPKE_MSG_MAX 2048`, `EHEM_HPKE_INFO_MAX 128`,
  `EHEM_HPKE_AAD_MAX 256`, `EHEM_HPKE_TAG_LEN 16`, `EHEM_HPKE_CT_MAX 2064`,
  `EHEM_HPKE_ENC_MAX 1568`, `EHEM_HPKE_PUBKEY_MAX 1568`,
  `EHEM_HPKE_NAME_SIZE 24`.
- `typedef struct ehem_hpke_params { size_t abi_size; const char *kid; const
  char *ext_kid; const uint8_t *pubkey; size_t pubkey_len; const char *kem;
  const char *kdf; const char *aead; const uint8_t *info; size_t info_len;
  const uint8_t *aad; size_t aad_len; } ehem_hpke_params;`
  `EHEM_API void ehem_hpke_params_init(ehem_hpke_params *p);` (zeroes, stamps
  `abi_size`, validated as `ehem_init_params` is).
- `typedef struct ehem_hpke_suite { char kem[EHEM_HPKE_NAME_SIZE]; char
  kdf[EHEM_HPKE_NAME_SIZE]; char aead[EHEM_HPKE_NAME_SIZE]; uint16_t kem_id,
  kdf_id, aead_id; } ehem_hpke_suite;`
- `typedef struct ehem_hpke_sealed { ehem_hpke_suite suite; uint8_t *enc;
  size_t enc_len; uint8_t *ct; size_t ct_len; } ehem_hpke_sealed;`
  `EHEM_API ehem_rc ehem_hpke_seal(ehem_ctx *ctx, const ehem_hpke_params *p,
  const uint8_t *msg, size_t msg_len, ehem_hpke_sealed **out);`
  `EHEM_API void ehem_hpke_sealed_free(ehem_hpke_sealed *s);`
- `typedef struct ehem_hpke_opened { ehem_hpke_suite suite; uint8_t
  *plaintext; size_t plaintext_len; } ehem_hpke_opened;`
  `EHEM_API ehem_rc ehem_hpke_open(ehem_ctx *ctx, const ehem_hpke_params *p,
  const uint8_t *enc, size_t enc_len, const uint8_t *ct, size_t ct_len,
  ehem_hpke_opened **out);` `EHEM_API void
  ehem_hpke_opened_free(ehem_hpke_opened
  *o);` (zeroizes the plaintext; NULL-safe).

*Code* — new `src/proto_hpke.c` (added to the library sources in
`CMakeLists.txt`; keeps `proto_crypto.c` from growing further):
- Seal: ARG with no I/O (and no token acquisition) for NULL ctx / params /
  msg / out, an `abi_size` smaller than `sizeof(size_t)` (fields beyond the
  caller's `abi_size` read as zero / NULL), none or both recipients,
  `ext_kid` without `kid` or equal to it (ignoring case, L10), `kem` missing
  with `pubkey` or present with `kid`, malformed kid / ext_kid, msg outside
  1..2048, info > 128, aad > 256, pubkey outside 1..1568 and — for the nine
  `EHEM_HPKE_KEM_*` names — a pubkey_len that is not the KEM's Npk (the NIST
  KEMs: uncompressed or compressed length; L9), a NULL pointer with a
  length, an empty kem / kdf / aead string. An unknown kem and every kdf /
  aead are sent verbatim (the device's 400 is the authority). Body
  `{kid[,ext_kid] | pubkey,kem}[,kdf][,aead][,info][,aad],msg` (zero lengths
  omit the member). Scope: kid → `keymgmt:use:<kid>`; kid +
  ext_kid → the set `keymgmt:use:<kid> keymgmt:use:<ext_kid>`; pubkey → the
  any-token posture (`EHEM_PROTO_SCOPE_ANY`, STEP-M14-200). Parse: `mode`,
  `suite`, `kem`, `kdf`, `aead`, `enc`, `ct` required; `suite` → three
  uint16 ids (malformed → PROTOCOL); `mode` other than "base" →
  PROTOCOL; names longer than NAME_SIZE − 1 → PROTOCOL; enc / ct strict
  base64; enc 1..1568; ct_len must equal msg_len + 16 (else PROTOCOL);
  nothing left in `*out`. A 403 → SCOPE_DENIED with the detail "scope
  keymgmt:use of the recipient key missing, or the recipient key pair lacks
  the HPKE mode (create it with mode \"HPKE\")" (REQ-OPS-015's text).
- Open: ARG (no I/O, no token acquisition) for NULL ctx / params / enc / ct /
  out, a short `abi_size`, no kid, `pubkey` / `kem` set (the device would
  ignore them; refusing them stops a seal params struct being reused by
  mistake), ext_kid == kid (ignoring case), malformed kid / ext_kid, enc
  outside 1..1568, ct outside 17..2064, info > 128, aad > 256, a NULL info /
  aad with a length, an empty kdf / aead string. Body
  `{kid[,ext_kid][,kdf][,aead][,info][,aad],enc,ct}`; mode / suite / names
  checked as for seal; plaintext required, plaintext_len == ct_len − 16
  (else PROTOCOL, decoded plaintext wiped); 403 → SCOPE_DENIED with "scope
  keymgmt:use of the key missing, or the key lacks the HPKE mode (open needs
  a key created with mode \"HPKE\")"; 406 → DEVICE with "HPKE open failed:
  authentication (ct, info, aad, kdf / aead or key differ from the sealing
  side) or an invalid enc" (REQ-OPS-016's texts).
- Secret hygiene (REQ-API-014): the seal request (base64 plaintext) and the
  open response (plaintext) go through STEP-M14-190's secret path and its
  `test_secret_wire` cases if it is done, else its retrofit list.
- `implements: REQ-OPS-015` (seal), `REQ-OPS-016` (open); crypto.h header list
  gains both.

*Test support* — `tests/support/crypto_ref.*`: EC P-256 / 384 / 521 keygen,
ECDH and point decompression, X25519 keygen / DH (both backends; from
STEP-M14-220), X448 (OpenSSL only), AES-128 / 256-GCM open and
ChaCha20-Poly1305 seal / open (seal from STEP-M14-060), `ref_hmac`
(STEP-M14-210) — hence the `depends_on` STEP-M14-210 and STEP-M14-220. New
backend-free `tests/support/hpke_ref.c` / `.h` (listed in
`tests/support/CMakeLists.txt` with crypto_ref): RFC 9180 LabeledExtract /
LabeledExpand on `ref_hmac`, DHKEM ExtractAndExpand, the KEM suite ids, Base
mode seal / open, the X-Wing combiner of STEP-M14-220. Self-check: new
`tests/unit/test_hpke_ref.c` (`supports:`-tagged) runs RFC 9180 Appendix A.1
(DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base) and A.2
(ChaCha20-Poly1305) vectors, copied from the RFC text, offline — the
reference is proven before it judges the device. ML-KEM / X-Wing / X448
suites are checked externally only on OpenSSL ≥ 3.5 (the `deps-openssl`
scratch build, as in STEP-M14-220); the DHKEM X25519 / P-256 / P-384 / P-521
suites on both backends.

*Unit tests* — new `tests/unit/test_hpke.c` (`verifies: REQ-OPS-015,
REQ-OPS-016`): seal bodies byte-exact for kid, kid + ext_kid and pubkey +
kem, and with every optional member set, in the REQ's order; open bodies
`{kid, enc, ct}`, `{kid, ext_kid, enc, ct}` and with the optionals; unset
optionals and zero lengths absent; `ehem_hpke_params_init` zeroes and stamps
abi_size, `abi_size` 0 → ARG, an `abi_size` ending before `aad` leaves `aad`
unsent; the scope per recipient kind on the captured token requests (kid →
`"keymgmt:use:<kid>"`, a preceding `ehem_key_get` or seal saving the
acquisition; kid + ext_kid → the two-value array; pubkey → the most recent
cached bearer, one `keymgmt:search` acquisition with a session and an empty
cache, no Authorization header before any login and a 401 → AUTH_FAILED with
the "log in first" detail); every seal and open guard with
`fake_transport_request_count() == 0` (incl. DHKEM-X25519 with a 31-byte
key, DHKEM-P256 with 64 bytes — 65 and 33 pass — msg 0 / 2049, info 129, aad
257, kdf `""`, enc 0 / 1569, ct 16 / 2065 with 17 / 2064 sent); an unknown kem
`"DHKEM-FOO"` with a 40-byte key sent; `"0020-0001-0003"` parsed into its
ids and names; suite `"0020-0001"`, mode `"auth"`, a 25-character name,
missing enc / ct / kem / suite / plaintext, ct_len = msg_len + 15 and
plaintext_len = ct_len − 15 → PROTOCOL with `*out` NULL; 400 → ARG, 403 →
SCOPE_DENIED with the two-cause details, 404 → NOT_FOUND, 406 → DEVICE with
the open detail, 409 → STATE, 500 → DEVICE, each with http_status;
`ehem_hpke_opened_free` zeroizes the plaintext (through STEP-M14-190's free
wrapper if done) and the frees are NULL-safe.

*Live tests (virtual HEM, EHEMTEST keys; internal link for crypto_ref)* — new
`tests/integration/test_hpke_live.c` (`verifies: REQ-OPS-015, REQ-OPS-016`):
- every KEM with a key pair created with mode `HPKE` (SECP256R1 / 384R1 /
  521R1, CURVE25519, CURVE448, MLKEM512 / 768 / 1024, and the MLKEM768 +
  CURVE25519 X-Wing pair): seal with the default suite → device open → equal
  plaintext, the reply's kem name / id as expected, ct_len = msg_len + 16,
  the opened suite equal to the seal's; the X-Wing pair → kem "X-Wing",
  suite "647a-0001-0002", a 1120-byte enc; the listed type carries `HPKE`
  and the classifier reports `EHEM_KEY_MODE_HPKE`;
- DHKEM-X25519 across the 3 KDF × 3 AEAD combinations;
- seal: a CURVE25519 key pair without the HPKE flag → SCOPE_DENIED, 403, the
  detail; an ED25519 key → ARG / 400; an unknown kid → NOT_FOUND / 404;
- open: a non-HPKE CURVE25519 key pair → SCOPE_DENIED / 403; an imported
  (public-only) CURVE25519 key → ARG / 400; a 33-byte enc on the CURVE25519
  key → ARG / 400;
- boundaries msg 2048 / info 128 / aad 256 sealed and opened; msg 2049 → ARG;
- open with a different aad, info or aead, or one ct byte changed → DEVICE
  (406); the MLKEM768 HPKE key with one enc byte changed → DEVICE (406);
- `pubkey` recipient, backend-free: `ehem_key_get(kid).pubkey` of the
  CURVE25519 and the SECP256R1 HPKE keys (P-256 in its compressed 33-byte
  form) with the matching kem → each opens on the device with that kid; a
  context that never logged in → AUTH_FAILED, 401, the "log in first"
  detail;
- external: seal to a crypto_ref X25519 / P-256 key pair given as `pubkey` →
  local open through `hpke_ref`; seal to an imported X25519 public key (kid,
  no HPKE flag needed) → local open; local seal to the device HPKE key's
  public key (`ehem_key_get` pubkey; NIST points decompressed to the
  uncompressed SerializePublicKey form — the kem_context uses pkR
  uncompressed, `hem_hpke.c:508-511, 633-634`) → device open equal; the
  ML-KEM / X-Wing / X448 variants on the `deps-openssl` build only.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows for every symbol above (the
docs_coverage gate demands each name: the 15 suite macros, the 8 limits,
`ehem_hpke_params`, `ehem_hpke_params_init`, `ehem_hpke_suite`,
`ehem_hpke_sealed`, `ehem_hpke_seal`, `ehem_hpke_sealed_free`,
`ehem_hpke_opened`, `ehem_hpke_open`, `ehem_hpke_opened_free`); "Scopes"
names hpke/seal to a pubkey as an any-token endpoint.

*Exports* — append `ehem_hpke_params_init`, `ehem_hpke_seal`,
`ehem_hpke_sealed_free`, `ehem_hpke_open`, `ehem_hpke_opened_free` to
`exports_baseline_2.0.txt`.

*Difference log* — hpke/seal and open on `v1.3.1-sim` per KEM; HPKE-mode key
creation on the sim; anything the RFC 9180 reference disagrees with (with
the suite and the input lengths).

*Cross-repo* — none required; encedo-pkcs11 has no HPKE mechanism today.

*Size:* L.

**Definition of done**
- [ ] `ehem_hpke_seal` / `ehem_hpke_open`, the params struct and init, the
      output types and frees, the macros, in `src/proto_hpke.c` +
      crypto.h; `implements: REQ-OPS-015 / REQ-OPS-016` tags.
- [ ] `test_hpke.c` green — bodies, scope per recipient, every guard with
      zero transport calls, parse and status cases (`verifies: REQ-OPS-015,
      REQ-OPS-016`).
- [ ] `hpke_ref` + the crypto_ref additions; `test_hpke_ref.c` green on the
      RFC 9180 A.1 and A.2 vectors on both backends; tests_backend_free gate
      green.
- [ ] `exports_baseline_2.0.txt` gains the five names; `./dev ci` (gcc +
      clang) and `./dev ci --openssl` green; `./dev test asan` green; gates
      green; MinGW `-fsyntax-only` clean for `src/proto_hpke.c`.
- [ ] `./dev test it --virtual` (serialised), both default backends:
      `test_hpke_live` green for every KEM (device round trips, the HPKE-flag
      403, boundaries, the 406 cases, the DHKEM external checks); the ML-KEM /
      X-Wing / X448 external checks green in the `deps-openssl` build; skips
      printed.
- [ ] API-GUIDE rows for every new symbol; "Scopes" updated.
- [ ] REQ-OPS-015 / REQ-OPS-016 criteria ticked with evidence (the
      STEP-M14-270 COVERAGE criteria and the "Physical validation
      (STEP-M14-310)" criteria stay open for those steps); difference-log
      rows added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
