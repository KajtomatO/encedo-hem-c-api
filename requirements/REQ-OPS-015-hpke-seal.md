---
id: REQ-OPS-015
title: Binding for /api/crypto/hpke/seal — RFC 9180 Base-mode seal to a stored or an external recipient
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-11 (record only, STEP-M14-310): the physical-validation criteria ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 3: 2026-11-27 (STEP-M14-230 done): approved → implemented — 14 of 17 criteria ticked (d47a1f5: ehem_hpke_seal to a kid, a kid + ext_kid X-Wing pair or an external pubkey; the any-token posture for the pubkey seal; every pre-validation case local; test_hpke.c 11/11, test_hpke_ref.c 9/9 on RFC 9180 A.1 / A.2 / A.3 / A.6; test_hpke_live 8/8 on the virtual HEM, every KEM, both backends). Open: the COVERAGE row (STEP-M14-270); the live ED25519 key-pair 400 — the virtual HEM answers 403 (difference-log row) — and the physical round trips (STEP-M14-310). Rev 2: rationale only (lead reading L18, the two-cause 403 detail is a kid recipient's). Rev 2: 2026-11-28 (STEP-M14-230): rationale only — the two-cause 403 detail is a `kid` recipient's (lead reading L18); the meaning is unchanged
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D23 — one `ehem_hpke_params` struct with abi_size + `ehem_hpke_params_init` shared by seal and open, suite names as device strings with EHEM_HPKE_KEM_* / KDF_* / AEAD_* macros, outputs carrying the names and the IANA ids, seal to exactly one recipient (kid[+ext_kid] xor pubkey+kem), the 403 detail naming both causes, a two-value scope set with ext_kid, kid == ext_kid → EHEM_ERR_ARG; decision D11 — `hpke/seal` to a pubkey is an any-token endpoint; decision D4 — scope sets; decision D19 — the plaintext-bearing request wiped; decision D8 — deterministic device rejections pre-validated; decision D2 — device-request status mapping); ARCHITECTURE.md §11 M14 phase 4 ("HPKE seal / open"); OAS 1.3.1 252-257 (endpoints that need a valid token but no scope; `hpke/seal` to a `pubkey` refuses role M), 263-268 and 286 (scope arrays; `keymgmt:use:<kid>` as sent), 396 (new routes), 503 and 552 (role M refused for a pubkey recipient; DHKEM-X448 out of memory → 500), 4742-4760 (mode `HPKE` on create), 5016-5018 and 5036-5037 (an imported public key is sealed to without a flag; import refuses `HPKE`), 7333-7486 (`POST /api/crypto/hpke/seal`: Base mode single shot 7339-7345, suite table 7347-7368, `info` raw / `aad` / ct = msg + 16 7370-7372, recipient rules 7374-7386, check order 7390-7397, statuses 7450-7486), 12541-12557 (KEM / KDF / AEAD names and ids), 12559-12622 (`CryptoHpkeSealRequest`), 12624-12653 (`CryptoHpkeSuiteFields`, `CryptoHpkeSealReply`), 11275-11277 (the `HPKE` flag: no `ECDH` / `ExDSA`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:4273-4291 (`hpke_status`: −1/−3 → 400, −2 → 404, −4 → 500, −6 → 403 key pair without the HPKE flag, −100 → 409, default 406), :4294-4344 (`hpke_kid`, `hpke_b64`), :4401-4535 (`api_post_crypto_hpke_seal`: 409 → 401 → 418 → recipient checks, exactly one recipient, Npk with the NIST compressed alternative, the plaintext wiped after use), Firmware/src/hem_hpke.c:44-82 (suite tables and per-KEM defaults), :716-730 (`hpke_load`: a key pair needs the HPKE flag), :764-814 (`HEM_HPKE_Seal`), Firmware/src/hem_hpke.h:39-42 (`HPKE_TAG_SIZE` 16, `HPKE_ENC_MAX` / `HPKE_PK_MAX` 1568, `HPKE_INFO_MAX` 128), Firmware/src/crypto.h:26 (aad ≤ 256) and Firmware/src/api.h:284 (msg ≤ 2048) at tag 1.3.1; the M14 PQC study 2026-11-26 (items hpke-seal, hpke-key-mode-classifier, multi-scope-token, mldsa-verify-body-cap — the worst seal body is about 5.4 KB —, crypto-ref-pqc-hpke; design questions 5, 6, 7, 8, 11, 12)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-014", "REQ-OPS-010", "REQ-OPS-014", "REQ-KEY-005", "REQ-API-005", "REQ-API-012", "REQ-API-013", "REQ-API-014", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/hpke/seal — RFC 9180 Base-mode seal to a stored or an external recipient

The SDK SHALL provide `ehem_hpke_seal(ctx, params, msg, msg_len, &out)`
over `POST /api/crypto/hpke/seal`, sealing `msg` in HPKE Base mode to
exactly one recipient — a key in the HEM (`kid`, plus `ext_kid` for
X-Wing) or an external HPKE public key (`pubkey` + `kem`) — and returning
the encapsulated key, the ciphertext and the suite used in a caller-owned
result.

- **Public surface** (include/ehem/crypto.h; each symbol with a
  docs/API-GUIDE.md entry — the docs_coverage gate). The parameters
  struct and the suite type are shared with `ehem_hpke_open`
  (REQ-OPS-016):
  ```c
  /* Device names (case-sensitive) — IANA ids in the comments */
  #define EHEM_HPKE_KEM_P256        "DHKEM-P256"        /* 0x0010 */
  #define EHEM_HPKE_KEM_P384        "DHKEM-P384"        /* 0x0011 */
  #define EHEM_HPKE_KEM_P521        "DHKEM-P521"        /* 0x0012 */
  #define EHEM_HPKE_KEM_X25519      "DHKEM-X25519"      /* 0x0020 */
  #define EHEM_HPKE_KEM_X448        "DHKEM-X448"        /* 0x0021 */
  #define EHEM_HPKE_KEM_MLKEM512    "MLKEM512"          /* 0x0040 */
  #define EHEM_HPKE_KEM_MLKEM768    "MLKEM768"          /* 0x0041 */
  #define EHEM_HPKE_KEM_MLKEM1024   "MLKEM1024"         /* 0x0042 */
  #define EHEM_HPKE_KEM_XWING       "X-Wing"            /* 0x647A */
  #define EHEM_HPKE_KDF_SHA256      "HKDF-SHA256"       /* 0x0001 */
  #define EHEM_HPKE_KDF_SHA384      "HKDF-SHA384"       /* 0x0002 */
  #define EHEM_HPKE_KDF_SHA512      "HKDF-SHA512"       /* 0x0003 */
  #define EHEM_HPKE_AEAD_AES128_GCM        "AES128-GCM"        /* 0x0001 */
  #define EHEM_HPKE_AEAD_AES256_GCM        "AES256-GCM"        /* 0x0002 */
  #define EHEM_HPKE_AEAD_CHACHA20_POLY1305 "CHACHA20-POLY1305" /* 0x0003 */
  #define EHEM_HPKE_MSG_MAX    2048
  #define EHEM_HPKE_INFO_MAX   128
  #define EHEM_HPKE_AAD_MAX    256
  #define EHEM_HPKE_TAG_LEN    16
  #define EHEM_HPKE_CT_MAX     2064   /* EHEM_HPKE_MSG_MAX + EHEM_HPKE_TAG_LEN */
  #define EHEM_HPKE_ENC_MAX    1568
  #define EHEM_HPKE_PUBKEY_MAX 1568
  #define EHEM_HPKE_NAME_SIZE  24

  typedef struct ehem_hpke_params {
      size_t         abi_size;      /* set by ehem_hpke_params_init(); do not touch */
      const char    *kid;           /* recipient key in the HEM (32 hex) */
      const char    *ext_kid;       /* X-Wing only: the CURVE25519 key; kid = MLKEM768 */
      const uint8_t *pubkey;        /* seal only: external recipient (SerializePublicKey) */
      size_t         pubkey_len;
      const char    *kem;           /* seal only, with pubkey: EHEM_HPKE_KEM_* */
      const char    *kdf;           /* NULL = the KEM's default */
      const char    *aead;          /* NULL = the KEM's default */
      const uint8_t *info;          /* NULL / 0 = empty info */
      size_t         info_len;
      const uint8_t *aad;           /* NULL / 0 = empty aad */
      size_t         aad_len;
  } ehem_hpke_params;
  EHEM_API void ehem_hpke_params_init(ehem_hpke_params *p);  /* zero + stamp abi_size */

  typedef struct ehem_hpke_suite {
      char     kem[EHEM_HPKE_NAME_SIZE];
      char     kdf[EHEM_HPKE_NAME_SIZE];
      char     aead[EHEM_HPKE_NAME_SIZE];
      uint16_t kem_id, kdf_id, aead_id;   /* IANA HPKE registry ids */
  } ehem_hpke_suite;
  typedef struct ehem_hpke_sealed {
      ehem_hpke_suite suite;
      uint8_t *enc;  size_t enc_len;      /* encapsulated key (Nenc of the KEM) */
      uint8_t *ct;   size_t ct_len;       /* AEAD ciphertext || 16 B tag = msg_len + 16 */
  } ehem_hpke_sealed;
  EHEM_API ehem_rc ehem_hpke_seal(ehem_ctx *ctx, const ehem_hpke_params *params,
                                  const uint8_t *msg, size_t msg_len,
                                  ehem_hpke_sealed **out);
  EHEM_API void ehem_hpke_sealed_free(ehem_hpke_sealed *s);  /* NULL-safe */
  ```
  `ehem_hpke_params` follows the `abi_size` discipline of
  `ehem_init_params` (REQ-API-012): an `abi_size` smaller than the field
  itself is `EHEM_ERR_ARG`, and fields beyond the caller's `abi_size` read
  as zero / NULL.
- **HPKE profile** (device-side, documented): RFC 9180 Base mode only
  (`mode_base`; PSK, Auth and AuthPSK are not implemented), single shot —
  one message per context, sequence number 0 (OAS 7339-7345). Nine KEMs,
  three KDFs, three AEADs (OAS 7347-7368, 12541-12557); absent `kdf` /
  `aead` select the KEM's default (the MLS suites, hem_hpke.c:44-82).
  `info` is the raw key-schedule `info` with no Encedo label (the
  reserved `encedo-` prefix of REQ-OPS-006 / REQ-OPS-013 does not apply,
  OAS 7370-7372), `aad` the AEAD associated data, and `ct` = AEAD
  ciphertext ‖ 16-byte tag. Larger data is sealed as a data key (OAS
  12622). The result opens in any RFC 9180 implementation with the same
  suite (OAS 7343-7345); the header names what the receiver needs: `enc`,
  `ct`, the suite, `info` and `aad`.
- **Recipient — exactly one of** (OAS 7374-7386, 12559-12575):
  - `kid` (+ `ext_kid`): a key in the HEM, the KEM from its type —
    SECP256R1 / SECP384R1 / SECP521R1, CURVE25519, CURVE448, MLKEM512 /
    768 / 1024, or the X-Wing pair `kid` MLKEM768 + `ext_kid` CURVE25519
    (X-Wing is chosen only by `ext_kid`; a lone MLKEM768 `kid` is the
    MLKEM768 KEM). A public-only (imported) key needs no flag; a key pair
    needs the `HPKE` mode flag (created or derived with mode `HPKE`,
    REQ-KEY-005 / REQ-KEY-009), otherwise the device answers 403
    (hem_hpke.c:716-730) — without the flag the message could also be
    opened through raw ECDH or decapsulation.
  - `pubkey` + `kem`: a recipient outside the HEM as its HPKE
    `SerializePublicKey` — NIST uncompressed `04‖X‖Y` (65 / 97 / 133 B) or
    compressed (33 / 49 / 67 B), X25519 32 B and X448 56 B little-endian,
    ML-KEM 800 / 1184 / 1568 B, X-Wing `pk_M ‖ pk_X` 1216 B (OAS
    12589-12598). No HEM key is used.
- **Wire form:** the members in this order, each present only when set:
  `kid`, `ext_kid`, `pubkey` (base64), `kem`, `kdf`, `aead`, `info`
  (base64), `aad` (base64), then `msg` (base64, always). A zero
  `info_len` / `aad_len` omits the field (the device refuses an empty
  string, OAS 12612, 12617); `kdf` / `aead` / `kem` are sent verbatim.
- **Authentication:**
  - `kid` alone → the exact scope `keymgmt:use:<kid>`, sharing the per-KID
    cached token with the key's other uses (REQ-AUTH-002);
  - `kid` + `ext_kid` → the two-value set `keymgmt:use:<kid>
    keymgmt:use:<ext_kid>` (REQ-AUTH-014, decision D23), as for X-Wing
    (REQ-OPS-014);
  - `pubkey` → the any-token rule of decision D11 exactly as REQ-OPS-010
    specifies it (the newest unexpired cached bearer; else, with a
    session, a `keymgmt:search` bearer acquired once; else no
    `Authorization` header). The route needs a valid token even on that
    path (OAS 252-257; api_crypto.c:4430-4434), so a never-logged-in
    context gets `EHEM_ERR_AUTH_FAILED` with the "log in first" detail
    from an initialised device, and an uninitialised device answers 409
    (`EHEM_ERR_STATE`) before it looks at the token (api_crypto.c:4420-4423).
- **Reply** (OAS 12624-12653): `{mode, suite, kem, kdf, aead, enc, ct}`.
  `mode` is `"base"`; `suite` is `kkkk-dddd-aaaa`, three groups of four hex
  digits parsed into `kem_id`, `kdf_id`, `aead_id`; `kem` / `kdf` /
  `aead` are copied into the suite names (each shorter than
  `EHEM_HPKE_NAME_SIZE`); `enc` decodes to 1..`EHEM_HPKE_ENC_MAX` bytes and
  `ct` to exactly `msg_len + EHEM_HPKE_TAG_LEN`. A missing or malformed
  member, another `mode`, a name that does not fit, or another length is
  `EHEM_ERR_PROTOCOL`, with nothing left in `*out`.
- **Secret hygiene:** the request body (base64 plaintext), its base64
  scratch and the request JSON tree are wiped before release (REQ-API-014,
  which lists `ehem_hpke_seal`). The sealed output is not secret;
  `ehem_hpke_sealed_free` releases it.
- **Pre-validation** (`EHEM_ERR_ARG`, `http_status` 0, no network I/O and
  no token acquisition):
  - NULL `ctx`, `params`, `msg` or `out`; `params->abi_size` smaller than
    `sizeof(size_t)`;
  - neither or both of `kid` / `pubkey`; `ext_kid` without `kid`; `kid`
    equal to `ext_kid` ignoring case (decision D23); `kem` with `kid`;
    `pubkey` without `kem`;
  - `kid` / `ext_kid` not 32 hex characters;
  - `pubkey_len` outside 1..`EHEM_HPKE_PUBKEY_MAX`, and, when `kem` is one
    of the nine `EHEM_HPKE_KEM_*` names, a `pubkey_len` that is not that
    KEM's Npk (for the three NIST KEMs: the uncompressed or the compressed
    length) — an unknown `kem` string is sent verbatim, the device's 400
    being the authority, as for the ML-DSA `mode` (REQ-OPS-008);
  - an empty `kem`, `kdf` or `aead` string;
  - `msg_len` outside 1..`EHEM_HPKE_MSG_MAX`; `info_len` above
    `EHEM_HPKE_INFO_MAX`; `aad_len` above `EHEM_HPKE_AAD_MAX`; a NULL
    `pubkey` / `info` / `aad` with a nonzero length.
  An `http://` context is refused by REQ-NET-007; the largest valid body
  (a 1568-byte `pubkey`, 128-byte `info`, 256-byte `aad`, 2048-byte `msg`)
  is about 5.4 KB, inside its 7300-byte limit.
- **Device statuses** (REQ-API-013; OAS 7450-7486, `hpke_status`
  api_crypto.c:4273-4291):
  - 400 (fields, recipient combination, a `pubkey` of the wrong length, a
    stored key that is no HPKE KEM type — secp256k1, Ed25519 / Ed448,
    ML-DSA, symmetric — or has no public part, X-Wing keys other than
    MLKEM768 + CURVE25519) → `EHEM_ERR_ARG`, http_status 400;
  - 403 → `EHEM_ERR_SCOPE_DENIED` with the detail "scope keymgmt:use of
    the recipient key missing, or the recipient key pair lacks the HPKE
    mode (create it with mode \"HPKE\")" — the status alone cannot tell
    the two apart (decision D23; role `M`, the third cause, is never held
    by the SDK);
  - 404 (`kid` or `ext_kid` not found) → `EHEM_ERR_NOT_FOUND`;
  - 406 (encapsulation or key-schedule failure: `pubkey` not a valid
    point, a low-order X25519 / X448 key, an ML-KEM key that does not
    decode, out of memory for the X25519 key objects) → `EHEM_ERR_DEVICE`;
  - 409 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.

**Rationale:** firmware 1.3.1 adds HPKE (RFC 9180) on its own key schedule
(OAS 396, 7333-7486; hem_hpke.c), which gives a host a standard,
interoperable way to encrypt to a key held in the HEM — or, through the
HEM's DRBG and key schedule, to anyone's HPKE public key — including the
post-quantum ML-KEM and X-Wing suites. It is in the 2.0.0 scope (decision
D3, ARCHITECTURE.md §11 M14 phase 4). The user chose one parameters struct
shared by seal and open (decision D23, study design question 6) because
the inputs are many and mostly optional (positional arguments would number
eleven or more), with `abi_size` so it can grow in 2.x minors like
`ehem_init_params` (REQ-API-012); the payload stays positional. Suite
members are the device's own strings with macros (study design question
7), consistent with the other alg selectors, and the outputs carry the
IANA ids as well so a caller can hand the suite to another RFC 9180
library. Exactly one recipient mirrors the device rule (OAS 12564-12574)
and the "exactly one peer" rule of `ehem_ecdh`. The `pubkey` recipient
needs no scope but a valid token (OAS 252-257), the any-token class the
user settled once for `crypto/random`, `hpke/seal` and attestation
(decision D11, study design question 5). A 403 means either a missing
scope or a key pair without the `HPKE` flag and the device sends no body
(OAS 327, 7462-7467), so the detail names both (decision D23, study design
question 8). Both causes need a recipient key, so the two-cause detail is a `kid`
recipient's: a `pubkey` recipient's only 403 is role `M` (api_crypto.c:4467-4472,
hem_hpke.c:716-730 at tag 1.3.1), which the SDK never holds, and it keeps the
device table's any-token detail (lead reading L18, STEP-M14-230). The per-KEM public-key lengths and the recipient combination
are deterministic 400s and are refused locally for the names the SDK knows
(decision D8); an unknown name still reaches the device so a later
firmware's KEM needs no SDK change. External verification of the device's
output uses an RFC 9180 reference in tests/support that is itself proven
against the RFC's test vectors first; ML-KEM, X-Wing and X448 suites need
the OpenSSL-backend build (decision D13, study design question 11).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-230, new tests/unit/test_hpke.c):
      body bytes for the three recipient kinds — `{kid, msg}`, `{kid,
      ext_kid, msg}`, `{pubkey, kem, msg}` — and with every optional
      member set (`kdf`, `aead`, `info`, `aad`) in the order above; unset
      optionals and zero lengths are absent. — 2026-11-27
      (STEP-M14-230): tests/unit/test_hpke.c 11/11 — test_seal_bodies: the
      three kinds byte-exact (`{"kid":…,"msg":…}`, `{"kid":…,"ext_kid":…,
      "msg":…}`, `{"pubkey":…,"kem":"DHKEM-X25519","msg":…}`), then kid,
      kid + ext_kid and pubkey + kem each with `kdf`, `aead`, `info`, `aad`
      in the order kid, ext_kid, pubkey, kem, kdf, aead, info, aad, msg;
      non-NULL `info` / `aad` with length 0 → absent.
- [x] Unit: `ehem_hpke_params_init` zeroes the struct and stamps
      `abi_size`; `abi_size` 0 → `EHEM_ERR_ARG`; an `abi_size` that ends
      before `aad` leaves `aad` unsent although the caller's field is set. — 2026-11-27 (STEP-M14-230): test_params_init (0xA5-filled struct →
      every byte after abi_size zero, abi_size = sizeof; NULL a no-op; the
      15 names and 8 limits pinned), test_params_abi_size (abi_size 0 and
      sizeof(size_t) − 1 → ARG / 0 "params must be stamped by
      ehem_hpke_params_init()" on seal and open; sizeof(size_t) → kid not
      covered → "a recipient is required"; an abi_size ending at `aad`, and
      one ending at `aad_len`, send `{kid, msg}` although aad is set; the
      whole struct sends `aad`), zero transport calls before the sends.
- [x] Unit (authentication, captured token requests decoded): `kid` →
      eJWT `scope` `"keymgmt:use:<kid>"`, and a preceding `ehem_key_get`
      of the same kid saves the acquisition; `kid` + `ext_kid` → the
      two-value array; `pubkey` → no acquisition when any unexpired bearer
      is cached (the most recently stored one is sent), one
      `keymgmt:search` acquisition with a session and an empty cache, and
      no `Authorization` header from a context that never logged in, where
      a 401 gives `EHEM_ERR_AUTH_FAILED` with the "log in first" detail. — 2026-11-27 (STEP-M14-230): test_seal_bodies (the token POST's
      claim `"keymgmt:use:<kid>"`, then `["keymgmt:use:<kid>",
      "keymgmt:use:<ext_kid>"]` for the pair; the pubkey seal sent with the
      newest cached bearer, 2 acquisitions for 8 seals),
      test_seal_kid_shares_key_get_token (ehem_key_get then the seal: one
      login, 4 requests, the same bearer), test_seal_pubkey_any_token (two
      seeded bearers, no session → the newer sent, 0 acquisitions; a
      session with an empty cache → one `"keymgmt:search"` login reused by
      the next seal; never logged in → no Authorization header, 401 →
      AUTH_FAILED / 401 `/api/crypto/hpke/seal: HTTP 401 (device is
      initialised: log in first (ehem_login or ehem_login_mobile))`, and a
      409 — the uninitialised device — → STATE / 409, no header).
- [x] Unit: every pre-validation case above → `EHEM_ERR_ARG` with
      http_status 0 and zero transport calls — among them both and neither
      recipient, `ext_kid` alone, `kid` = `ext_kid` in another case, `kem`
      with `kid`, `pubkey` without `kem`, `DHKEM-X25519` with a 31-byte
      key, `DHKEM-P256` with 64 bytes (65 and 33 pass), `msg_len` 0 and
      2049, `info_len` 129, `aad_len` 257, `kdf` `""`; an unknown `kem`
      `"DHKEM-FOO"` with a 40-byte key is sent. — 2026-11-27 (STEP-M14-230): test_seal_guards — NULL ctx / params /
      msg / out, neither recipient (also kem alone), both (also a length
      without the pointer), ext_kid alone (also with a pubkey), kid =
      ext_kid (same and other case), kem with kid, pubkey without kem and
      with kem "", 31 / 33-char and non-hex kid, a 31-char ext_kid, pubkey
      0 / 1569 B and NULL with a length, DHKEM-X25519 31 B, DHKEM-P256 64 B
      (the detail "a DHKEM-P256 pubkey is 65 bytes (uncompressed) or 33
      (compressed)"), each of the nine names at Npk − 1 / Npk + 1 (and NIST
      compressed + 1), msg 0 / 2049, info 129 and NULL with a length, aad
      257 and NULL with a length, kdf "" and aead "", an http:// context
      → ARG, http_status 0, *out NULL, no device_payload, zero transport
      calls and no acquisition; sent: P-256 65 and 33 B, every KEM at its Npk
      (NIST compressed too), "DHKEM-FOO" with 40 B (the kem in the body
      verbatim), MLKEM1024 at 1568 B (X25519 at 1568 B refused), msg 2048 +
      info 128 + aad 256 with unknown kdf / aead names. Also
      test_arg_refusal (a stale 500 replaced by the seal's own refusal).
- [x] Unit: the reply `{"mode":"base","suite":"0020-0001-0003","kem":
      "DHKEM-X25519","kdf":"HKDF-SHA256","aead":"CHACHA20-POLY1305",
      "enc":…,"ct":…}` fills the names, the ids 0x0020 / 0x0001 / 0x0003,
      a 32-byte `enc` and a `ct` of `msg_len` + 16; `suite` "0020-0001",
      a missing `enc` / `ct` / `kem`, `mode` "auth", a 25-character name
      and a `ct` of `msg_len` + 15 → `EHEM_ERR_PROTOCOL`, `*out` NULL, no
      leak (ASan); `ehem_hpke_sealed_free(NULL)` is a no-op. — 2026-11-27 (STEP-M14-230): test_seal_bodies (that reply → the
      three names, 0x0020 / 0x0001 / 0x0003, `enc` 32 B and `ct` msg + 16
      B equal to the reply's bytes; the X-Wing reply 0x647A, a 1120-B enc),
      test_seal_bad_replies — 23 replies → PROTOCOL / 200, *out NULL:
      suite "0020-0001", "0020-0001-00030", "0020_0001_0003", a non-hex id,
      mode "auth", mode / suite / kem / kdf / aead missing, an empty kem,
      24- and 25-character names, ct msg + 15 / + 17, enc of 1569 B, enc /
      ct missing, enc "@@@@", the non-canonical "Zh==", a numeric enc, empty
      enc and ct; a 23-character name and upper-case hex ids accepted;
      ehem_hpke_sealed_free(NULL) a no-op; `./dev test asan` 50/50 with no
      LeakSanitizer report.
- [x] Unit: device 400 / 403 / 404 / 406 / 409 / 500 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` (with the two-cause detail) /
      `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` /
      `EHEM_ERR_DEVICE`, each with the device status in http_status. — 2026-11-27 (STEP-M14-230): test_device_statuses — a kid seal
      answered 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED /
      NOT_FOUND / DEVICE / STATE / DEVICE, http_status the status, *out
      NULL; the 403 detail exactly `/api/crypto/hpke/seal: HTTP 403 (scope
      keymgmt:use of the recipient key missing, or the recipient key pair
      lacks the HPKE mode (create it with mode "HPKE"))`; a pubkey seal's
      403 (role M) keeps the table's detail ("declared scope 'any valid
      token'") and its 400 → ARG.
- [x] Unit (tests/unit/test_hpke_ref.c): the tests/support RFC 9180
      reference (key schedule, DHKEM ExtractAndExpand, the X-Wing combiner,
      on crypto_ref primitives) reproduces RFC 9180 Appendix A.1
      (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base) and A.2
      (ChaCha20-Poly1305) offline on both backends, before any live test
      uses it to judge the device. — 2026-11-27 (STEP-M14-230):
      tests/unit/test_hpke_ref.c 9/9 on wolfSSL 5.6.6, OpenSSL 3.0.13 and
      OpenSSL 3.5.9 (the vectors copied from the RFC text,
      rfc-editor.org rfc9180.txt): A.1 and A.2 — DeriveKeyPair(ikmE / ikmR)
      = skEm / pkEm, skRm / pkRm; Encap with skEm and Decap with skRm (pkRm
      given and computed) = shared_secret; key_schedule_context, secret,
      key, base_nonce, exporter_secret; the six encryptions (seq 0, 1, 2,
      4, 255, 256) byte-exact, opened, refused with a changed ct byte /
      aad / seq; the three exports; OpenBase of the seq-0 ct. Also A.3
      (P-256) and A.6 (P-521, HKDF-SHA512, AES-256-GCM) — with pkRm
      compressed too — RFC 7748 §6.2 X448, the EC helpers and fresh-key
      round trips of all nine KEMs × 3 × 3 suites (ML-KEM / X-Wing on
      3.5.9 only, the X-Wing combiner of xwing_ref.c); mutation check: 5 of
      5 reference mutants killed (scratchpad step-m14-230/mut/
      mutation_ref.log).
- [x] Docs: include/ehem/crypto.h documents the profile, the recipient
      rules, the `HPKE` flag requirement, the any-token rule for `pubkey`,
      the statuses and what the receiver needs; every macro, type and
      function of the public surface above has a docs/API-GUIDE.md entry. — 2026-11-27 (STEP-M14-230): crypto.h HPKE section (PROFILE, SUITES
      table with ids / Nenc / Npk / defaults, the params struct, the seal
      recipients and the HPKE flag, Authentication incl. the any-token rule,
      the statuses, the receiver's needs); API-GUIDE `<ehem/crypto.h>` rows
      for the 15 names, the 8 limits, the params / suite / sealed / opened
      types and the five functions, "Scopes" and "Memory and ownership"
      updated; docs_coverage Passed on every leg.
- [x] Docs (STEP-M14-270): docs/COVERAGE.md lists the route as bound.
      — 2026-11-28 (STEP-M14-270): `POST /api/crypto/hpke/seal` (OAS 7334),
      build All, BOUND (2.0.0), `ehem_hpke_seal` (`ehem_hpke_params`,
      `ehem_hpke_params_init`, `ehem_hpke_sealed_free`), REQ-OPS-015; the
      crypto notes name the any-token rule of a `pubkey` seal and lead
      decision L18 for the two-cause 403 detail of a `kid` recipient; the path
      check 89 / 89, 0 problems.
- [x] Live on the virtual HEM (STEP-M14-230): for each of SECP256R1,
      SECP384R1, SECP521R1, CURVE25519, CURVE448, MLKEM512, MLKEM768 and
      MLKEM1024, an `EHEMTEST` key created with mode `HPKE`: `ehem_hpke_seal`
      to its `kid` with the default suite → the reply's `kem` is the
      expected KEM name and id, `ct_len` = `msg_len` + 16, and
      `ehem_hpke_open` (REQ-OPS-016) returns the plaintext; cleanup per
      REQ-TEST-003. — 2026-11-27
      (STEP-M14-230): tests/integration/test_hpke_live.c
      test_hpke_every_kem on `v1.3.1-sim` (wolfSSL 5.6.6, OpenSSL 3.0.13,
      OpenSSL 3.5.9 and ASan builds, 23:35-23:43Z): the eight types listed
      with `HPKE` (`ATT,PKEY,HPKE,<type>` / `ATT,PKEY,PQC,HPKE,<type>`,
      EHEM_KEY_MODE_HPKE alone), a 100-B seal → the KEM name, id and the
      default KDF / AEAD of OAS 7347-7368, enc = Nenc, ct 116 B; the open
      returns the message with the same suite; every key EHEMTEST-labelled
      and deleted by the test's cleanup.
- [x] Live: the X-Wing pair (`EHEMTEST` MLKEM768 + CURVE25519, both
      created with mode `HPKE`) → `kem` "X-Wing", `suite`
      "647a-0001-0002", a 1120-byte `enc`; opens with the same pair. — 2026-11-27 (STEP-M14-230): test_hpke_every_kem (X-Wing: suite
      647a-0001-0002, enc 1120 B, opened with kid + ext_kid).
- [x] Live: the CURVE25519 `HPKE` key across the 3 × 3 `kdf` × `aead`
      combinations, each opening; `msg` 2048, `info` 128 and `aad` 256
      bytes seal and open. — 2026-11-27 (STEP-M14-230): test_hpke_suites_and_boundaries (nine
      suites with info + aad, each suite's names / ids in the reply, each
      opened; msg 2048 + info 128 + aad 256 sealed and opened; msg 2049 →
      ARG / 0 locally).
- [x] Live: an `EHEMTEST` CURVE25519 key pair with the default mode
      (`ECDH`, no `HPKE` flag) as `kid` → `EHEM_ERR_SCOPE_DENIED`,
      http_status 403, the two-cause detail; an `EHEMTEST` ED25519 key →
      `EHEM_ERR_ARG`, http_status 400; an unknown `kid` →
      `EHEM_ERR_NOT_FOUND`, http_status 404. — Not ticked
      (2026-11-27, STEP-M14-230): the CURVE25519 403 with the detail and the
      unknown-kid 404 hold on `v1.3.1-sim` (test_hpke_seal_refusals), but the
      virtual HEM answers 403, not 400, for an ED25519 KEY PAIR (also ED448,
      SECP256K1, MLDSA44): its simulator checks the HPKE flag before the key
      type (FW-1.3.1-DIFFERENCES row; OAS 7390-7397 and hem_hpke.c:723-726
      check the type first). An imported ED25519 public key and an AES256
      key → ARG / 400 there; the key-pair 400 is for the physical device
      (STEP-M14-310).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the physical 1.3.1-release PPA, deps-openssl -V log,
      test_hpke_seal_refusals: 'seal to a CURVE25519 key pair without the HPKE
      flag -> EHEM_ERR_SCOPE_DENIED, http 403' (the SEAL_403 two-cause detail
      asserted by substring); 'seal to an ED25519 key pair -> EHEM_ERR_ARG,
      http 400 (the OAS / firmware 1.3.1 order)' (SECP256K1 also 400); 'seal
      to a deleted kid -> EHEM_ERR_NOT_FOUND, http 404'. The test was green on
      all three builds. The printed 400 branch is on record only for the
      deps-openssl run, because the other logs are summary-only.
- [x] Live (`pubkey` recipient, backend-free): `pubkey` =
      `ehem_key_get(kid).pubkey` of the CURVE25519 and the SECP256R1
      `HPKE` keys (the P-256 one in its compressed 33-byte form) with the
      matching `kem` → each opens on the device with that `kid`; a
      context that never logged in → `EHEM_ERR_AUTH_FAILED`, http_status
      401, the "log in first" detail. — 2026-11-27 (STEP-M14-230): test_hpke_pubkey_recipient (32 B and
      33 B pubkeys sealed with no new acquisition, each opened on the device
      with its kid; a fresh, never-logged-in context → AUTH_FAILED / 401
      "… log in first (ehem_login or ehem_login_mobile)").
- [x] Live, external cross-check (DHKEM-X25519 and DHKEM-P256 on both
      backends; ML-KEM, X-Wing and X448 suites on an OpenSSL-backend
      build with OpenSSL ≥ 3.5, `CRYPTO_REF_UNSUPPORTED` recorded as skipped
      elsewhere): a
      crypto_ref key pair's public key sealed to as `pubkey` + `kem`, and
      the same public key imported as an `EHEMTEST` key and sealed to by
      `kid` (no flag needed), each open locally with the tests/support
      RFC 9180 reference to the original message. — 2026-11-27 (STEP-M14-230): test_hpke_external_dhkem — DHKEM-P256
      (65 B and 33 B compressed), -P384, -P521, -X25519 and -X448 (a
      Curve448 library: all three builds here) on wolfSSL 5.6.6, OpenSSL
      3.0.13 and 3.5.9: the device's seal to the local key as pubkey and to
      it imported (NIST compressed) by kid opens locally to the message;
      test_hpke_external_pqc — ML-KEM-512 / 768 / 1024 and X-Wing (the
      imported pair by kid + ext_kid) the same on OpenSSL 3.5.9, `SKIP …
      CRYPTO_REF_UNSUPPORTED (ML-KEM / X-Wing need OpenSSL >= 3.5 …)`
      printed on the other two builds.
- [x] Recorded in docs/FW-1.3.1-DIFFERENCES.md: whether the virtual HEM
      serves the route as the OAS describes (suites, defaults, statuses). — 2026-11-27 (STEP-M14-230): four rows (the routes / KEMs / defaults
      — as the OAS; the RFC 9180 interop — both ways for every suite
      checked; the key-pair type check order — the sim's 403 differs from
      the OAS 400; the HPKE-flag 403, key rules, 406 cases and the pubkey
      token — as the OAS) and a run section.
- [x] Physical validation (STEP-M14-310): the CURVE25519, SECP256R1 and
      X-Wing seal → open round trips and the no-`HPKE`-flag 403 repeat on
      the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the physical 1.3.1-release PPA: test_hpke_live
      (test_hpke_every_kem, test_hpke_seal_refusals) green on all three
      builds. -V log: seal/open 'SECP256R1 (default suite)', 'CURVE25519
      (default suite)' and 'X-Wing pair (default suite)' -> EHEM_OK, with the
      plaintext and suite asserted equal ('X-Wing: suite 647a-0001-0002, enc
      1120 B'). Also 'seal to a CURVE25519 key pair without the HPKE flag ->
      EHEM_ERR_SCOPE_DENIED, http 403'.
