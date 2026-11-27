---
id: REQ-SYS-019
title: Signed attestation token (POST /api/system/config/attestation)
status: approved
priority: should
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — `ehem_system_attest` over POST, returning the JWT verbatim plus its decoded header / payload JSON text, PoP arguments passed through with a method enum, no verification; decision D3 — attestation JWT / PoP verification helpers stay in BACKLOG.md; decision D11 — POST attestation without `kid` is an any-token endpoint; decision D8 — deterministic device rejections pre-validated, incl. TLS-only requests on an http:// context; decision D2 — device status mapping, REQ-API-013); ARCHITECTURE.md §11 M14 phase 4 ("POST attestation and GET with a nonce"); OAS 1.3.1 252-257 (any valid token, no scope, for POST attestation without `kid`), 286 (`keymgmt:use:<kid>` compared case-sensitively with the `kid` as sent, also for POST attestation), 289-296 (418: POST attestation whenever `kid` is sent), 398-400 (new route; EPA too), 2690-2889 (`POST /api/system/config/attestation`: the JWS 2695-2700, builds and assurance 2702-2705, access 2707-2717, check order 2718-2725, key block 2727-2732, strict PoP and the method table 2734-2748, argument fit and the 400 / 500 boundary 2749-2760, canonical PoP inputs 2762-2775, audit 2776-2779, examples 2791-2804, 200 2806-2819, 400 2820-2844, 403 2851-2856, 409 2859-2864, 418 2870-2871, 500 `atecc_6` 2872-2886), 10745-10819 (`SystemAttestationPostBody`: `nonce` strict standard base64 32..64 B, `aud` 1..64 printable ASCII, `kid` 32 hex, `include_metadata`, `pop_args` — `verifier_eph_pub` ≤ 70 B, `ciphertext` / `enc` ≤ 1568 B, at most one, requires `kid`), 10821-10832 (`SystemAttestationPostReply`: three base64url segments), 10834-10877 (`SystemAttestationJwtHeader`: ES256, `encedo-attest+jwt`, `kid` = SHA-1 hex of the signer, `jwk`), 10879-11132 (`SystemAttestationJwtPayload` with `device`, `auth`, `key`, `pop`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:5087 (`api_post_system_config_attestation`) and :3787-3841 (the PoP canonical-input builders) at tag 1.3.1; the M14 system study 2026-11-26 (item attestation-post; design question 8 — binding only, verification to BACKLOG.md); REQ-NET-007 (the shared pre-check leaves the TLS-only `kid` form to this binding); REQ-AUTH-003 (any-token requests are specified with their bindings)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-010", "REQ-API-005", "REQ-API-013", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Signed attestation token (POST /api/system/config/attestation)

The SDK SHALL provide `ehem_system_attest(ctx, params, &out)` over
`POST /api/system/config/attestation`, sending the caller's nonce,
audience and optional key and proof-of-possession arguments and returning
the attestation JWT verbatim together with its decoded header and payload
JSON text, without verifying it.

- **Public surface:**
  ```c
  typedef enum ehem_attest_pop {
      EHEM_ATTEST_POP_NONE = 0,  /* no pop_args */
      EHEM_ATTEST_POP_SIGNATURE, /* "pop_args":{} */
      EHEM_ATTEST_POP_ECDH,      /* "pop_args":{"verifier_eph_pub":<b64 pop_arg>} */
      EHEM_ATTEST_POP_KEM,       /* "pop_args":{"ciphertext":<b64 pop_arg>} */
      EHEM_ATTEST_POP_HPKE       /* "pop_args":{"enc":<b64 pop_arg>} */
  } ehem_attest_pop;
  typedef struct ehem_attest_params {
      size_t          abi_size;          /* set by ehem_attest_params_init() */
      const uint8_t  *nonce;             /* 32..64 bytes, sent as standard base64 */
      size_t          nonce_len;
      const char     *aud;               /* 1..64 printable ASCII characters */
      const char     *kid;               /* NULL = device-only token */
      bool            include_metadata;  /* key label / descr (needs kid) */
      ehem_attest_pop pop;
      const uint8_t  *pop_arg;           /* verifier bytes for ECDH / KEM / HPKE */
      size_t          pop_arg_len;
  } ehem_attest_params;
  EHEM_API void ehem_attest_params_init(ehem_attest_params *p); /* zero + stamp abi_size */
  typedef struct ehem_attest_token {
      char *jwt;           /* the "attestation" string, verbatim */
      char *header_json;   /* decoded JOSE header, NUL-terminated JSON text */
      char *payload_json;  /* decoded payload, NUL-terminated JSON text */
  } ehem_attest_token;
  EHEM_API ehem_rc ehem_system_attest(ehem_ctx *ctx, const ehem_attest_params *params,
                                      ehem_attest_token **out);
  EHEM_API void ehem_attest_token_free(ehem_attest_token *token); /* NULL: no-op */
  ```
  `ehem_attest_params` follows the `abi_size` discipline of
  `ehem_init_params` (REQ-API-012): an `abi_size` smaller than the field
  itself is `EHEM_ERR_ARG`, fields beyond the caller's `abi_size` read as
  zero.
- **Body** (OAS 10745-10819): `{"nonce":<standard base64, padded>,
  "aud":<aud>}`, then `"kid":<kid as passed>` when set,
  `"include_metadata":true` when set, and `"pop_args"` per the enum
  above (absent for `EHEM_ATTEST_POP_NONE`). The `pop_arg` bytes are sent
  as standard base64.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; decision D8): NULL
  `ctx`, `params`, `out`, `nonce` or `aud`; `abi_size` too small;
  `nonce_len` outside 32..64; `aud` empty, longer than 64 characters or
  holding a byte outside 0x20..0x7E; `kid` not exactly 32 hex characters;
  `include_metadata` or a `pop` other than NONE without `kid`; an unknown
  `pop` value; `EHEM_ATTEST_POP_SIGNATURE` with a `pop_arg`; ECDH / KEM /
  HPKE without one, or with more than 70 (ECDH) or 1568 (KEM, HPKE)
  bytes; a `kid` on a context whose base URL is `http://` (the device
  answers 418, OAS 289-296 — REQ-NET-007 leaves this case to the binding).
  Lengths that depend on the key's curve or level (OAS 2738-2760) are the
  device's to check.
- **Token** (two cases):
  - **without `kid`** — the any-token rule of decision D11 exactly as
    REQ-OPS-010 states it (the newest unexpired cached bearer; on a miss
    with a session, a bearer for `keymgmt:search`; without a session no
    Authorization header — an uninitialised device answers, an
    initialised one answers 401 → `EHEM_ERR_AUTH_FAILED` with the "log in
    first" hint). The device accepts any valid token, any role (OAS
    252-257, 2707-2708).
  - **with `kid`** — scope exactly `keymgmt:use:<kid>`, with `kid`
    byte-for-byte as passed (the device compares it case-sensitively with
    the body's `kid`, OAS 286, 2711-2712); the per-KID cache entry that
    `ehem_sign` / `ehem_verify` use serves it (REQ-AUTH-002). The device
    refuses role `M` and any request with `kid` on an uninitialised
    device with 403 (OAS 2709-2713).
- **Reply** (OAS 10821-10877): `{"attestation":"<h>.<p>.<s>"}`. `jwt` is
  that string verbatim; `header_json` and `payload_json` are the
  base64url (unpadded) decodings of the first two segments, each of which
  is a JSON object. A missing or non-string `attestation`, a value that
  is not three non-empty base64url segments, or a segment that does not
  decode to a JSON object → `EHEM_ERR_PROTOCOL`. The signature segment
  is not decoded.
- **No verification** (decision D17; BACKLOG.md per D3): the SDK checks
  neither the ES256 signature (`jwk` in the header, SKID = `kid`), nor the
  claims (`iss`, `aud`, `nonce`, `exp` = `iat` + 300), nor the `pop`
  member. The header and docs/API-GUIDE.md state what a verifier checks,
  including the PoP canonical inputs (OAS 2762-2775), and that the claims
  are unverified device output until then.
- **Statuses** (REQ-API-013; OAS 2718-2725, 2820-2886): 400 → `EHEM_ERR_ARG`
  (http_status 400) — for example PoP arguments that do not fit the key,
  or `pop_args` with an unknown, symmetric, public-only or `GENERIC_DER`
  key; 401 → the auth path above; 403 → `EHEM_ERR_SCOPE_DENIED` with the
  detail "attestation with kid needs a bearer scoped exactly
  keymgmt:use:<kid> from a non-master session on an initialised device";
  409 (busy, an FLS state, EPA without an attestation key) →
  `EHEM_ERR_STATE`; 418 → `EHEM_ERR_ARG`; 500 with the bare `atecc_6` tag
  (signing failed) → `EHEM_ERR_DEVICE` with the tag in `device_payload`;
  other 500 → `EHEM_ERR_DEVICE`.
- **Output ownership:** `*out` is library-allocated and freed with
  `ehem_attest_token_free` (REQ-API-005); on failure `*out` is NULL.

**Rationale:** 1.3.0 added a signed attestation that binds the device,
the caller's login context and, optionally, one stored key with a proof
that the device holds its private part, all over a verifier's nonce and
audience (OAS 398-400, 2690-2889) — the material a relying party (a
CC evaluation, an encedo-pkcs11 attestation object) needs. The user bound
it in 2.0.0 as a transport-level binding and parked verification (D17,
D3, the study's design question 8): checking the ES256 signature, the
SKID and the ECDH / KEM / HPKE proofs needs SPKI extraction, SHA-1 and
verifier-side KEM / HPKE primitives the crypto shim does not have.
Returning the decoded header and payload saves every caller a base64url
step without implying trust. The two token rules come from the device:
without `kid` any valid token works (D11 — the SDK reuses what it has
rather than minting a scope the endpoint does not check), with `kid` the
exact per-key scope and HTTPS are required (OAS 286, 289-296), so the
SDK refuses the `http://` case locally instead of sending a bearer over
cleartext first.

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-260): a device-only request sends
      exactly `{"nonce":<std b64>,"aud":<aud>}` (byte-exact; 32- and
      64-byte nonces); with `kid`, `include_metadata` and each PoP method
      the body carries `kid`, `include_metadata:true` and `pop_args`
      `{}` / `{"verifier_eph_pub":…}` / `{"ciphertext":…}` / `{"enc":…}`.
- [ ] Unit: every pre-validation case above → `EHEM_ERR_ARG` with zero
      transport calls (no token request either), including `kid` on an
      `http://` context and `pop` SIGNATURE without `kid`.
- [ ] Unit: token selection — with `kid` the request declares scope
      `keymgmt:use:<kid>` in the caller's hex case and reuses a cached
      per-KID bearer from `ehem_sign`; without `kid` a cached bearer of
      another scope is reused, a session without a cached bearer acquires
      `keymgmt:search`, a context that never logged in sends no
      Authorization header and a 401 then yields `EHEM_ERR_AUTH_FAILED`
      with the hint.
- [ ] Unit: a reply with a known JWT → `jwt` verbatim, `header_json` and
      `payload_json` equal to the decoded segments; a reply without
      `attestation`, with two segments, with a segment that is not
      base64url or not a JSON object → `EHEM_ERR_PROTOCOL` and `*out`
      NULL; 400 / 403 / 409 / 418 / 500 `atecc_6` map as stated;
      `ehem_attest_token_free(NULL)` is a no-op; ASan / LSan clean.
- [ ] include/ehem/system.h and docs/API-GUIDE.md document the enum, the
      params struct and init, the token struct and free, the function,
      the PoP method table, the token rules and the "not verified" warning
      (docs_coverage gate).
- [ ] Live on the virtual HEM (`./dev test it --virtual`;
      tests/integration/test_attest_live.c): a device-only token with a
      random 32-byte nonce and `aud` "ehemtest" → `EHEM_OK`; the header
      names `ES256` and `encedo-attest+jwt`; the payload's `aud` and
      `nonce` equal what was sent and it has a `device` member; the
      header's `kid` and the payload's `device.assurance` are recorded in
      docs/FW-1.3.1-DIFFERENCES.md.
- [ ] Live: an `EHEMTEST` SECP256R1 key with mode `ExDSA`, `kid` +
      `include_metadata` + `EHEM_ATTEST_POP_SIGNATURE` → `EHEM_OK`, the
      payload's `key.kid` equals the kid, `key.label` the label, and a
      `pop` member is present; `EHEM_ATTEST_POP_SIGNATURE` with an unknown
      kid → `EHEM_ERR_ARG`, http_status 400; cleanup per REQ-TEST-003.
- [ ] Physical validation (STEP-M14-310): the device-only token on the
      physical PPA after its 1.3.1 upgrade (`device.assurance` "hard").
