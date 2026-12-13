---
id: REQ-SYS-019
title: Signed attestation token (POST /api/system/config/attestation)
status: verified
priority: should
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-260 done): approved → implemented — every criterion but the physical one ticked (9ed8346: ehem_system_attest with the PoP methods, the any-token posture without kid, the scope set with kid, the reply's three base64url segments checked and the header / payload decoded, the token returned verbatim; test_attest.c 15/15, test_attest_live 2/2 on the virtual HEM, both backends — the device-only token and a SECP256R1 key token with the signature PoP verified in the test); the physical criterion (device.assurance 'hard' on the PPA) is carried by STEP-M14-310. Rev 1: 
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
- [x] Unit (fake transport, STEP-M14-260): a device-only request sends
      exactly `{"nonce":<std b64>,"aud":<aud>}` (byte-exact; 32- and
      64-byte nonces); with `kid`, `include_metadata` and each PoP method
      the body carries `kid`, `include_metadata:true` and `pop_args`
      `{}` / `{"verifier_eph_pub":…}` / `{"ciphertext":…}` / `{"enc":…}`.
      — 2026-11-27 (STEP-M14-260): tests/unit/test_attest.c on every build
      (`./dev ci` gcc / clang, `./dev ci --openssl` gcc / clang, `./dev
      test asan`): `test_attest_device_only` — POST to
      `/api/system/config/attestation`, `Content-Type: application/json`,
      the bodies `{"nonce":"oqOk…wME=","aud":"ehemtest"}` (32 bytes) and
      `{"nonce":"oqOk…g4Q==","aud":"encedo-cctest-t13"}` (64 bytes)
      byte-exact against standard-base64 references made offline, and
      the 32-byte body again for `EHEM_ATTEST_POP_NONE` with a stray
      `pop_arg_len` (no kid: nothing sent for it);
      `test_attest_kid_bodies` — kid alone, kid + `include_metadata`,
      kid + NONE with a 33-byte `pop_arg` (no `pop_args`), `{}`
      with and without metadata, `verifier_eph_pub`, `ciphertext` (+
      metadata) and `enc` of a 33-byte argument, each body byte-exact in
      the order nonce, aud, kid, include_metadata, pop_args; the 70-byte
      ECDH and 1568-byte KEM / HPKE arguments sent (96 / 2092 base64
      characters); `test_attest_abi_and_bounds` — a 64-character
      printable aud (62 distinct characters, `"`, `\` and `/` among them)
      sent byte-exact with only `"` and `\` escaped (the JSON text made
      offline with python `json.dumps`), and `aud` "x" with a 64-byte
      nonce sent. Mutations (2026-11-28 fixer, scratchpad
      step-m14-260/fix/mut/): NONE refusing a `pop_arg` again, NONE
      sending `pop_args` for a `pop_arg` — each killed.
- [x] Unit: every pre-validation case above → `EHEM_ERR_ARG` with zero
      transport calls (no token request either), including `kid` on an
      `http://` context and `pop` SIGNATURE without `kid`. — 2026-11-27
      (STEP-M14-260): `test_attest_guards` on a logged-in session (each
      case after a stale device 500: http_status 0, no payload, `*out`
      NULL, no request, zero acquisitions) — NULL ctx / params / out;
      `abi_size` 0 and 1; NULL nonce, `nonce_len` 0 / 31 / 65; aud NULL,
      "", 65 characters, a tab, 0x1f, DEL, a UTF-8 é; kid of 31 / 33
      characters and one with a `g`; pop 5 and -1; SIGNATURE with a
      pop_arg or only a pop_arg_len (NONE with either is no refusal —
      nothing is sent for it, the criterion above); ECDH without a
      pop_arg, with a NULL pop_arg behind a length, an empty one, 71
      bytes; KEM 1569 / none; HPKE 1569 / none; SIGNATURE, ECDH and
      include_metadata without kid; kid (and kid + PoP) on an `http://`
      session ("TLS required"), while a kid-less request there is sent.
      `test_attest_abi_and_bounds`: fields beyond a short `abi_size` (kid,
      include_metadata, an invalid pop) read as zero — a device-only body.
      Mutations (scratchpad step-m14-260/mut/, re-run on the fixed tree in
      step-m14-260/fix/mut/): the http kid check, DEL accepted in aud, a
      pop_arg with SIGNATURE, a pop_arg_len with SIGNATURE, ECDH max 71, a
      pop method without kid, the whole struct copied regardless of
      `abi_size` — each killed.
- [x] Unit: token selection — with `kid` the request declares scope
      `keymgmt:use:<kid>` in the caller's hex case and reuses a cached
      per-KID bearer from `ehem_sign`; without `kid` a cached bearer of
      another scope is reused, a session without a cached bearer acquires
      `keymgmt:search`, a context that never logged in sends no
      Authorization header and a 401 then yields `EHEM_ERR_AUTH_FAILED`
      with the hint. — 2026-11-27 (STEP-M14-260): `test_attest_kid_scope`
      — `ehem_sign` with an UPPERCASE kid logs in for
      `keymgmt:use:<UPPERCASE>`, the attest with that kid sends the same
      bearer with no new login and the kid as given; the lowercase
      spelling → one more login whose eJWT scope is
      `keymgmt:use:<lowercase>`; `test_attest_kid_bodies` — one
      `keymgmt:use:<kid>` login for ten requests; `test_attest_any_token`
      — a never-logged-in context: no Authorization header, the 401 →
      `EHEM_ERR_AUTH_FAILED` / 401 with exactly
      "/api/system/config/attestation: HTTP 401 (device is initialised: log
      in first (ehem_login or ehem_login_mobile))", one request; the
      `keymgmt:use:<other kid>` bearer of an `ehem_key_get` reused, no
      acquisition; a session with an empty cache → one login whose scope
      claim is `"keymgmt:search"`, its bearer reused by the next call.
      Mutation: the kid request sent with the any-token posture — killed.
- [x] Unit: a reply with a known JWT → `jwt` verbatim, `header_json` and
      `payload_json` equal to the decoded segments; a reply without
      `attestation`, with two segments, with a segment that is not
      base64url or not a JSON object → `EHEM_ERR_PROTOCOL` and `*out`
      NULL; 400 / 403 / 409 / 418 / 500 `atecc_6` map as stated;
      `ehem_attest_token_free(NULL)` is a no-op; ASan / LSan clean. —
      2026-11-27 (STEP-M14-260): `test_attest_device_only` — the OAS 1.3.1
      header / payload examples (10871-10877, 10914-10945) as a JWT made
      offline (python) → `jwt` verbatim, `header_json` / `payload_json`
      equal to the example texts; `test_attest_bad_replies` (18 rows) —
      no `attestation`, a number, two / four segments, an empty signature
      / header segment, `=` padding, a `+`, a header of one character, a
      signature of one and of five characters (1 mod 4: no base64url
      length; the signature segment is never decoded), a
      header that is an array / not JSON / has trailing bytes / ends in a
      NUL / holds a NUL inside a string, a payload that is a string or
      blank → `EHEM_ERR_PROTOCOL` / 200 naming `system/attest`, `*out`
      NULL; `test_attest_statuses` (kid + SIGNATURE, one login) — 400 →
      ARG / 400, 403 → SCOPE_DENIED / 403 with exactly the detail above,
      409 → STATE, 418 → ARG / 418, 500 `atecc_6` → DEVICE with the tag in
      `device_payload`, an empty 500 → DEVICE; `test_attest_init_and_free`
      — init stamps `abi_size` = sizeof and zeroes every field,
      `ehem_attest_params_init(NULL)` / `ehem_attest_token_free(NULL)` /
      `ehem_attestation_free(NULL)` no-ops; `./dev test asan` 49/49 (ASan /
      LSan). Mutations: the 403 detail, the JSON-object check, the NUL
      check, `=` allowed in a segment, a segment of 1 mod 4 characters
      accepted — each killed (the NUL check only by the NUL-inside-a-string
      row, added for it: cJSON accepts that NUL; the length rule only by
      the signature rows).
- [x] include/ehem/system.h and docs/API-GUIDE.md document the enum, the
      params struct and init, the token struct and free, the function,
      the PoP method table, the token rules and the "not verified" warning
      (docs_coverage gate). — 2026-11-27 (STEP-M14-260): system.h
      `ehem_attest_pop` (the method / pop_args / key / payload table, the
      argument forms and the canonical PoP inputs of OAS 2762-2775),
      `ehem_attest_params` + `ehem_attest_params_init` (the abi_size rule),
      `ehem_attest_token` + `ehem_attest_token_free`, `ehem_system_attest`
      (body, the two token rules, every local refusal, the reply rule, the
      statuses, and NOT VERIFIED with the list a verifier checks); ehem.h
      and the API-GUIDE ABI paragraphs name `ehem_attest_params` beside
      `ehem_init_params`; API-GUIDE `<ehem/system.h>` row for the six
      symbols, the any-token paragraph of "Scopes" names
      `ehem_system_attest`, the "Migrating from 1.x" row of the new calls;
      docs_coverage and export_symbols (`ehem_system_attest`,
      `ehem_attest_params_init`, `ehem_attest_token_free` added to
      exports_baseline_2.0.txt) green.
- [x] Live on the virtual HEM (`./dev test it --virtual`;
      tests/integration/test_attest_live.c): a device-only token with a
      random 32-byte nonce and `aud` "ehemtest" → `EHEM_OK`; the header
      names `ES256` and `encedo-attest+jwt`; the payload's `aud` and
      `nonce` equal what was sent and it has a `device` member; the
      header's `kid` and the payload's `device.assurance` are recorded in
      docs/FW-1.3.1-DIFFERENCES.md. — 2026-11-27 (STEP-M14-260): new
      tests/integration/test_attest_live.c `test_attest_device_only_live`
      on `Encedo nGINE FW v1.3.1-sim`, under the hem.lock — alone on
      wolfSSL 5.6.6 (22:57:08-22:57:25Z) and OpenSSL 3.0.13
      (22:58:32-22:58:48Z), and in both full suites (wolfSSL
      23:00:19-23:15:37Z, OpenSSL 23:15:37-23:29:44Z, 28 / 28 each). The
      nonce from `ehem_random`, the passphrase session's cached bearer
      (any-token rule): `EHEM_OK`; header `alg` ES256, `typ`
      `encedo-attest+jwt`, `kid` 40 hex; payload `iss`
      `https://attest.encedo.com`, `aud` "ehemtest" and `nonce` (standard
      base64) as sent, `jti`, a `device` object, no `key` / `pop`,
      `exp` − `iat` = 300 (asserted); `auth` `mth` `pwd`. Test-side checks
      beyond the SDK (which verifies nothing): the ES256 signature verifies
      with the header `jwk` through the shim's raw r‖s ECDSA verify, the
      header `kid` equals SHA-1 of the `jwk` point and the SKID of the GET
      attestation's `genuine`. Recorded in docs/FW-1.3.1-DIFFERENCES.md
      (the device-only POST row): `device.assurance` `hard` (on a sim
      without a secure element), the policy, the `auth` block; the header
      `kid` by its relations (40-hex SHA-1 of the `jwk`, = the GET SKID),
      not by value — the file's rule keeps key ids out. Re-run after the
      2026-11-28 review fixes (the reply-segment length rule): the binary
      alone under the hem.lock, wolfSSL 5.6.6 (00:18:02-00:18:20Z) and
      OpenSSL 3.0.13 (00:18:20-00:18:36Z), 2 / 2 each.
- [x] Live: an `EHEMTEST` SECP256R1 key with mode `ExDSA`, `kid` +
      `include_metadata` + `EHEM_ATTEST_POP_SIGNATURE` → `EHEM_OK`, the
      payload's `key.kid` equals the kid, `key.label` the label, and a
      `pop` member is present; `EHEM_ATTEST_POP_SIGNATURE` with an unknown
      kid → `EHEM_ERR_ARG`, http_status 400; cleanup per REQ-TEST-003. —
      2026-11-27 (STEP-M14-260): `test_attest_key_pop_live`, the same runs
      — `EHEM_OK`; `key.kid` / `key.label` / `key.type` as created,
      `key.pubkey.primary` = the 33-byte point of `ehem_key_get`; a `pop`
      object whose `signature` decodes to 64 bytes and verifies (P-256 /
      SHA-256, raw r‖s, through the shim) over the canonical input of OAS
      2762-2775 with the key, and fails with one nonce byte flipped; the
      same kid without PoP / metadata → `key`, no `label`, no `pop`; an
      unknown kid with the signature PoP → `EHEM_ERR_ARG`, http_status 400;
      without a PoP → `EHEM_OK`, no `key` block. Teardown deletes the key
      (`ehem_test_cleanup`, a sweep at setup); a read-only list after the
      runs (23:31Z) held no `EHEMTEST` record.
- [x] Physical validation (STEP-M14-310): the device-only token on the
      physical PPA after its 1.3.1 upgrade (`device.assurance` "hard").
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA rev 2.2 on fw 1.3.1:
      test_attest_device_only_live passed. Device-only token: alg ES256, typ
      encedo-attest+jwt, ES256 signature VALID with the jwk, header kid == the
      SKID of the GET attestation genuine token, exp-iat 300. device.assurance
      'hard' is printed (asserted non-null).
