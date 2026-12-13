---
id: REQ-OPS-016
title: Binding for /api/crypto/hpke/open — RFC 9180 Base-mode open with an HPKE-mode key
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-230 done): approved → implemented — 10 of 12 criteria ticked (d47a1f5: ehem_hpke_open, the plaintext on the secret path, the suite echoed; test_hpke.c, test_hpke_live on the virtual HEM incl. all 3 x 3 KDF / AEAD suites and the wrong-aad 406). Open: the COVERAGE row (STEP-M14-270) and the physical cases (STEP-M14-310). Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D23 — the `ehem_hpke_params` struct shared with seal, open refuses pubkey / kem, the 403 detail naming both causes, a two-value scope set with ext_kid, kid == ext_kid → EHEM_ERR_ARG; decision D4 — scope sets; decision D19 — plaintext-bearing response buffers wiped; decision D8 — deterministic device rejections pre-validated; decision D2 — device-request status mapping); ARCHITECTURE.md §11 M14 phase 4 ("HPKE seal / open"); OAS 1.3.1 263-268 and 286 (scope arrays; `keymgmt:use:<kid>` as sent), 396 (new routes), 7347-7372 (suite table, defaults, raw `info`, ct = msg + 16 — the table `hpke/open` refers to), 7488-7588 (`POST /api/crypto/hpke/open`: keys 7500-7505, access 7507-7508, check order 7510-7517, plaintext wiped 7523-7524, statuses 7553-7588), 11275-11277 (the `HPKE` flag: usable only by `hpke/open` and the attestation PoP), 12541-12557 (names and ids), 12624-12638 (`CryptoHpkeSuiteFields`), 12655-12701 (`CryptoHpkeOpenRequest`, `CryptoHpkeOpenReply`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:4273-4291 (`hpke_status`), :4294-4344 (`hpke_kid`, `hpke_b64`), :4538-4646 (`api_post_crypto_hpke_open`; enc ≤ `HPKE_ENC_MAX`, ct ≤ 2048 + 16 at :4604-4610), Firmware/src/hem_hpke.c:716-748 (`hpke_load` / `hpke_load_pair`: private keys with the HPKE flag), :816-848 (`HEM_HPKE_Open`), Firmware/src/hem_hpke.h:39-42 and :67 (pt = ct − 16, wiped on failure) at tag 1.3.1; the M14 PQC study 2026-11-26 (items hpke-open, hpke-seal, hpke-key-mode-classifier, multi-scope-token, crypto-ref-pqc-hpke; design questions 6, 8, 11, 12)
depends_on: ["REQ-OPS-015", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-014", "REQ-KEY-005", "REQ-API-005", "REQ-API-013", "REQ-API-014", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/hpke/open — RFC 9180 Base-mode open with an HPKE-mode key

The SDK SHALL provide `ehem_hpke_open(ctx, params, enc, enc_len, ct,
ct_len, &out)` over `POST /api/crypto/hpke/open`, opening a single-shot
HPKE Base-mode message with the HEM key `params->kid` (plus
`params->ext_kid` for X-Wing) and returning the plaintext and the suite
used in a caller-owned result that is zeroized on free.

- **Public surface** (include/ehem/crypto.h; each symbol with a
  docs/API-GUIDE.md entry). `ehem_hpke_params`, `ehem_hpke_params_init`,
  `ehem_hpke_suite` and the `EHEM_HPKE_*` names and limits are those of
  REQ-OPS-015:
  ```c
  typedef struct ehem_hpke_opened {
      ehem_hpke_suite suite;
      uint8_t *plaintext;  size_t plaintext_len;   /* = ct_len - EHEM_HPKE_TAG_LEN */
  } ehem_hpke_opened;
  EHEM_API ehem_rc ehem_hpke_open(ehem_ctx *ctx, const ehem_hpke_params *params,
                                  const uint8_t *enc, size_t enc_len,
                                  const uint8_t *ct, size_t ct_len,
                                  ehem_hpke_opened **out);
  EHEM_API void ehem_hpke_opened_free(ehem_hpke_opened *o);  /* zeroizes the plaintext; NULL-safe */
  ```
  Of the params, open reads `kid`, `ext_kid`, `kdf`, `aead`, `info` and
  `aad`; `pubkey` and `kem` belong to seal and are refused here (decision
  D23), so a seal parameter set reused by mistake fails loudly instead of
  being ignored as the device would (OAS 7505).
- **Keys** (device-side, documented): `kid` — and for X-Wing `ext_kid`,
  with `kid` MLKEM768 and `ext_kid` CURVE25519 — are private keys
  carrying the `HPKE` mode flag (`keymgmt/create` or `derive` with mode
  `HPKE`, REQ-KEY-005 / REQ-KEY-009). A private key without the flag is
  the device's 403; a public-only key or a type that is no HPKE KEM, its
  400 (OAS 7500-7505; hem_hpke.c:716-748). The KEM follows from the key
  type; `kdf` / `aead` default to the KEM's defaults and, like `info`
  and `aad`, have to equal the values used to seal.
- **Wire form:** the members in this order, each present only when set:
  `kid`, `ext_kid`, `kdf`, `aead`, `info` (base64), `aad` (base64), then
  `enc` and `ct` (base64, always). Zero `info_len` / `aad_len` omit the
  field; `kdf` / `aead` are sent verbatim.
- **Authentication:** `kid` alone → the exact scope `keymgmt:use:<kid>`
  (the per-KID cached token, REQ-AUTH-002); `kid` + `ext_kid` → the
  two-value set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` (REQ-AUTH-014,
  decision D23). There is no any-token path on this route.
- **Reply** (OAS 12692-12701): `{mode, suite, kem, kdf, aead,
  plaintext}`; `mode`, `suite` and the names are parsed and checked as in
  REQ-OPS-015, and `plaintext` decodes to exactly `ct_len −
  EHEM_HPKE_TAG_LEN` bytes. A missing or malformed member or another
  length is `EHEM_ERR_PROTOCOL`; plaintext already decoded is wiped and
  nothing is left in `*out`.
- **Secret hygiene:** the response body (base64 plaintext), its JSON tree
  and the decode buffers are wiped before release (REQ-API-014, which
  lists `ehem_hpke_open`); `ehem_hpke_opened_free` overwrites the
  plaintext before releasing it.
- **Pre-validation** (`EHEM_ERR_ARG`, `http_status` 0, no network I/O and
  no token acquisition):
  - NULL `ctx`, `params`, `enc`, `ct` or `out`; `params->abi_size` smaller
    than `sizeof(size_t)`;
  - `kid` NULL; `pubkey` or `kem` set; `ext_kid` equal to `kid` ignoring
    case;
  - `kid` / `ext_kid` not 32 hex characters;
  - `enc_len` outside 1..`EHEM_HPKE_ENC_MAX`; `ct_len` outside
    `EHEM_HPKE_TAG_LEN + 1`..`EHEM_HPKE_CT_MAX` (17..2064);
  - `info_len` above `EHEM_HPKE_INFO_MAX`, `aad_len` above
    `EHEM_HPKE_AAD_MAX`, a NULL `info` / `aad` with a nonzero length; an
    empty `kdf` or `aead` string.
  The exact `enc` length is the KEM's Nenc, known only from the key type;
  it stays device-side (400 after the key lookup, OAS 7514-7516). An
  `http://` context is refused by REQ-NET-007; the largest valid body is
  about 5.5 KB, inside its limit.
- **Device statuses** (REQ-API-013; OAS 7553-7588):
  - 400 (fields; `enc` not the KEM's Nenc; a public-only key or a
    non-HPKE type; X-Wing keys of the wrong types) → `EHEM_ERR_ARG`,
    http_status 400;
  - 403 → `EHEM_ERR_SCOPE_DENIED` with the detail "scope keymgmt:use of
    the key missing, or the key lacks the HPKE mode (open needs a key
    created with mode \"HPKE\")" (decision D23);
  - 404 (`kid` or `ext_kid` not found) → `EHEM_ERR_NOT_FOUND`;
  - 406 → `EHEM_ERR_DEVICE` with the detail "HPKE open failed:
    authentication (ct, info, aad, kdf / aead or key differ from the
    sealing side) or an invalid enc" — ML-KEM and X-Wing implicit
    rejection surfaces as this tag failure (OAS 7569-7577);
  - 409 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.

**Rationale:** `hpke/open` is the receiving half of the HPKE support new
in firmware 1.3.1 (OAS 396, 7488-7588) and in the 2.0.0 scope (decision
D3, ARCHITECTURE.md §11 M14 phase 4). It is the one raw-free use of an
`HPKE`-mode key pair: such a key has neither `ECDH` nor `ExDSA` and every
raw key-agreement and decapsulation path refuses it (OAS 11275-11277), so
a message sealed to it can only be opened here, inside the HEM. Sharing
the parameter struct with seal (decision D23) keeps the suite, `info` and
`aad` of a seal / open pair in one value, which is what HPKE requires to
match; refusing the seal-only members turns a silently ignored field into
an error. The receiving side has no "any token" form: the key is always
in the HEM, so the per-KID scope (or the X-Wing pair) applies. A 406 is
the only answer to every authentication failure, and the device sends no
body (OAS 327), so the detail lists the causes a caller can check. The
checks the SDK can make without the key type are deterministic 400s and
run locally (decision D8).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-230, tests/unit/test_hpke.c): body
      bytes `{kid, enc, ct}`, `{kid, ext_kid, enc, ct}` and with `kdf`,
      `aead`, `info`, `aad` set, in the order above; the eJWT `scope` of
      the acquisition is `"keymgmt:use:<kid>"`, or the two-value array
      with `ext_kid`; a preceding `ehem_hpke_seal` to the same `kid`
      saves the acquisition (request counts asserted). — 2026-11-27 (STEP-M14-230): test_open_bodies — a seal to the kid
      (claim `"keymgmt:use:<kid>"`) then the open on the same bearer (4
      requests, 1 acquisition), body `{"kid":…,"enc":…,"ct":…}`; with
      ext_kid a new acquisition with the claim `["keymgmt:use:<kid>",
      "keymgmt:use:<ext_kid>"]` and `{"kid","ext_kid","enc","ct"}`; with
      kdf / aead / info / aad `{"kid"[,"ext_kid"],"kdf","aead","info","aad",
      "enc","ct"}` byte-exact (9 requests, 2 acquisitions).
- [x] Unit: a reply with `plaintext` of `ct_len` − 16 bytes fills
      `*out` with the plaintext, the names and the ids; a plaintext of
      `ct_len` − 15 bytes, a missing `plaintext` / `suite`, or bad base64
      → `EHEM_ERR_PROTOCOL`, `*out` NULL, no leak (ASan). — 2026-11-27 (STEP-M14-230): test_open_bodies (the 20-B plaintext of a
      36-B ct, DHKEM-X25519 / HKDF-SHA256 / CHACHA20-POLY1305, 0x0020 /
      0x0001 / 0x0003, the suite equal to the seal's), test_open_bad_replies
      (ct − 15 and ct − 17 B, plaintext missing / "" / null / "QUFB*UFB",
      suite missing or "0020-0001", mode "auth" → PROTOCOL / 200, *out NULL,
      device_payload NULL); ehem_hpke_opened_free(NULL) a no-op; ASan 50/50
      with no LeakSanitizer report.
- [x] Unit: every pre-validation case above → `EHEM_ERR_ARG` with
      http_status 0 and zero transport calls — among them no `kid`,
      `pubkey` set, `kem` set, `ext_kid` = `kid` in another case,
      `enc_len` 0 and 1569, `ct_len` 16 and 2065, `info_len` 129,
      `aad_len` 257; `ct_len` 17 and 2064 are sent. — 2026-11-27 (STEP-M14-230): test_open_guards — NULL ctx / params /
      enc / ct / out, no kid (also ext_kid alone), pubkey set, pubkey_len
      alone, kem set, ext_kid = kid in another case, a 31-char kid, a bad
      ext_kid, enc 0 / 1569, ct 0 / 16 / 2065, info 129 and NULL with a
      length, aad 257 and NULL with a length, kdf "" / aead "", an http://
      context → ARG, http_status 0, *out NULL, zero transport calls and no
      acquisition; sent: ct 17 and 2064, enc 1 and 1568, info 128 + aad 256
      with enc 1568 and ct 2064. Also test_arg_refusal.
- [x] Unit: device 400 / 403 / 404 / 406 / 409 / 500 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` (two-cause detail) / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` (authentication detail) / `EHEM_ERR_STATE` /
      `EHEM_ERR_DEVICE`, each with the device status in http_status;
      `ehem_hpke_opened_free` zeroizes the plaintext (checked through the
      REQ-API-014 free wrapper) and accepts NULL. — 2026-11-27 (STEP-M14-230): test_device_statuses (open 400 / 403 /
      404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE /
      STATE / DEVICE with http_status; the details exactly
      `/api/crypto/hpke/open: HTTP 403 (scope keymgmt:use of the key
      missing, or the key lacks the HPKE mode (open needs a key created with
      mode "HPKE"))` and `/api/crypto/hpke/open: HTTP 406 (HPKE open
      failed: authentication (ct, info, aad, kdf / aead or key differ from
      the sealing side) or an invalid enc)`); test_secret_wire
      test_wire_hpke_open (after ehem_hpke_opened_free no released block
      holds the plaintext marker; mutant "opened_free without zeroize"
      killed); test_open_bad_replies (NULL).
- [x] Docs: include/ehem/crypto.h documents the key rule (private,
      `HPKE` flag), the matching suite / `info` / `aad`, the refused
      seal-only members and the statuses; `ehem_hpke_opened`,
      `ehem_hpke_open` and `ehem_hpke_opened_free` have docs/API-GUIDE.md
      entries. — 2026-11-27 (STEP-M14-230): crypto.h ehem_hpke_open (Keys,
      pubkey / kem refused, Authentication, the reply, the statuses with the
      403 / 406 details, the ARG list); the API-GUIDE `ehem_hpke_open` row;
      docs_coverage Passed.
- [x] Docs (STEP-M14-270): docs/COVERAGE.md lists the route as bound.
      — 2026-11-28 (STEP-M14-270): `POST /api/crypto/hpke/open` (OAS 7489),
      build All, BOUND (2.0.0), `ehem_hpke_open` (`ehem_hpke_opened_free`),
      REQ-OPS-016; the path check 89 / 89, 0 problems.
- [x] Live on the virtual HEM (STEP-M14-230): the seal → open round trips
      of REQ-OPS-015 (eight KEMs, the X-Wing pair, the 3 × 3 suites, the
      boundary sizes) return the original message, with the suite names
      and ids equal to the seal's; cleanup per REQ-TEST-003. — 2026-11-27 (STEP-M14-230): test_hpke_every_kem and
      test_hpke_suites_and_boundaries on `v1.3.1-sim` (four builds): every
      open returns the message, its suite memcmp-equal to the seal's;
      EHEMTEST keys, cleaned up.
- [x] Live: on the CURVE25519 `HPKE` key, opening with another `aad`,
      another `info`, another `aead` than sealed, or with one `ct` byte
      changed → `EHEM_ERR_DEVICE`, http_status 406; the MLKEM768 `HPKE`
      key with one `enc` byte changed → `EHEM_ERR_DEVICE`, http_status
      406 (implicit rejection shows as a tag failure). — 2026-11-27 (STEP-M14-230): test_hpke_open_failures (the four → DEVICE /
      406 with the authentication detail, the restored ct → OK; MLKEM768
      with enc[100] changed → DEVICE / 406).
- [x] Live: an `EHEMTEST` CURVE25519 key pair without the `HPKE` flag as
      `kid` → `EHEM_ERR_SCOPE_DENIED`, http_status 403, the two-cause
      detail; an imported (public-only) CURVE25519 key as `kid` →
      `EHEM_ERR_ARG`, http_status 400; a 33-byte `enc` on the CURVE25519
      key → `EHEM_ERR_ARG`, http_status 400 (Nenc 32, checked after the
      key lookup). — 2026-11-27 (STEP-M14-230): test_hpke_open_refusals (also an ED25519
      key pair → ARG / 400 and a deleted kid → NOT_FOUND / 404).
- [x] Live, external cross-check (DHKEM-X25519 and DHKEM-P256 on both
      backends; ML-KEM, X-Wing and X448 suites on an OpenSSL-backend
      build with OpenSSL ≥ 3.5, `CRYPTO_REF_UNSUPPORTED` recorded as skipped
      elsewhere): the
      tests/support RFC 9180 reference seals locally to
      `ehem_key_get(kid).pubkey` of the device's `HPKE` keys (a NIST point
      decompressed to `04‖X‖Y` first — the device's KEM context uses the
      uncompressed form) with a chosen `info` and `aad`, and
      `ehem_hpke_open` returns the message. — 2026-11-27 (STEP-M14-230): test_hpke_external_dhkem (P-256 / 384 /
      521 from their 33 / 49 / 67-B key_get points, X25519, X448, and
      X25519 with HKDF-SHA512 / ChaCha20-Poly1305 — every build),
      test_hpke_external_pqc (ML-KEM-512 / 768 / 1024 and the X-Wing pair's
      pk_M ‖ pk_X on OpenSSL 3.5.9; the skip printed elsewhere); each
      `ehem_hpke_open` returned the message.
- [x] Recorded in docs/FW-1.3.1-DIFFERENCES.md: whether the virtual HEM
      serves the route as the OAS describes. — 2026-11-27 (STEP-M14-230): the four HPKE rows (open: as the OAS,
      the type checked before the flag) and the run section.
- [x] Physical validation (STEP-M14-310): the CURVE25519 and X-Wing open
      cases and the wrong-`aad` 406 repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the physical 1.3.1-release PPA, deps-openssl -V log:
      'open CURVE25519 (default suite) -> EHEM_OK', 'open X-Wing pair (default
      suite) -> EHEM_OK' (plaintext and suite asserted), 'device open of a
      local DHKEM-X25519 seal ... -> EHEM_OK', 'device open of a local X-Wing
      seal (pkR 1216 B from ehem_key_get) -> EHEM_OK'. Also 'open with another
      aad -> EHEM_ERR_DEVICE, http 406' (the authentication detail asserted).
      The info, aead and ct-byte cases and the MLKEM768 enc byte also gave
      406, and the restored ct gave OK. test_hpke_live was green on all three
      builds.
