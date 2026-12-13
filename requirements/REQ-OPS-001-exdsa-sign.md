---
id: REQ-OPS-001
title: Binding for /api/crypto/exdsa/sign — ECDSA and EdDSA signatures by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-29 (STEP-M14-287, record only): a dated note on the raw-curve criterion — MSYS2's wolfSSL 5.9.4 and the release prefix's 5.7.2 lack secp256k1 (no HAVE_ECC_KOBLITZ); the wolfSSL shim answers EHEM_ERR_UNSUPPORTED for a curve the build lacks and the unit test accepts that for secp256k1 only; no meaning change, status kept. Rev 3: 2026-11-27 (STEP-M14-050 done): needs-reverify → implemented — the unit, header and virtual-HEM criteria ticked (ce25fd8: raw r||s 64/96/132/64 verified locally, det:true only with the flag, two deterministic signatures byte-equal); the header criterion's examples clause reworded to what is proven (every ./dev ci leg + MinGW — no consumer gate builds the examples); the physical criterion is carried by STEP-M14-310. Rev 2: 2026-11-26 (M14): MEANING CHANGE — ECDSA signatures are raw r‖s of 64 / 96 / 132 / 64 bytes, never DER (user decision D6); `ehem_sign` gains `unsigned flags` before `out` with EHEM_SIGN_DETERMINISTIC → `det:true` and unknown bits → EHEM_ERR_ARG, and the alg vocabulary gains the prehashed `ECDSA` (decision D14, sign part); device statuses per REQ-API-013 (400 → EHEM_ERR_ARG, 404 → EHEM_ERR_NOT_FOUND, 406 → EHEM_ERR_DEVICE, 409 → EHEM_ERR_STATE) replace the "406 deliberately not NOT_FOUND" rule; the DER M4-gate record and the 1.x status criterion move to History; verified → needs-reverify until STEP-M14-050 is done
source: ARCHITECTURE.md §6, §11 (M4), §12 risk 3; encedo-hem-api-doc crypto/exdsa-sign.md; encedo_firmware api_crypto.c api_post_crypto_exdsa_sign + crypto.c CRYPTO_Sign (fw v1.2.2); HEM-SDK-7 (sign), HEM-OP-1 (single-part); approved 2026-07-16; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D6 (raw r‖s, `sig_len`) and D14 (sign `flags`, EHEM_SIGN_DETERMINISTIC, EHEM_SIGN_ALG_ECDSA) and D2 (device status mapping, REQ-API-013), ARCHITECTURE.md §11 M14 phases 2 and 4; OAS 1.3.1 436 and 439 (raw r‖s; deterministic / prehashed ECDSA among the 1.3.1 changes), 5735-5862 (`POST /api/crypto/exdsa/sign`: access 5748-5755, field check order 5777-5778, statuses 5816-5842), 11888-11953 (`CryptoExdsaSignRequest` — `msg` / ECDSA digest 11902-11910, `alg` 11911-11927, `ctx` 11928-11934, `det` 11936-11941 — and `CryptoExdsaSignReply` 11943-11953) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:809-816 (`det`) and :40-59 (`crypto_err_status`), Firmware/src/crypto.c:88-90 (`ECDSA`, digest 20..64) and :1811-1987 (`CRYPTO_Sign` with `det`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items ecdsa-raw-rs, sign-det-prehash, crypto-status-reform, crypto-scope-access; design questions 12-14); baseline run 2026-11-26 on the virtual HEM (test_sign_live: SHA256WithECDSA returns 64 bytes of raw r‖s, P-384 96 bytes; the keymgmt:get scope probe still gives 403)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-KEY-003", "REQ-KEY-006", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/exdsa/sign — ECDSA and EdDSA signatures by KID

The SDK SHALL provide `ehem_sign(ctx, kid, alg, msg, msg_len, sig_ctx,
sig_ctx_len, flags, &out)` over `POST /api/crypto/exdsa/sign`, sending
`{kid, msg(base64), alg[, ctx(base64)][, det:true]}` and returning the
decoded `sign` bytes — raw `r ‖ s` for ECDSA, raw RFC 8032 bytes for
EdDSA — in a caller-owned struct.

- **Public surface (2.0 signature change):**
  `EHEM_API ehem_rc ehem_sign(ehem_ctx *ctx, const char *kid, const char *alg, const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx, size_t sig_ctx_len, unsigned flags, ehem_signature **out);`
  with `#define EHEM_SIGN_DETERMINISTIC (1u << 0)` and `#define
  EHEM_SIGN_ALG_ECDSA "ECDSA"`; listed in docs/API-GUIDE.md "Migrating
  from 1.x" (REQ-API-012); examples/sign.c passes `flags`.
- **Scope — exact, per KID:** one value of the bearer's scope equals
  exactly `keymgmt:use:<kid>`, compared case-sensitively with the `kid`
  as sent; role `M` is refused (OAS 5748-5755). No broader scope is
  accepted, so one cached token per KID serves get (REQ-KEY-003) and every
  crypto use of the key (REQ-AUTH-002) — the answer to §12 risk 3, closed
  live at M4 and unchanged on 1.3.1.
- **`flags`:** `EHEM_SIGN_DETERMINISTIC` sends `"det": true` — RFC 6979
  nonce, HMAC hash = the hash of `alg` (for `ECDSA`, chosen by the digest
  length), ignored by the device for EdDSA (OAS 11936-11941). With the
  flag clear `det` is omitted, so the body is byte-identical to 1.x. Any
  other bit → `EHEM_ERR_ARG`.
- **`alg`** is passed verbatim (no client allowlist; the device checks the
  format before the key lookup and the fit to the curve after it, OAS
  11911-11927): `SHA256WithECDSA`, `SHA384WithECDSA`, `SHA512WithECDSA`
  and the prehashed `ECDSA` for P-256 / P-384 / P-521 / secp256k1;
  `Ed25519`, `Ed25519ph`, `Ed25519ctx` for Ed25519; `Ed448`, `Ed448ph`
  for Ed448.
- **`msg`:** 1..2048 bytes decoded. With the `SHA*WithECDSA` and EdDSA
  selectors it is the full message, hashed by the device. With `ECDSA` it
  is the digest the host made (PKCS#11 `CKM_ECDSA` style): 20..64 bytes,
  exactly 32 / 48 / 64 with `det`; a digest longer than the curve order is
  truncated (FIPS 186-5) (OAS 11902-11910; crypto.c:88-90). The SDK leaves
  the digest-length rule to the device (400 after the key lookup) and
  documents it in the header.
- **`sig_ctx`** (optional, ≤ 255 bytes decoded): the RFC 8032 context for
  `Ed25519ctx` (required there — the device answers 400 without it),
  `Ed25519ph`, `Ed448`, `Ed448ph`; ignored for `Ed25519` and ECDSA (OAS
  11928-11934). NULL omits the field.
- **Signature format** (decision D6): ECDSA → raw `r ‖ s` (IEEE P1363,
  as JWS ES256/384/512, WebCrypto and PKCS#11 `CKM_ECDSA`), each half
  zero-padded big-endian to the curve size: 64 bytes (P-256, secp256k1),
  96 (P-384), 132 (P-521) — not DER (OAS 11943-11953, 436). EdDSA →
  Ed25519 64, Ed448 114. The exact length per family is
  `ehem_key_type_info.sig_len` (REQ-KEY-006); no conversion is left to the
  consumer.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL
  `ctx` / `kid` / `alg` / `msg` / `out`; `kid` not 32 hex characters; an
  empty `alg`; `msg_len` outside 1..2048; `sig_ctx_len` > 255 or a NULL
  `sig_ctx` with a nonzero length; an unknown `flags` bit.
- **Device statuses** (REQ-API-013; OAS 5816-5842, firmware
  `crypto_err_status` api_crypto.c:40-59): 400 — before the lookup a
  malformed field (`alg` over 24 characters, `det` not a boolean, …),
  after it a key that is not an `ExDSA` private key, an `alg` that does
  not fit the curve, a bad ECDSA digest length, `Ed25519ctx` without
  `ctx` → `EHEM_ERR_ARG` with http_status 400; 403 →
  `EHEM_ERR_SCOPE_DENIED`; 404 (kid not found) → `EHEM_ERR_NOT_FOUND`; 406
  (signing library failure) → `EHEM_ERR_DEVICE`; 409 (self-test failure,
  not initialised, busy, repository not ready) → `EHEM_ERR_STATE`.

**Rationale:** M4 milestone core (ARCHITECTURE §11) and the PKCS#11
consumer's first signature (HEM-SDK-7, upstream M5). The M4 gate criterion —
a signature produced via the SDK verifies locally with wolfCrypt — lives
here as the live acceptance criterion.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.3.1 returns
ECDSA signatures as raw `r ‖ s` instead of DER (OAS 436, 11943-11953);
the baseline run on the virtual HEM saw 64 bytes for P-256 and 96 for
P-384, so the DER assertion of the M4 live test fails, and every header and
key-type table that said "DER, variable length" is wrong (user decision
D6: raw everywhere, `sig_der` removed, `sig_max_len` → `sig_len`,
REQ-KEY-006). 1.3.1 also adds deterministic signing (`det`) and a
prehashed `ECDSA` selector (OAS 439, 11902-11941); the user took both into
2.0.0 through an extensible `flags` word rather than a boolean parameter
(D14, study design question 12), and the prehash selector removes the 1.x
note that a digest-only consumer "has to arrange its flow around" device
hashing. 1.3.1 cleaned up the statuses (OAS 434-435): "not found" is now
404 and a wrong key type or curve 400, so the 1.x rule that 406 stands for
all three is gone and the binding follows REQ-API-013 with no remap. The
1.2.2 records — the DER signature verified locally and the scope probe —
stay below (fw 1.2.2, history); the scope rule itself is unchanged (OAS
5748-5755), and the baseline run confirmed the `keymgmt:get` 403 on 1.3.1.

**Acceptance criteria:**
- [x] Request body carries exactly `{kid, msg(b64), alg}` plus `ctx(b64)`
      only when given; `sign` is decoded from padded base64 into a
      caller-owned buffer; `_free` NULL-safe; ASan/LSan clean
      (fake-transport unit tests asserting body bytes). —
      test_sign_body_and_decode / test_sign_with_sig_ctx (byte-exact
      bodies); asan 19/19 clean.
- [x] Declares exact scope `keymgmt:use:<kid>`; after a `ehem_key_get` of
      the same kid, `ehem_sign` performs **no** second token acquisition
      (shared per-KID cache entry — unit test asserting request counts);
      different kids acquire independent tokens. —
      test_sign_shares_get_token (get+sign = 4 requests total; second kid
      → 7 with its own scope decoded from the eJWT).
- [x] Rev 2 (unit, STEP-M14-050): `EHEM_SIGN_DETERMINISTIC` adds exactly
      `"det":true` to the body; `flags` 0 sends no `det` (the byte-exact
      bodies above stay as they are); bit `1u << 1` → `EHEM_ERR_ARG` with
      zero transport calls; `EHEM_SIGN_ALG_ECDSA` is sent verbatim.
      — 2026-11-27 (STEP-M14-050): tests/unit/test_sign.c
      `test_sign_deterministic_body` (SHA256WithECDSA with the flag → body
      exactly `{kid, msg, alg, "det":true}`; the same call with flags 0 →
      the body without any `det`; Ed25519ctx + ctx + the flag →
      `{kid, msg, alg, ctx, det}`), `test_sign_unknown_flags_arg` (`1u << 1`,
      `EHEM_SIGN_DETERMINISTIC | 1u << 1`, `1u << 31`, `~0u` → ARG,
      http_status 0, the message asserted, 0 transport calls),
      `test_sign_ecdsa_prehash_verbatim` (`ECDSA` + a 32-byte digest + the
      flag → byte-exact body with `"alg":"ECDSA"`, a 64-byte raw reply
      returned as is; a 19-byte digest and `SHA1WithECDSA` sent verbatim);
      `test_sign_body_and_decode` / `test_sign_with_sig_ctx` keep their
      byte-exact bodies with flags 0; 9/9, ASan clean.
- [x] Rev 2 (unit): the pre-validation list above → `EHEM_ERR_ARG` with
      zero transport calls; device 400 → `EHEM_ERR_ARG` (http_status 400),
      403 → `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, 406 →
      `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE`.
      — 2026-11-27 (STEP-M14-050): `test_sign_arg_guards` (the 11 guards —
      NULL ctx / kid / alg / msg / out, a malformed kid, an empty alg,
      msg_len 0 and 2049, a NULL sig_ctx with length 5, sig_ctx 256 B — 0
      requests) plus `test_sign_unknown_flags_arg` (the flags guard);
      `test_sign_device_errors` — 400 with and without a payload → ARG,
      403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE, each
      status in http_status (the 1.x "406 = DEVICE, not NOT_FOUND" case
      replaced).
- [x] Rev 2: include/ehem/crypto.h documents raw `r ‖ s` with the
      per-curve sizes, `flags`, the `ECDSA` digest rule and the 1.3.1
      statuses — no "DER" and no "406 … not mapped to NOT_FOUND" text is
      left for `ehem_sign` / `ehem_signature`; the crypto shim's
      `ehem_ecdsa_verify` (test use) takes raw `r ‖ s` and its unit
      vectors are raw (decision D6); examples/sign.c builds (the top-level
      configure on every `./dev ci` leg, both backends, and the MinGW
      cross check — wording corrected by the lead 2026-11-27: no consumer
      gate builds the examples).
      — 2026-11-27 (STEP-M14-050): crypto.h — the selector block (the
      prehashed `EHEM_SIGN_ALG_ECDSA`, 20..64 B, 32 / 48 / 64 with det, the
      device's 400), `EHEM_SIGN_DETERMINISTIC`, `ehem_signature` (raw
      `r ‖ s` 64 / 96 / 132 / 64, `sig_len`), `ehem_sign` (flags, the
      digest, 400 / 403 / 404 / 406 / 409); grep finds no "DER" in them.
      Shim (src/crypto_shim.h, crypto_shim_wolfssl.c via
      `wc_ecc_rs_raw_to_sig` + `wc_SignatureVerify`, crypto_shim_openssl.c
      via `BN_bin2bn` × 2 + `ECDSA_SIG_set0` + `i2d_ECDSA_SIG` + EVP; a
      length other than 2 × the curve size → ARG): tests/unit/test_crypto.c
      `test_ecdsa_verify` (RFC 6979 A.2.5 as raw `r ‖ s`, both point forms;
      its DER form, 63 and 65 B, 64 B on P-384 → ARG; r = 0 and s > n →
      clean invalid) and `test_ecdsa_verify_raw_curves` (P-384 96 B, P-521
      132 B, secp256k1 64 B, a P-256 r with a 0x00 top byte; on each curve
      s = FF.., r = 00 FE.. with s = FF.. and r = s = FF.. → clean invalid,
      on P-521 too, where their DER exceeds wolfCrypt's 139-byte cap) green
      on wolfSSL and OpenSSL; against the pre-change DER shim both fail
      (test_crypto.c:236, :403), and the P-521 out-of-range case fails
      (test_crypto.c:439, EHEM_ERR_PROTOCOL) against the raw shim without
      the cap check. examples/sign.c (`flags` 0) builds in the top-level
      configure (`EHEM_BUILD_EXAMPLES`, ON by default there) on every
      `./dev ci` leg (gcc, clang, wolfSSL and OpenSSL) and passes the MinGW
      `-fsyntax-only` check. No consumer gate compiles the examples:
      tests/consumer builds consumer.c only, check_subdir_consumer.cmake
      (:100-106) refuses an `ehem-example` target, and package-lib.sh
      builds with `EHEM_BUILD_EXAMPLES=OFF`. So the last clause is met as a
      public-API consumer build in the SDK's own configure, not in a
      consumer gate — the clause now says so (lead, 2026-11-27). consumer_interface and subdir_consumer pass on
      every leg.
      *(2026-11-29, STEP-M14-287 — record: MSYS2's wolfSSL 5.9.4 (the
      Windows CI legs) and the release prefix's wolfSSL 5.7.2 are built
      without `HAVE_ECC_KOBLITZ`; the wolfSSL shim now answers a curve the
      build lacks with `EHEM_ERR_UNSUPPORTED` (as for a compressed point
      without `HAVE_COMP_KEY`), and test_ecdsa_verify_raw_curves accepts
      that for secp256k1 only, with a NOTE; the evidence above (Debian's
      wolfSSL 5.6.6 and OpenSSL, which have secp256k1) is unchanged.)*
- [x] Live on the virtual HEM (M4 gate re-proved): `EHEMTEST` SECP256R1,
      SECP384R1, SECP521R1 and SECP256K1 keys created with mode `ExDSA`
      sign with their `SHA*WithECDSA` selector; each signature is exactly
      64 / 96 / 132 / 64 bytes and verifies locally (crypto shim, raw
      `r ‖ s`) against the public key from `ehem_key_get`; an `EHEMTEST`
      ED25519 key signs via `Ed25519` and the 64-byte signature verifies
      locally per RFC 8032; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, test_sign_live alone under
      the lock on the wolfSSL and the OpenSSL build (6/6 each):
      `test_sign_ecdsa_raw_verifies_locally` — SECP256R1 / 384R1 / 521R1 /
      256K1 (mode `ExDSA`, get type `ATT,PKEY,ExDSA,<curve>`) signed 64 /
      96 / 132 / 64 B, each verified locally against the 33 / 49 / 67 / 33-B
      compressed point, a truncated message not;
      `test_sign_ed25519_verifies_locally` — 64 B verified, truncated
      message not; each row key deleted in the test, the rest by the
      tracked cleanup.
- [x] Live: two `EHEM_SIGN_DETERMINISTIC` signatures of one message on the
      P-256 key are byte-identical, two without the flag differ, and all
      four verify locally.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, both builds:
      `test_sign_deterministic_repeats` — the two det signatures equal, the
      two others differ from each other and from det, all four valid
      locally.
- [x] Live: `ECDSA` over SHA-256(msg) (a 32-byte digest) on the P-256 key
      verifies locally as a P-256 / SHA-256 signature of `msg`; a 19-byte
      digest → `EHEM_ERR_ARG`, http_status 400.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, both builds:
      `test_sign_ecdsa_prehash` — the digest from crypto_ref `ref_sha256`;
      64 B, valid locally for `msg`, not for a truncated `msg`; with det it
      equals det `SHA256WithECDSA` over `msg` byte for byte (OAS
      11939-11940); 19 B → `EHEM_ERR_ARG` http 400 `HTTP 400 (rejected
      input)`.
- [x] Live: an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404;
      `Ed25519` on the P-256 key → `EHEM_ERR_ARG`, http_status 400.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, both builds:
      `test_sign_error_statuses` — `Ed25519` on a P-256 key → ARG http 400;
      the key deleted, then signed by its kid → NOT_FOUND http 404 (`HTTP
      404 (not found)`).
- [x] Live scope probe: sign with a broader-scope token (`keymgmt:get`) →
      403 / `EHEM_ERR_SCOPE_DENIED`; get → sign on one
      `keymgmt:use:<kid>` token → 200. (re-prove on fw 1.3.1, virtual HEM)
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, both builds:
      `test_sign_scope_probe` — `keymgmt:get` → SCOPE_DENIED (HTTP 403);
      get → sign on one `keymgmt:use:<kid>` token → OK (64 B).
- [x] Physical validation (STEP-M14-310): the four ECDSA curves and
      Ed25519 sign and verify locally on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): STEP-M14-310, physical PPA rev 2.2, fw 1.3.1 release
      image, static OpenSSL 3.5.9 build (also green on wolfSSL and OpenSSL
      3.0.13): test_sign_live test_sign_ecdsa_raw_verifies_locally.
      SECP256R1/384R1/521R1/256K1 (mode ExDSA) give 64/96/132/64-byte raw
      r||s, each verified locally against the 33/49/67/33-byte compressed
      pubkey, and a shortened message does not verify. The same holds for the
      three NIST-P curves in mode ECDH,ExDSA.
      test_sign_ed25519_verifies_locally: a 64-byte signature verified
      locally, and a truncated message does not verify.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Pre-validation failures (`kid` malformed, empty msg, msg > 2048,
      sig_ctx > 255) → `EHEM_ERR_ARG` with zero transport calls; 403 →
      `EHEM_ERR_SCOPE_DENIED`; 400/406 → `EHEM_ERR_DEVICE` (unit tests). —
      test_sign_arg_guards (11 cases, 0 requests), test_sign_device_errors.
- [x] Live (M4 gate): an `EHEMTEST` SECP256R1 key created with mode
      `ExDSA` signs via `SHA256WithECDSA` and the DER signature verifies
      locally with wolfCrypt against the compressed-x963 pubkey from
      `ehem_key_get`; an `EHEMTEST` ED25519 key signs via `Ed25519` and
      the 64-byte signature verifies locally per RFC 8032; cleanup per
      REQ-TEST-003 (integration test). — test_sign_live GREEN on
      my.ence.do fw v1.2.2-DIAG 2026-07-16: ED25519 64-byte sig verified
      (truncated msg correctly rejected); SECP256R1 71-byte DER sig
      verified against the 33-byte COMPRESSED pubkey; classifier sizes
      cross-checked live (pubkey_len 32/33 match REQ-KEY-006).
- [x] ~~OPEN~~ **RESOLVED** (live probe 2026-07-16, closes §12 risk 3):
      sign with a broader-scope token (`keymgmt:get`) → **403 /
      EHEM_ERR_SCOPE_DENIED** exactly as the firmware exact-strcmp
      predicts (the same token class the get endpoint ACCEPTS — the
      asymmetry is confirmed live); get→sign on ONE `keymgmt:use:<kid>`
      token → 200 (test_sign_live scope probe). Crypto ops cannot share a
      broader scope; one cached token per KID serves get+sign. §12 risk 3
      text updated at the M4 gate.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 2:
      the signature format was "ECDSA → DER-encoded ECDSA-Sig-Value
      (variable length), conversion to fixed r‖s is the consumer's"; "the
      device hashes internally in every variant"; and 406 was deliberately
      not mapped to `EHEM_ERR_NOT_FOUND` because `CRYPTO_Sign` returned it
      for kid-not-found, wrong key type and crypto failure alike
      (api_crypto.c:456-467 and crypto.c:45-52 of fw v1.2.2).
