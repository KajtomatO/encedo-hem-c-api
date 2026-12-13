---
id: REQ-OPS-003
title: Binding for /api/crypto/exdsa/verify — ECDSA and EdDSA signature verification by KID
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 3: 2026-11-27 (STEP-M14-050 done): needs-reverify → implemented — its steps 040 and 050 are done (ce25fd8 adds the raw r||s input and the ECDSA live legs; a DER signature → the device's 400 → EHEM_ERR_ARG); the physical criterion is carried by STEP-M14-310. Rev 2: 2026-11-26 (M14): MEANING CHANGE — the result is read from the reply's `verified` field (true → EHEM_OK, false → EHEM_ERR_VERIFY_FAILED, any other reply → EHEM_ERR_PROTOCOL: fail closed) instead of "empty-body 200 = valid, 406 = invalid"; ECDSA input is raw r‖s of exactly 2 × the curve size (decision D6); the alg vocabulary gains the prehashed `ECDSA`; device statuses per REQ-API-013 (400 → EHEM_ERR_ARG, 404 → EHEM_ERR_NOT_FOUND, 409 → EHEM_ERR_STATE; no 406 on this endpoint); the 1.2.2 criteria move to History; verified → needs-reverify until STEP-M14-040 (verified field) and STEP-M14-050 (raw r‖s) are done
source: ARCHITECTURE.md §6, §11 (M6); encedo-hem-api-doc crypto/exdsa-verify.md; encedo_firmware api_crypto.c api_post_crypto_exdsa_verify + crypto.c CRYPTO_SignVerify (fw v1.2.2); HEM-SDK-7 (verify), HEM-OP-1 (single-part); approved 2026-07-17; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (EHEM_ERR_VERIFY_FAILED for a verification that ran and said "not valid"; the device status mapping of REQ-API-013), D6 (raw r‖s everywhere) and D14 (EHEM_SIGN_ALG_ECDSA, shared with sign) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 2 (verify calls read `verified`); OAS 1.3.1 339 (verify endpoints answer 200 with `"verified": false`), 434-436 (status clean-up; raw r‖s), 5864-5986 (`POST /api/crypto/exdsa/verify`: always 200 for a valid request 5870-5874, access 5876-5883, field check order 5905-5907, statuses 5930-5967, 500 not produced by the verification 5979-5982), 11955-12021 (`CryptoExdsaVerifyRequest` — the key may be an imported public key 11966-11969, `ECDSA` digest 11975-11976, `sign` ≤ 148 B and ECDSA exactly 2 × the curve size 11977-11985 — and `CryptoExdsaVerifyReply` 12013-12021) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:170 (`verify_reply`, "the SDK must check the field"), :879 (`api_post_crypto_exdsa_verify`; the verified / status split at :1048-1058) and :40-59 (`crypto_err_status`), Firmware/src/crypto.c:1988 (`CRYPTO_SignVerify`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items exdsa-verify-result, ecdsa-raw-rs, sign-det-prehash, crypto-status-reform; design question 1; SDK src/proto_crypto.c:312-330 returns EHEM_OK for any 200 body — fail-open on 1.3.1); baseline run 2026-11-26 on the virtual HEM (test_verify_live: a one-bit-flipped Ed25519 signature, a truncated message and a tampered P-256 raw signature all come back 200 `{"verified":false}` and the SDK reports EHEM_OK — root cause 1)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-001", "REQ-API-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/exdsa/verify — ECDSA and EdDSA signature verification by KID

The SDK SHALL provide `ehem_verify(ctx, kid, alg, msg, msg_len, sig_ctx,
sig_ctx_len, sig, sig_len)` over `POST /api/crypto/exdsa/verify`, sending
`{kid, msg(base64), sign(base64), alg[, ctx(base64)]}` and returning
`EHEM_OK` exactly when the 200 reply carries `"verified": true`,
`EHEM_ERR_VERIFY_FAILED` when it carries `"verified": false`, and
`EHEM_ERR_PROTOCOL` for any other 200 reply.

- **Public surface:** the 1.x signature is kept; what changes is the
  meaning of the return value — `EHEM_OK` = the device checked the
  signature and found it valid, `EHEM_ERR_VERIFY_FAILED` (appended by
  REQ-API-003) = it checked it and found it not valid. The binding still
  has no boolean output: a caller that tests only `rc == EHEM_OK` can never
  take a negative result for a positive one (study design question 1).
- **Fail closed:** a missing `verified`, a value that is not a JSON boolean
  (`"true"`, `1`, `null`), an empty 200 body or a body that is not JSON is
  `EHEM_ERR_PROTOCOL`; no reply other than `"verified": true` yields
  `EHEM_OK`. The 1.x "tolerate a body anyway" path and the empty-body 200
  detour (src/proto_crypto.c:312-330) are removed. For `false` the error
  record carries http_status 200 and the detail "signature not valid".
- **Scope, alg vocabulary, `sig_ctx`:** those of REQ-OPS-001 — exact
  `keymgmt:use:<kid>` (role `M` refused, one cached per-KID token serves
  get / sign / verify), the nine `alg` literals passed verbatim including
  the prehashed `ECDSA` (`msg` is then the 20..64-byte digest; the device
  checks the length, OAS 11975-11976), `ctx` ≤ 255 bytes decoded, omitted
  when NULL. The key is a key pair or an imported public key carrying
  `ExDSA` (OAS 11966-11969).
- **Signature input** (decision D6): ECDSA `sig` is raw `r ‖ s`, exactly
  2 × the curve size — 64 (P-256, secp256k1), 96 (P-384), 132 (P-521) —
  as `ehem_sign` returns it; another length, DER included, is the device's
  400 (OAS 11982-11985). The SDK does not know the curve of `kid` and does
  not pre-check that length. EdDSA: Ed25519 64, Ed448 114 bytes; a wrong
  EdDSA length is a `"verified": false`, i.e. `EHEM_ERR_VERIFY_FAILED`
  (OAS 11984-11985).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; unchanged from 1.x):
  NULL `ctx` / `kid` / `alg` / `msg` / `sig`; `kid` not 32 hex characters;
  an empty `alg`; `msg_len` outside 1..2048; `sig_len` outside
  1..`EHEM_VERIFY_SIG_MAX` (148, the device cap, OAS 11982); `sig_ctx_len`
  > 255 or a NULL `sig_ctx` with a nonzero length. An `http://` context is
  refused by REQ-NET-007.
- **Device statuses** (REQ-API-013; OAS 5943-5967): 400 — before the key
  lookup a malformed field, after it a key without a public part or without
  `ExDSA`, an `alg` that does not fit the curve, a bad `ECDSA` digest
  length, an ECDSA `sign` that is not 2 × the curve size, `Ed25519ctx`
  without `ctx` → `EHEM_ERR_ARG` with http_status 400; 403 →
  `EHEM_ERR_SCOPE_DENIED`; 404 (kid not found, repository read error) →
  `EHEM_ERR_NOT_FOUND`; 409 (self-test failure, not initialised, busy,
  repository not ready) → `EHEM_ERR_STATE`. The endpoint has no 406 on
  1.3.1: every library error inside the verification is a
  `"verified": false` (OAS 12020-12021).

**Rationale:** M6 milestone core (ARCHITECTURE §11): device-side verify
completes the ExDSA pair from M4. Mirror of the sign binding — doc
(exdsa-verify.md) and firmware agree on shape and scope; no conflicts
found for this endpoint.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.3.1 answers
every valid verify request with 200 and puts the outcome in a boolean
`verified` (OAS 339, 5870-5874, 12013-12021; `verify_reply`,
api_crypto.c:170, whose comment reads "the SDK must check the field"). The
1.x binding took any 200 as "valid", so on 1.3.1 it reports a forged or
tampered signature as `EHEM_OK` — seen live in the baseline run on the
virtual HEM for a flipped Ed25519 bit, a truncated message and a tampered
P-256 signature (root cause 1). Reading the field and failing closed on
anything else turns that fail-open into the intended contract; the user
chose a dedicated, appended `EHEM_ERR_VERIFY_FAILED` over a boolean
out-parameter or `EHEM_ERR_DEVICE` (D2, study design question 1) because a
negative verification is neither an error of the device nor something a
caller testing only `rc` may miss, and because a PKCS#11 consumer maps it
to `CKR_SIGNATURE_INVALID` separately from errors. ECDSA signatures are now
raw `r ‖ s` on both sign and verify (OAS 436; D6, REQ-OPS-001), and the
status clean-up of 1.3.1 (OAS 434-435) replaces the 1.x rule that one 406
stood for "invalid signature", "wrong key type" and "kid not found": these
are now `verified:false`, 400 and 404 respectively, mapped by REQ-API-013
without a binding remap. The 1.2.2 criteria stay below (fw 1.2.2,
history).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-040): the body carries exactly
      `{kid, msg(b64), sign(b64), alg}` plus `ctx(b64)` only when given
      (byte-exact); `{"verified":true}` → `EHEM_OK`; `{"verified":false}` →
      `EHEM_ERR_VERIFY_FAILED` with http_status 200 and the detail
      "signature not valid".
      — 2026-11-27 (STEP-M14-040): tests/unit/test_verify.c
      `test_verify_body_and_ok` (body byte-exact without `ctx`,
      `{"verified":true}` → OK, http_status 0),
      `test_verify_with_sig_ctx_verified_true` (with `ctx`, an extra member
      ignored), `test_verify_false_is_verify_failed` (VERIFY_FAILED, 200,
      message exactly `/api/crypto/exdsa/verify: signature not valid`).
- [x] Unit: `{}`, `{"verified":"true"}`, `{"verified":1}`,
      `{"verified":null}`, an empty 200 body and a non-JSON 200 body →
      `EHEM_ERR_PROTOCOL`; none of them returns `EHEM_OK` (the 1.x
      `test_verify_with_sig_ctx_and_body_200` acceptance of `{"ok":1}` is
      replaced).
      — 2026-11-27 (STEP-M14-040): `test_verify_no_boolean_is_protocol`
      — those six plus `{"ok":1}`, `[true]` / `{}` values, `"Verified"`,
      `true` and an array body, each → PROTOCOL with the whole message
      asserted; linked against the pre-change binding the same cases
      return `EHEM_OK` (`reply {"verified":false}: rc=EHEM_OK`). Strict
      body (review fix): `test_verify_one_json_document` — trailing data,
      a second document and a trailing comma → PROTOCOL / 0 "malformed
      JSON response"; a duplicated `verified` (true/false, false/true,
      true/true) → PROTOCOL / 200 "response has more than one
      'verified'"; trailing JSON whitespace still OK / VERIFY_FAILED;
      with the earlier request_json-based helper these returned
      `EHEM_OK`.
- [x] Unit: device 400 → `EHEM_ERR_ARG` (http_status 400), 403 →
      `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, 409 →
      `EHEM_ERR_STATE`; the pre-validation list above → `EHEM_ERR_ARG` with
      zero transport calls.
      — 2026-11-27 (STEP-M14-040): `test_verify_device_errors` (400 / 403
      / 404 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / STATE / DEVICE,
      each status in http_status; the "406 = invalid" case dropped),
      `test_verify_arg_guards` (13 guards, 0 requests).
- [x] After `ehem_sign` of the same kid, `ehem_verify` performs no second
      token acquisition (shared per-KID cache entry — unit test asserting
      request counts).
      — 2026-11-27 (STEP-M14-040): `test_verify_shares_sign_token` (the
      verify reply now `{"verified":true}`; 4 requests, one token).
- [x] Rev 2: include/ehem/crypto.h documents the `verified` contract, raw
      `r ‖ s` input with the per-curve sizes, `ECDSA` prehash and the
      1.3.1 statuses — no "empty-body 200", "406" or "DER" text is left for
      `ehem_verify`; the `EHEM_VERIFY_SIG_MAX` comment names the device cap
      instead of "DER-encoded P-521"; docs/API-GUIDE.md "Migrating from
      1.x" records the new return-value meaning.
      *(2026-11-27, STEP-M14-040 — partly: the `verified` contract and the
      1.3.1 statuses are in the `ehem_verify` doc, no "empty-body 200" or
      "406" text is left in it, and the "Migrating from 1.x" verify row is
      written; the raw `r ‖ s` input with the per-curve sizes, the `ECDSA`
      prehash, the remaining "DER" text and the `EHEM_VERIFY_SIG_MAX`
      comment are STEP-M14-050's.)*
      — 2026-11-27 (STEP-M14-050), the rest: the `ehem_verify` doc names
      the raw `r ‖ s` input of exactly 2 × the curve size (64 / 96 / 132 /
      64 B; any other length the device's 400, no client pre-check), the
      prehashed `EHEM_SIGN_ALG_ECDSA` (`msg` = the 20..64-byte digest; a
      prehash signature verifies with the digest and with the matching
      `SHA*WithECDSA` over the message) and the bad-length 400s; grep finds
      no "DER", "406" or "empty-body" in it; `EHEM_VERIFY_SIG_MAX` reads
      "the device's cap of 148 bytes … ECDSA raw r ‖ s 64 / 96 / 132,
      Ed25519 64, Ed448 114"; the API-GUIDE migration row "ECDSA signature
      format (`ehem_sign()` output, `ehem_verify()` input)" records the
      input change.
- [x] Live on the virtual HEM: an `EHEMTEST` ED25519 key signs via
      `ehem_sign` and `ehem_verify` of that signature → `EHEM_OK`; the same
      signature with one flipped bit, and separately a truncated `msg`, →
      `EHEM_ERR_VERIFY_FAILED` with http_status 200; a 63-byte Ed25519
      signature → `EHEM_ERR_VERIFY_FAILED`; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-040), `v1.3.1-sim`: test_verify_live
      `test_sign_then_device_verify` — own signature `EHEM_OK` (http 0),
      one flipped bit / truncated message / 63-byte signature each
      `EHEM_ERR_VERIFY_FAILED` http 200 "signature not valid", the intact
      signature `EHEM_OK` again; the key deleted in the test, the rest by
      the tracked cleanup.
- [x] Live: an `EHEMTEST` SECP256R1 key with mode `ExDSA`: a
      `SHA256WithECDSA` signature (64 bytes raw) verifies → `EHEM_OK`; one
      flipped bit → `EHEM_ERR_VERIFY_FAILED`; the signature cut to 63 bytes
      and a 72-byte value (DER length) → `EHEM_ERR_ARG`, http_status 400.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`: test_verify_live
      `test_ecdsa_p256_device_verify` (alone under the lock, wolfSSL and
      OpenSSL builds, 2/2 each) — 64-B own signature `EHEM_OK` (http 0);
      one flipped bit `EHEM_ERR_VERIFY_FAILED` http 200 "signature not
      valid"; cut to 63 B, the DER encoding of the same signature (71 B on
      the wolfSSL run, 72 B on the OpenSSL run: the length follows each
      random signature) and a 72-B value each `EHEM_ERR_ARG` http 400
      `HTTP 400 (rejected input)`; cleanup tracked.
- [x] Live (prehash): the P-256 key signs with `ECDSA` over SHA-256(msg);
      `ehem_verify` with `ECDSA` and the digest → `EHEM_OK`, and the same
      signature verified with `SHA256WithECDSA` over `msg` → `EHEM_OK`.
      — 2026-11-27 (STEP-M14-050), `v1.3.1-sim`, same runs: the `ECDSA`
      signature (64 B) over the precomputed SHA-256(msg) → `EHEM_OK` with
      `ECDSA` + the digest and with `SHA256WithECDSA` + `msg`; the
      `SHA256WithECDSA` signature → `EHEM_OK` with `ECDSA` + the digest
      too.
- [x] Live: an unknown kid → `EHEM_ERR_NOT_FOUND`, http_status 404.
      — 2026-11-27 (STEP-M14-040), `v1.3.1-sim`: test_verify_live — the
      Ed25519 key deleted, then its signature verified by the same kid →
      `EHEM_ERR_NOT_FOUND` http 404 (`/api/crypto/exdsa/verify: HTTP 404
      (not found)`).
- [x] Physical validation (STEP-M14-310): the Ed25519 and P-256 verify
      round trips and the flipped-bit `EHEM_ERR_VERIFY_FAILED` repeat on the
      physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_verify_live (#72). Ed25519 own
      signature: EHEM_OK, http 0. One flipped bit: EHEM_ERR_VERIFY_FAILED,
      http 200 ('signature not valid'); the truncated message and the 63-byte
      signature also give VERIFY_FAILED. P-256 own signature: EHEM_OK. P-256
      one flipped bit: EHEM_ERR_VERIFY_FAILED, http 200. P-256 prehash and
      full-message verifies also give EHEM_OK.

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(ticked when moved here: the rev-1
`verified` status rests on STEP-M6-010 — tests/unit/test_verify.c, 5
cases; tests/integration/test_verify_live.c, live green 2026-07-17)*
- [x] Against the fake transport: body carries exactly
      `{kid, msg(b64), sign(b64), alg}` plus `ctx(b64)` only when given;
      empty-body 200 → `EHEM_OK`; 406 → `EHEM_ERR_DEVICE`; 403 →
      `EHEM_ERR_SCOPE_DENIED`; pre-validation failures → `EHEM_ERR_ARG`
      with zero transport calls (unit tests asserting body bytes).
- [x] Live: an `EHEMTEST` ExDSA key signs via `ehem_sign` and the device
      verifies the signature via `ehem_verify` (`EHEM_OK`); the same
      signature with one flipped bit (and separately a truncated msg) →
      `EHEM_ERR_DEVICE` with http_status 406; cleanup per REQ-TEST-003.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 2:
      "returning `EHEM_OK` exactly when the device reports the signature
      valid (empty-body 200)"; device 406 covered invalid signature, wrong
      key type for `alg` and kid not found indistinguishably
      (`CRYPTO_SignVerify` nonzero → 406, api_crypto.c:562-717 of fw
      v1.2.2) → `EHEM_ERR_DEVICE`, 400 → `EHEM_ERR_DEVICE`; ECDSA
      signatures were DER (the decoded-signature cap 2·66+16 fitted the
      DER-encoded P-521 maximum, api_crypto.c:648 of fw v1.2.2).
