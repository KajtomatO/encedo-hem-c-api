---
id: STEP-M14-050
title: "ECDSA raw r||s everywhere (sign output, verify input, classifier sig_len, test shim) + ehem_sign flags with EHEM_SIGN_DETERMINISTIC + the prehashed EHEM_SIGN_ALG_ECDSA"
milestone: M14
implements: ["REQ-OPS-001", "REQ-OPS-003", "REQ-KEY-006", "REQ-TEST-004"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-040"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** ECDSA signatures are raw `r || s` in every SDK contract —
`ehem_sign()` returns 64 / 96 / 132 / 64 bytes for P-256 / P-384 / P-521 /
secp256k1, `ehem_key_type_info.sig_len` states that exact length (`sig_der`
removed), `ehem_verify()` documents raw input, and the test shim verifies raw
`r || s` (D6). `ehem_sign()` gains `unsigned flags` with
`EHEM_SIGN_DETERMINISTIC` (`det: true`, RFC 6979) and the prehashed alg
`EHEM_SIGN_ALG_ECDSA` (D14). On the virtual HEM every ECDSA curve's
signature verifies locally, and deterministic signatures repeat byte for
byte (baseline root cause 3).

**Notes:**

*Device facts* — exdsa/sign returns raw `r || s`, each half zero-padded to
the curve size, not DER (OAS 436, 5741-5745, 11949-11953); exdsa/verify
needs exactly 2 × the curve size, any other length (DER included) → 400 (OAS
5950, 11981-11985); EdDSA unchanged (64 / 114 B). `det` boolean: RFC 6979
nonce, ignored for EdDSA, a non-boolean → 400 (OAS 11936-11941, example
5793-5799); alg `ECDSA` = prehashed, `msg` is the digest, 20..64 B (exactly
32 / 48 / 64 B with det), all four ECDSA curves (OAS 5742-5745, 11907-11927,
5822-5823).

*Public API* — `include/ehem/crypto.h`:
`EHEM_API ehem_rc ehem_sign(ehem_ctx *ctx, const char *kid, const char *alg,
const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx, size_t
sig_ctx_len, unsigned flags, ehem_signature **out);`
`#define EHEM_SIGN_DETERMINISTIC (1u << 0)` — sends `"det": true`; with the
flag clear `det` is omitted and the body stays byte-identical to today's;
unknown bits → ARG before any I/O. `#define EHEM_SIGN_ALG_ECDSA "ECDSA"` —
passed verbatim like every sign alg; the digest length is the device's rule
(400 → ARG, no client check, D14). `ehem_verify()` keeps its signature
(prehash verification goes through the verbatim alg). `include/ehem/keymgmt.h`
`ehem_key_type_info` (:469-488): `int sig_der` removed, `size_t sig_max_len`
renamed `size_t sig_len` = the exact signature length of a signing family
(0 = cannot sign).

*Code* — `src/keytype.c` (:10-38, :137-138) FAMILIES: SECP256R1 64,
SECP384R1 96, SECP521R1 132, SECP256K1 64 (were the DER maxima 72 / 104 /
141 / 72); Ed25519 64, Ed448 114 and ML-DSA unchanged; comments to raw.
`src/proto_crypto.c` ehem_sign: the flags check and the `det` member
(`ehem_json_add_bool`); the DER comments (:11-12) go. Headers: crypto.h
:46-53 (ECDSA → DER, "per-curve maximum is sig_max_len"), :67-69 ("the
device always hashes" → ECDSA = prehash), :96-98 (`EHEM_VERIFY_SIG_MAX` 148
stays — the device's limit, OAS 11981-11982 — with a new comment), :105-106,
and the ehem_sign error paragraph (400 → ARG, 404 → NOT_FOUND, 406 =
signing failure, 409 → STATE — OAS 5816-5842); keymgmt.h :459, :474-477. The
"conversion to fixed r||s for PKCS#11 is the consumer's" notes go: the raw
form is the CKM_ECDSA format. `implements:` tags: REQ-OPS-001 at ehem_sign,
REQ-OPS-003 at ehem_verify (input format), REQ-KEY-006 in keytype.c.

*Test shim (internal, D6)* — `src/crypto_shim.h:150-187` `ehem_ecdsa_verify`
takes raw `r || s` (parameter `sig_der` → `sig`); `crypto_shim_wolfssl.c:286-`
converts with `wc_ecc_rs_raw_to_sig` and keeps `wc_SignatureVerify`;
`crypto_shim_openssl.c:337-` replaces `is_der_ecdsa_sig` with `BN_bin2bn` ×
2 + `ECDSA_SIG_set0` + `i2d_ECDSA_SIG` before the EVP verify; a length other
than 2 × the curve size → `EHEM_ERR_ARG`. The shim still hashes `msg` with
the curve's paired digest, so a P-256 `ECDSA` (prehash) signature over
SHA-256(m) verifies as a SHA-256 ECDSA signature of m.

*Unit tests* — `tests/unit/test_keytype.c` (:21-28 helper, :74-75, :93,
:107, :113: `sig_len` 64 / 96 / 132 / 64, no `sig_der`; `verifies:
REQ-KEY-006`); `tests/unit/test_crypto.c` `test_ecdsa_verify` (:188-275 DER
vectors → raw, both backends; a DER input → ARG); `tests/unit/test_sign.c`
`test_sign_body_and_decode` / `test_sign_with_sig_ctx` keep their exact
bodies with flags 0, a new det:true body, bit `(1u << 1)` → ARG with zero
requests, `ECDSA` passed verbatim (`verifies: REQ-OPS-001`);
`tests/unit/test_verify.c` doc-level only.

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_sign_live.c` `test_sign_ecdsa_p256_verifies_locally`
(:165-, today `sig[0] == 0x30` at :187 and `sig_len <= sig_max_len` at :189)
→ `sig_len == info.sig_len == 64` and a local raw verify; add P-384 (96),
P-521 (132) and secp256k1 (64), each created with mode `ExDSA` (no mode =
no usage flag on 1.3.1, OAS 4743-4745; REQ-OPS-001), and the three NIST
curves once more with mode `ECDH,ExDSA` (REQ-KEY-006's live criterion),
each signature length equal to the classifier's `sig_len` for the key's get
`type`; an ED25519 key's 64-byte `Ed25519`
signature verifies locally; det twice → identical bytes, non-det twice →
different, all four verify locally; alg `ECDSA` with SHA-256(msg) → verifies
locally as a P-256 / SHA-256 signature of msg, a 19-byte digest → ARG / 400;
an unknown kid → NOT_FOUND / 404; `Ed25519` on the P-256 key → ARG / 400;
`test_sign_scope_probe` unchanged (keymgmt:get → 403, get → sign on one
`keymgmt:use:<kid>` token → 200). `tests/integration/test_verify_live.c`
(REQ-OPS-003's ECDSA legs): a P-256 `SHA256WithECDSA` sign → verify round
trip OK, one flipped bit → VERIFY_FAILED, the signature cut to 63 bytes and
a 72-byte (DER-length) value → ARG with `http_status` 400; prehash — the
`ECDSA` signature over SHA-256(msg) verifies via `ehem_verify` with `ECDSA`
and the digest, and with `SHA256WithECDSA` over msg, both OK.
`tests/disruptive/test_keygen_matrix_live.c:41, :282-305`: the sign leg →
raw length == `sig_len` + local raw verify (compiled here; the matrix runs
with its 24 types in STEP-M14-100, which completes REQ-TEST-004).

*examples* — `examples/sign.c` calls `ehem_sign(…, 0, &sig)`; its :19 text
("a NIST key without the ExDSA mode is its 406") → 400 → ARG (OAS 5822). The
examples build in the default configure and the consumer gate.

*Docs* — API-GUIDE entries for `EHEM_SIGN_DETERMINISTIC` and
`EHEM_SIGN_ALG_ECDSA` (docs_coverage); the crypto module row "ECDSA (DER)"
(:308) → raw `r || s`; the Getting-started `ehem_sign` / `ehem_verify`
example (:71-78: wrong argument order and a non-existent `sig->len` today)
rewritten to the real 2.0 signatures. "Migrating from 1.x": ehem_sign gains
`flags`; ECDSA output raw `r || s` (was DER); `sig_der` removed,
`sig_max_len` → `sig_len`. Cross-repo: encedo-hem-tool `sign` / `keys pub`
and encedo-pkcs11 (CKM_ECDSA now raw from the device) — their pin bumps.

*Difference log* — the raw sizes per curve, det repeatability and the
prehash path as the virtual HEM shows them.

*Size:* M.

**Definition of done**
- [ ] `ehem_sign(…, flags, out)` with `EHEM_SIGN_DETERMINISTIC` and
      `EHEM_SIGN_ALG_ECDSA`; flags 0 bodies byte-identical; unknown bit →
      ARG with zero requests (`verifies: REQ-OPS-001`).
- [ ] `ehem_key_type_info.sig_len` exact (64 / 96 / 132 / 64; Ed25519 64,
      Ed448 114); `sig_der` removed (`verifies: REQ-KEY-006`).
- [ ] The shim verifies raw `r || s` on both backends; DER input → ARG
      (`test_crypto.c`).
- [ ] `examples/sign.c` builds and the consumer gates pass with the new
      call.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the two new
      macros; export_symbols unchanged names); MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/keytype.c`,
      `src/proto_crypto.c`, `src/crypto_shim_wolfssl.c` and
      `src/crypto_shim_openssl.c`.
- [ ] `./dev test it --virtual`: `test_sign_live` (four ECDSA curves raw +
      local verify, Ed25519, det repeatability, prehash, the 404 / 400 legs)
      and `test_verify_live` (P-256 round trip, flipped bit → VERIFY_FAILED,
      63 / 72 B → ARG / 400, prehash both ways) green; no integration test
      green before this step fails after it.
- [ ] Headers, API-GUIDE entries and the "Migrating from 1.x" rows written.
- [ ] REQ-OPS-001 / OPS-003 / KEY-006 criteria this step meets ticked with
      evidence (REQ-TEST-004's matrix run is STEP-M14-100's);
      difference-log rows added; TRACE regenerated.
