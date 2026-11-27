---
id: STEP-M14-050
title: "ECDSA raw r||s everywhere (sign output, verify input, classifier sig_len, test shim) + ehem_sign flags with EHEM_SIGN_DETERMINISTIC + the prehashed EHEM_SIGN_ALG_ECDSA"
milestone: M14
implements: ["REQ-OPS-001", "REQ-OPS-003", "REQ-KEY-006", "REQ-TEST-004"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-040"]
evidence:
  commits: ["09c061e", "ce25fd8"]   # start; the implementation (ECDSA raw r||s, sig_len, the raw-verifying shim, ehem_sign flags + the prehashed ECDSA selector; cherry-picked from m14/050); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), sign (`verifies: REQ-OPS-001`, REQ-API-013): tests/unit/test_sign.c 9/9 — test_sign_body_and_decode and test_sign_with_sig_ctx keep their byte-exact 1.x bodies with flags 0; new test_sign_deterministic_body (SHA256WithECDSA + EHEM_SIGN_DETERMINISTIC → body exactly {kid, msg, alg, det: true}; the same call with flags 0 → no `det` member at all; Ed25519ctx + ctx + the flag → {kid, msg, alg, ctx, det}); new test_sign_unknown_flags_arg (1u<<1, DETERMINISTIC|1u<<1, 1u<<31, ~0u → ARG, http_status 0, message `crypto/sign: unknown flags bit (only EHEM_SIGN_DETERMINISTIC is defined)`, 0 transport calls — no login either); new test_sign_ecdsa_prehash_verbatim (alg ECDSA + a 32-byte digest + det → byte-exact body with alg ECDSA, a 64-byte raw reply returned as is; a 19-byte digest and SHA1WithECDSA sent verbatim — no client check); test_sign_arg_guards (11 guards, 0 requests); test_sign_device_errors (400 with and without payload → ARG / 400, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE). Callers moved to the 9-argument call: test_verify.c test_verify_shares_sign_token, test_hmac.c test_hmac_after_sign_no_second_token, test_status_map.c test_http_context_tls_only_paths (all green)."
    - "2026-11-27, unit, classifier (`verifies: REQ-KEY-006`): tests/unit/test_keytype.c 5/5 — test_bare_names (25 names; sig_len SECP256R1/384R1/521R1/256K1 64/96/132/64, ED25519 64, ED448 114, MLDSA44/65/87 2420/3309/4627, 0 for CURVE*, AES*, SHA2-*/SHA3-*, MLKEM*, CERT, DER_PKEY; pubkey_len unchanged), test_live_flag_sets (ATT,PKEY,ECDH,ExDSA,SECP256R1 → sig_len 64), test_tolerant_parsing, new test_struct_layout (sig_len directly after pubkey_len and the last member: sizeof == offsetof(sig_len) + sizeof(size_t); a 0xA5-filled struct fully rewritten by a parse), test_family_str."
    - "2026-11-27, unit, crypto shim raw r||s on BOTH backends (`verifies: REQ-OPS-001`): tests/unit/test_crypto.c 9/9 on wolfSSL 5.6.6 and on OpenSSL 3.0.13 — test_ecdsa_verify (RFC 6979 A.2.5 P-256 as raw r||s through the compressed and the uncompressed point; tampered s, tampered r and a wrong message → valid 0; the DER encoding of the same (r, s), 63 and 65 bytes, and 64 bytes on P-384 → ARG with valid_out untouched; r = 0 and s = 2^256-1 → EHEM_OK valid 0 on both backends; off-curve point; argument guards incl. a NULL sig); new test_ecdsa_verify_raw_curves (P-384 96 B, P-521 132 B — halves carry the zero-padded top byte —, secp256k1 64 B and a P-256 signature whose r starts 0x00; generated off-device with Python cryptography from fixed seeds, scratchpad step-m14-050/gen/vectors.py, cross-checked against the embedded hex; each verifies via the uncompressed and the derived compressed point, a flipped last byte → valid 0, one byte less / more → ARG; after review, on every curve s = FF.., r = 00 FE 11.. with s = FF.. and r = s = FF.. → EHEM_OK valid 0 — on P-521 the three encode to 140 / 140 / 141 bytes of DER (the vector's r starts 00 FE), above wolfCrypt's wc_ecc_sig_size cap of 139, which wc_SignatureVerify refused with BAD_FUNC_ARG, so the wolfSSL shim now reports a DER above that cap as a clean invalid). Mutation: the new test_crypto.c against the pre-change DER shim (git HEAD crypto_shim_wolfssl.c / crypto_shim_openssl.c, scratch tree step-m14-050/mut) fails test_ecdsa_verify (test_crypto.c:236, 0 != 1) and test_ecdsa_verify_raw_curves (:403); against the raw wolfSSL shim without the cap check (step-m14-050/fix/mut) it fails test_ecdsa_verify_raw_curves on P-521 (test_crypto.c:439, 0xa != 0: EHEM_ERR_PROTOCOL; fix/mut/oldshim.log)."
    - "2026-11-27, verification matrix on the final tree — first run before review (scratchpad step-m14-050/final/), re-run after the review fixes (last run ended 09:41:55Z, after the final test_crypto.c comment edit) with the same results (step-m14-050/fix/ci.log, ci_openssl.log, asan.log, mingw.log, matrix.rc ci=0 ci_openssl=0 asan=0; MinGW failures=0 for the same file list): `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40; export_symbols (names unchanged — tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (EHEM_SIGN_DETERMINISTIC and EHEM_SIGN_ALG_ECDSA indexed), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines in any log; examples/sign.c (ehem-example-sign) compiled on every leg (in the top-level configure; no consumer gate compiles examples). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0, final/mingw.log) for src/keytype.c, src/proto_crypto.c, src/crypto_shim_wolfssl.c, src/crypto_shim_openssl.c, examples/sign.c, include/ehem/crypto.h and keymgmt.h alone, tests/unit/test_sign.c, test_keytype.c, test_crypto.c, test_verify.c, test_hmac.c, test_status_map.c, tests/integration/test_sign_live.c, test_verify_live.c and tests/disruptive/test_keygen_matrix_live.c (wolfSSL / OpenSSL headers of the host, the step010 cmocka.h)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`), each binary alone under the hem.lock (scratchpad step-m14-050/live/): test_sign_live 6/6 on the wolfSSL build 07:55:13-07:56:29Z (sign_wolfssl.log) and the OpenSSL build 07:57Z (sign_openssl.log) — test_sign_ecdsa_raw_verifies_locally: SECP256R1/384R1/521R1/256K1 created with mode ExDSA (get type ATT,PKEY,ExDSA,<curve>) and SECP256R1/384R1/521R1 with ECDH,ExDSA (ATT,PKEY,ECDH,ExDSA,<curve>) signed 64/96/132/64 and 64/96/132 B, each == the classifier sig_len of the get type, each verified locally against the 33/49/67/33-B compressed point, a truncated message not; test_sign_ed25519_verifies_locally 64 B == sig_len, verified; test_sign_deterministic_repeats det × 2 identical, non-det × 2 different, all four valid; test_sign_ecdsa_prehash ECDSA over ref_sha256(msg) 64 B valid locally for msg (not for a truncated msg), det prehash == det SHA256WithECDSA byte for byte, a 19-byte digest → ARG http 400; test_sign_error_statuses Ed25519 on a P-256 key → ARG http 400, a deleted kid → NOT_FOUND http 404; test_sign_scope_probe keymgmt:get → SCOPE_DENIED (403), get → sign on one keymgmt:use token OK. test_verify_live 2/2 on wolfSSL 07:56:35-07:56:52Z (verify_wolfssl.log) and OpenSSL 07:58Z (verify_openssl.log) — the Ed25519 legs as in STEP-M14-040; new test_ecdsa_p256_device_verify: 64-B SHA256WithECDSA own signature OK (http 0), one flipped bit VERIFY_FAILED http 200, cut to 63 B / its DER encoding (71 B on the wolfSSL run, 72 B on the OpenSSL run — the length follows each random signature) / a 72-B value each ARG http 400, prehash ECDSA + digest OK, the prehash signature with SHA256WithECDSA + msg OK, the full-message signature with ECDSA + digest OK."
    - "2026-11-27, keygen matrix (`verifies: REQ-TEST-004`, sign leg; label disruptive — run on the virtual HEM only, as the lead's note allows): test_keygen_matrix_live alone, `EHEM_ALLOW_DISRUPTIVE=1`, under the hem.lock, wolfSSL build, 07:58:37-08:00:06Z, 89 s (live/matrix_wolfssl.log): all 23 rows of the current (1.2.2) table green; SECP256R1/384R1/521R1/256K1 (ECDH,ExDSA) 64/96/132/64 B, ED25519 64 B, ED448 114 B — each == info.sig_len and verified locally, no UNSUPPORTED; the 23 list and get type strings all flag-set form and equal pairwise. No other disruptive binary was run; no wipe / init."
    - "2026-11-27, full integration run: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the hem.lock (gcc / wolfSSL, 372 s, 08:00:26-08:06:38Z; live/it_full.log, host redacted): 14 pass / 7 fail — test_sign_live passes for the first time on 1.3.x, test_verify_live passes with its ECDSA legs; every binary green in the STEP-M14-060 run is green; the seven failing binaries fail at exactly the STEP-M14-060 run's file:line set (keymgmt_get :116, update_import :151/164/193/268, wrap :129/153/246, ext_pair :157, ext_login :270, logger :52, ecdh :124/161/195 — compared with `comm` against step-m14-060/live/it_gcc.log; the only difference is test_sign_live :187, gone). Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-050 …)' and five rows. The live binaries were built from the final sources except two later comment-only edits in include/ehem/crypto.h and one extra unit assertion (re-verified by the final matrix above). After review (the wolfSSL shim's P-521 cap check, a third comment edit in crypto.h, the P-521 unit cases), each binary was run again alone under the hem.lock on the gcc / wolfSSL build of the final tree: test_sign_live 6/6, 09:36:47-09:38:25Z (step-m14-050/fix/sign_wolfssl.log), and test_verify_live 2/2, 09:38:34-09:38:57Z (fix/verify_wolfssl.log; DER of that run's signature 72 B → ARG http 400). The OpenSSL shim is unchanged. The keygen matrix and the full run were not repeated: the cap check is reached only by a half not below n, which no device signature has."
  notes: "Public API (include/ehem/crypto.h): `ehem_sign(ctx, kid, alg, msg, msg_len, sig_ctx, sig_ctx_len, unsigned flags, ehem_signature **out)`; new `EHEM_SIGN_DETERMINISTIC (1u << 0)` and `EHEM_SIGN_ALG_ECDSA` `ECDSA`; the selector block (SHA*WithECDSA hashed by the device; ECDSA prehashed, 20..64 B, 32/48/64 with det, the device's 400), `ehem_signature` (raw r||s 64/96/132/64, sig_len), the `ehem_sign` doc (flags, the digest, 400 ARG / 403 / 404 NOT_FOUND / 406 DEVICE / 409 STATE — the 1.x 406 paragraph gone), `EHEM_VERIFY_SIG_MAX` 148 = the device cap (comment rewritten), the `ehem_verify` doc (raw input of exactly 2 x the curve size, another length the device's 400 with no client pre-check, the prehash both ways, the bad-length 400s); `EHEM_SIGN_MSG_MAX` comment now firmware 1.3.x. include/ehem/keymgmt.h `ehem_key_type_info`: `int sig_der` removed, `size_t sig_max_len` renamed `size_t sig_len` (exact; 0 = cannot sign), the mode-token comment says sig_len. No exported function added or removed: exports_baseline_2.0.txt unchanged. Code: src/keytype.c FAMILIES {token, family, pubkey_len, sig_len} with SECP* 64/96/132/64 (were the DER maxima 72/104/141/72), `implements: REQ-KEY-006` at the table; src/proto_crypto.c ehem_sign — a flags guard after the other pre-validations (`flags & ~EHEM_SIGN_DETERMINISTIC` → ARG, nothing sent) and `det: true` via ehem_json_add_bool after ctx, `implements: REQ-OPS-001` at the binding, `implements: REQ-OPS-003` at ehem_verify extended with the input format; the DER comments (file header, the 400/406 → DEVICE comment) gone. Crypto shim (internal, D6): `ehem_ecdsa_verify(curve, pub, pub_len, msg, msg_len, sig, sig_len, valid)` takes raw r||s, a length other than 2 x the curve size → ARG; wolfSSL wc_ecc_rs_raw_to_sig into a 141-byte local DER buffer + wc_SignatureVerify (SIG_VERIFY_E / MP_ZERO_E / ASN_* → clean invalid; a DER longer than wc_ecc_sig_size — only a P-521 half with a top byte >= 0x80, so >= 2^521 > n — is a clean invalid before the verify, which would refuse it with BAD_FUNC_ARG); OpenSSL BN_bin2bn x 2 + ECDSA_SIG_set0 + i2d_ECDSA_SIG + the EVP verify (is_der_ecdsa_sig removed); an r of 0 or a half not below n is a clean invalid on both, on every curve (unit-proven). The shim still hashes msg with the curve's paired digest, so a P-256 ECDSA (prehash) signature over SHA-256(m) verifies as a SHA-256 signature of m (live-proven). Tests: test_sign_live rewritten around a 7-row ECDSA table (4 curves with ExDSA + 3 NIST-P with ECDH,ExDSA; each row key deleted in the loop), plus the det, prehash (crypto_ref ref_sha256) and status functions; test_verify_live gains test_ecdsa_p256_device_verify and stays public-API only (SHA-256(msg) precomputed; the device cross-checks it); test_keygen_matrix_live's sign leg asserts sig_len == info.sig_len and verifies raw (the sig[0] == 0x30 / sig_max_len checks gone; its 24-type table, header and get-record leg are STEP-M14-100's). examples/sign.c passes flags 0 and its text says 400 / EHEM_ERR_ARG for a NIST key without ExDSA (OAS 5822). Docs: API-GUIDE — Getting-started ehem_sign call with `0 /* flags */` (the ehem_verify argument order and sig->sig / sig->sig_len were already right at HEAD), the crypto module rows (ehem_sign raw r||s, ehem_verify input, the selectors incl. EHEM_SIGN_ALG_ECDSA, a new EHEM_SIGN_DETERMINISTIC row), the keymgmt classifier row (sig_len), the examples text (400 / ARG) and four 'Migrating from 1.x' rows (ehem_sign signature, ECDSA signature format, ehem_key_type_info sig_der removed / sig_max_len → sig_len, the sign statuses and the digest). Difference log: five rows (sign output sizes, verify input length, det, the ECDSA prehash, sign statuses) and a run section. Finding outside the OAS text: firmware 1.3.1 accepts any SHA*WithECDSA on any NIST curve (Firmware/src/crypto.c:1852-1862 picks the hash from alg only), so the header calls the curve/digest pairing conventional, not enforced — not probed live. Cross-repo, not changed here: encedo-hem-tool `sign` / `keys pub` / `keys types` (sig_max_len → sig_len, REQ-TOOL-027's checks) and encedo-pkcs11 (CKM_ECDSA output now raw from the device; a CKM_ECDSA digest can go through EHEM_SIGN_ALG_ECDSA) need their pin bumps. Open for other steps: REQ-KEY-006's vocabulary criteria and its 24-type live criterion, REQ-TEST-004's 24-type table / get leg / full rev-4 run / mid-cycle-failure re-proof (STEP-M14-100); every physical criterion (STEP-M14-310). TRACE not regenerated, REQ statuses unchanged (the lead's)."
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
examples build in the default configure and the consumer gate. *(Corrected
in review: they build in the top-level configure only, where
`EHEM_BUILD_EXAMPLES` is ON by default. No consumer gate compiles them, and
check_subdir_consumer.cmake:100-106 refuses an `ehem-example` target.)*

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
- [x] `ehem_sign(…, flags, out)` with `EHEM_SIGN_DETERMINISTIC` and
      `EHEM_SIGN_ALG_ECDSA`; flags 0 bodies byte-identical; unknown bit →
      ARG with zero requests (`verifies: REQ-OPS-001`).
      — test_sign 9/9: the two 1.x byte-exact bodies unchanged with flags
      0, test_sign_deterministic_body (`det: true` exactly, none with 0),
      test_sign_unknown_flags_arg (four bit patterns, 0 requests),
      test_sign_ecdsa_prehash_verbatim (evidence.tests 1).
- [x] `ehem_key_type_info.sig_len` exact (64 / 96 / 132 / 64; Ed25519 64,
      Ed448 114); `sig_der` removed (`verifies: REQ-KEY-006`).
      — test_keytype 5/5 incl. the new layout test; the 1.x member names no
      longer compile (evidence.tests 2).
- [x] The shim verifies raw `r || s` on both backends; DER input → ARG
      (`test_crypto.c`).
      — test_crypto 9/9 on wolfSSL and OpenSSL: RFC 6979 A.2.5 raw, P-384 /
      P-521 / secp256k1 / a zero-padded P-256 half, DER and ±1 byte → ARG,
      r = 0 and halves not below n a clean invalid on every curve (P-521's
      over-long DER included); the pre-change shim fails both ECDSA cases,
      the shim without the wolfSSL cap check fails the P-521 one
      (evidence.tests 3).
- [x] `examples/sign.c` builds and the consumer gates pass with the new
      call.
      — ehem-example-sign compiled on gcc, clang, gcc-openssl and
      clang-openssl; consumer_interface and subdir_consumer Passed on every
      leg; MinGW clean for it (evidence.tests 4). These are two separate
      facts. The example builds in the top-level configure
      (`EHEM_BUILD_EXAMPLES` ON by default), and no consumer gate compiles
      examples (check_subdir_consumer.cmake:100-106).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the two new
      macros; export_symbols unchanged names); MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/keytype.c`,
      `src/proto_crypto.c`, `src/crypto_shim_wolfssl.c` and
      `src/crypto_shim_openssl.c`.
      — 40/40 on gcc, clang, gcc-openssl, clang-openssl and asan, the seven
      gates Passed on every leg, 0 warning lines; MinGW clean for the four
      sources plus the two headers alone, examples/sign.c and the nine
      changed test files (evidence.tests 4); the whole set was re-run after
      the review fixes, with the same results (step-m14-050/fix/).
- [x] `./dev test it --virtual`: `test_sign_live` (four ECDSA curves raw +
      local verify, Ed25519, det repeatability, prehash, the 404 / 400 legs)
      and `test_verify_live` (P-256 round trip, flipped bit → VERIFY_FAILED,
      63 / 72 B → ARG / 400, prehash both ways) green; no integration test
      green before this step fails after it.
      — full run 14 pass / 7 fail, the seven at the STEP-M14-060 run's
      lines, test_sign_live :187 gone; test_sign_live 6/6 and
      test_verify_live 2/2 alone on both backends (evidence.tests 5, 7),
      and again on the wolfSSL build after the review fixes (entry 7);
      the keygen matrix's raw sign leg green as well (entry 6).
- [x] Headers, API-GUIDE entries and the "Migrating from 1.x" rows written.
      — crypto.h (selectors, EHEM_SIGN_DETERMINISTIC, ehem_signature,
      ehem_sign, EHEM_VERIFY_SIG_MAX, ehem_verify), keymgmt.h
      (ehem_key_type_info, the mode-token note), crypto_shim.h; API-GUIDE:
      the Getting-started call, five module-index rows (one new), the
      examples text, four migration rows (evidence.notes).
- [x] REQ-OPS-001 / OPS-003 / KEY-006 criteria this step meets ticked with
      evidence (REQ-TEST-004's matrix run is STEP-M14-100's);
      difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done — REQ-OPS-001
      8 of 9 rev-2 criteria ticked (open: the physical validation,
      STEP-M14-310); REQ-OPS-003 its header criterion completed and both
      ECDSA live criteria ticked (open: physical); REQ-KEY-006 the rev-2
      unit sig_len criterion and the ECDH,ExDSA live criterion ticked, the
      matrix criterion annotated as partly met (its 24 types and the
      vocabulary criteria are STEP-M14-100's); REQ-TEST-004 the rev-4 sign-
      leg criterion ticked from the matrix run (the lead's note allowed it),
      the rest STEP-M14-100's; five difference-log rows and a run section.
      TRACE regeneration (and the status changes) is the lead's — this run
      was told not to regenerate it.
