---
id: REQ-OPS-008
title: Bindings for /api/crypto/pqc/mldsa/sign and /verify — ML-DSA by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-220 done): needs-reverify → implemented — its steps 040 and 220 are done (da5cdfa: the mode parameter, the per-mode guards, the sign table, verify 409 → STATE, imported-pubkey verify, the 7300 B boundary); the pre-validation bullet now says 'a non-empty sig_ctx (sig_ctx_len > 0) with ML-DSA-mu', matching the code and the rev-3 criterion (lead, 2026-11-27, no meaning change); the KNOWN-ISSUES criterion is carried by STEP-M14-270, the physical one by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE — verify reads the reply's `verified` field (true → EHEM_OK, false → EHEM_ERR_VERIFY_FAILED, any other 200 reply → EHEM_ERR_PROTOCOL: fail closed) instead of "empty-body 200 = valid" and the 1.2.2 raw-status rule; both calls gain `const char *mode` right after `kid` (decision D14: NULL = pure ML-DSA, EHEM_MLDSA_MODE_* literals, per-mode msg length and mu-excludes-ctx pre-validation for the known literals); device statuses per REQ-API-013 with the 1.3.1 sign table (400 / 404 incl. the seed-regeneration lock timeout / 406 / 409 incl. the ML-DSA lock / 500) and the verify table (no 406); verify on imported ML-DSA public keys; verify bodies over 7300 B refused locally by REQ-NET-007 (per-set message maxima documented); the 1.2.2 criteria move to History; verified → needs-reverify until STEP-M14-040 (verified field) and STEP-M14-220 (modes, statuses, interop) are done
source: ARCHITECTURE.md §6, §11 (M6); encedo-hem-api-doc crypto/pqc/mldsa-sign.md, mldsa-verify.md; encedo_firmware api_crypto.c api_post_crypto_pqc_mldsa_sign/_verify + crypto.c CRYPTO_MLDSA_Sign/Verify (fw v1.2.2); HEM-SDK-7 (sign), HEM-OP-1; approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (EHEM_ERR_VERIFY_FAILED for a verification that ran and said "not valid", EHEM_ERR_STATE for 409, the device status mapping of REQ-API-013), D3 (ML-DSA modes HashML-DSA-SHA256/384/512 and ML-DSA-mu in the 2.0.0 scope; no host-side mu helper), D8 (JSON body > 7300 B pre-validated, REQ-NET-007) and D14 (`mode` parameter right after `kid`, NULL = pure, the EHEM_MLDSA_MODE_* macros, per-mode msg length pre-validation for known literals, mu excludes ctx) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2 (verify calls read `verified`) and 3 (changed behaviour of bound endpoints); OAS 1.3.1 339 (verify endpoints answer 200 with `"verified": false`; a busy ML-DSA lock is 409), 352 (413), 434-435 (status clean-up), 439 (ML-DSA on imported public keys), 502 (the lock 409 is new in 1.3.1), 7590-7703 (`POST /api/crypto/pqc/mldsa/sign`: hedged 7596-7597, modes 7600-7612, key and lock 7614-7623, sizes 7625, access 7627-7628, check order 7630-7635, statuses 7673-7703), 7705-7795 (`POST /api/crypto/pqc/mldsa/verify`: imported keys 7715-7717, modes 7719-7720, result 7722-7730, body size 7732-7734, access 7736-7737, check order 7739-7741, statuses 7773-7795), 12703-12777 (`CryptoPqcMldsaMode`, sign / verify request and reply schemas), 5030-5031 (imported ML-DSA public keys 1312 / 1952 / 2592 B) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:83-125 (`mldsa_mode_parse`), :169-173 (`verify_reply`, "the SDK must check the field"), :40-59 (`crypto_err_status`: WC_TIMEOUT_E → 409), :4648-4863 (`api_post_crypto_pqc_mldsa_sign`), :4865-5059 (`api_post_crypto_pqc_mldsa_verify`; the verified / status split at :5041-5046), Firmware/src/crypto.c:54 (`MLDSA_LOCK_WAIT` 30 s), :3639-3771 (`CRYPTO_MLDSA_Sign`) and :3772-3853 (`CRYPTO_MLDSA_Verify`: a lock timeout passed on as 409, DEV-519 L21), Firmware/src/api.h:78 (`MAX_POST_JSON_BODY`) and :284 (msg ≤ 2048) at tag 1.3.1; the M14 PQC study 2026-11-26 (items mldsa-verify-verified-field, mldsa-verify-busy-409, mldsa-sign-status-table, mldsa-modes-hash-and-mu, mldsa-verify-body-cap, mldsa-verify-imported-pubkey, mldsa-shapes-unchanged, crypto-ref-pqc-hpke; design questions 1, 2, 9, 10, 14, 15; SDK src/proto_crypto.c:1660-1693 returns EHEM_OK for any 200 — fail-open on 1.3.1) and the cross-cutting study item body-limit-precheck-413; baseline run 2026-11-26 on the virtual HEM (test_pqc_live: a one-bit-flipped ML-DSA-65 signature and a wrong-ctx verify come back 200 `{"verified":false}` and the SDK reports EHEM_OK — root cause 1; ML-DSA-44 sign is 2420 B)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-014", "REQ-OPS-001", "REQ-API-003", "REQ-API-013", "REQ-NET-004", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/pqc/mldsa/sign and /verify — ML-DSA by KID

The SDK SHALL provide `ehem_mldsa_sign(ctx, kid, mode, msg, msg_len,
sig_ctx, sig_ctx_len, &out)` over `POST /api/crypto/pqc/mldsa/sign` —
returning caller-owned `{alg string; sig}` — and `ehem_mldsa_verify(ctx,
kid, mode, msg, msg_len, sig_ctx, sig_ctx_len, sig, sig_len)` over
`POST /api/crypto/pqc/mldsa/verify`, which returns `EHEM_OK` exactly when
the 200 reply carries `"verified": true`, `EHEM_ERR_VERIFY_FAILED` when it
carries `"verified": false`, and `EHEM_ERR_PROTOCOL` for any other 200
reply.

- **Public surface (2.0 signature change, decision D14):**
  ```c
  #define EHEM_MLDSA_MODE_PURE        "ML-DSA"
  #define EHEM_MLDSA_MODE_HASH_SHA256 "HashML-DSA-SHA256"
  #define EHEM_MLDSA_MODE_HASH_SHA384 "HashML-DSA-SHA384"
  #define EHEM_MLDSA_MODE_HASH_SHA512 "HashML-DSA-SHA512"
  #define EHEM_MLDSA_MODE_MU          "ML-DSA-mu"
  EHEM_API ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid, const char *mode,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig_ctx, size_t sig_ctx_len,
                                   ehem_mldsa_signature **out);
  EHEM_API ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid, const char *mode,
                                     const uint8_t *msg, size_t msg_len,
                                     const uint8_t *sig_ctx, size_t sig_ctx_len,
                                     const uint8_t *sig, size_t sig_len);
  ```
  The symbol names are unchanged, so the export gate does not see the
  break; the SONAME bump does (REQ-API-012). Both changes are listed in
  docs/API-GUIDE.md "Migrating from 1.x"; a 1.x call becomes the same call
  with `NULL` after `kid`. Each macro has a docs/API-GUIDE.md entry.
- **Request shapes:** sign `{kid, msg(base64)[, ctx(base64)][, mode]}`;
  verify `{kid, msg(base64), sign(base64)[, ctx(base64)][, mode]}`. A NULL
  `mode` omits the field (pure ML-DSA), so the body is byte-identical to
  1.x; a non-NULL `mode` is sent verbatim as the last member. The parameter
  set is fixed by the key; sign's reply `alg` reports `"MLDSA44"|"MLDSA65"|
  "MLDSA87"`; signature sizes are 2420 / 3309 / 4627 bytes (OAS 7625,
  12735-12745). Signatures are hedged — fresh device randomness each time
  (OAS 7596-7597).
- **Modes** (OAS 7600-7612, 12703-12711; documented in the header):
  - `ML-DSA` (or NULL): pure; `msg` is the message, 1..2048 bytes; an
    optional FIPS 204 context `sig_ctx` of 1..255 bytes;
  - `HashML-DSA-SHA256` / `-SHA384` / `-SHA512`: `msg` is the digest the
    host made, exactly 32 / 48 / 64 bytes; the signature covers the hash
    OID and `ctx` (FIPS 204 §5.4, PKCS#11 `CKM_HASH_ML_DSA`) and verifies
    only as HashML-DSA with the same hash;
  - `ML-DSA-mu`: `msg` is mu = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ len(ctx)
    ‖ ctx ‖ message, 64), exactly 64 bytes, computed by the host; no
    `sig_ctx` (it is inside mu); the result is an ordinary pure signature of
    the message — the way to sign or verify messages over 2 KB. No host-side
    mu helper ships in 2.0.0 (decision D3; BACKLOG.md).
  A signature made with a context verifies only with the same context.
- **Verify result** (OAS 339, 7722-7730, 12771-12777; `verify_reply`,
  api_crypto.c:169-173): `{"verified": true}` → `EHEM_OK`;
  `{"verified": false}` → `EHEM_ERR_VERIFY_FAILED` (REQ-API-003) with
  http_status 200 and the detail "signature not valid (or not the key's
  signature size, or the device could not run the check)" — the device
  folds all three into `false` (OAS 7724-7728). A missing `verified`, a
  value that is not a JSON boolean, an empty 200 body or a body that is not
  JSON is `EHEM_ERR_PROTOCOL`; no reply other than `"verified": true`
  yields `EHEM_OK` (the same fail-closed contract as `ehem_verify`,
  REQ-OPS-003). The 1.x "tolerate a body", empty-200 and raw-status
  branches (src/proto_crypto.c:1670-1691) are removed; every non-2xx
  status follows REQ-API-013.
- **Keys** (documented in the header): sign needs an ATTESTED ML-DSA
  private key (OAS 7614-7615). Verify accepts any ML-DSA-44 / -65 / -87 key
  with a public part — a key pair or a raw public key imported with
  `ehem_key_import` (1312 / 1952 / 2592 B, REQ-KEY-008) — so signatures made
  elsewhere (OpenSSL 3.5, a PKCS#11 peer) can be checked on the device;
  the request still carries only the `kid` (OAS 439, 7715-7717,
  12747-12769).
- **Scope:** exact `keymgmt:use:<kid>`, compared with the `kid` as sent;
  role `M` refused (OAS 7627-7628, 7736-7737). The per-KID cached token is
  shared with the key's other uses (REQ-AUTH-002), and an unexpired
  scope-set entry containing the value serves too (REQ-AUTH-014).
- **Pre-validation** (`EHEM_ERR_ARG`, `http_status` 0, no network I/O):
  NULL `ctx` / `kid` / `msg`, NULL `out` (sign), NULL `sig` (verify); `kid`
  not 32 hex characters; an empty `mode`; `msg_len` outside 1..2048 and, for
  the known literals, `msg_len` ≠ 32 / 48 / 64 with the three HashML-DSA
  modes and ≠ 64 with `ML-DSA-mu`; `sig_ctx_len` > 255, a NULL `sig_ctx`
  with a nonzero length, or a non-empty `sig_ctx` (sig_ctx_len > 0) with `ML-DSA-mu`; `sig_len`
  outside 1..`EHEM_MLDSA_SIG_MAX` (4627). An unknown `mode` string is sent
  verbatim — the device's 400 is the authority, as for `ehem_sign`'s `alg`.
  An `http://` context is refused by REQ-NET-007.
- **Body limit** (REQ-NET-007, decision D8): the device refuses a JSON body
  over 7300 B (OAS 352, 7732-7734). Only verify can exceed it: without
  `mode`, the largest pure message that fits is 798 B with an ML-DSA-87
  signature (726 B with a 64-byte context, 537 B with 255), and 2048 B with
  ML-DSA-65 without a context (2046 B with 64, 1857 B with 255); ML-DSA-44
  and every HashML-DSA / mu body always fit. A larger verify is `EHEM_ERR_ARG` with no
  I/O by REQ-NET-007; the `ehem_mldsa_verify` header lists these maxima and
  points to HashML-DSA or ML-DSA-mu for long messages.
- **ML-DSA lock and timeouts** (documented, no SDK action): the device
  serialises ML-DSA work under one lock with a 30 s wait
  (crypto.c:54), and a seed-format key load can wait another 30 s first
  (OAS 7614-7623); with the default 30 s total timeout a contended lock
  surfaces as `EHEM_ERR_NETWORK` (timeout) or `EHEM_ERR_STATE` depending on
  the race. The header and docs/API-GUIDE.md tell callers with concurrent
  ML-DSA sessions to raise `total_timeout_ms` to at least 65 s (REQ-NET-004);
  the SDK does not extend it per call.
- **Device statuses** (REQ-API-013, no binding remap):
  - sign (OAS 7673-7703; api_crypto.c:4847): 400 (`msg` / `ctx` / `mode`
    invalid, a `msg` length not fitting the mode, `ctx` with `ML-DSA-mu`, a
    key that is not an ATTESTED ML-DSA private key — public-only or another
    family) → `EHEM_ERR_ARG`, http_status 400; 403 →
    `EHEM_ERR_SCOPE_DENIED`; 404 (not found, record unreadable, or a
    seed-format key whose regeneration did not get the ML-DSA lock in
    30 s — noted in the header) → `EHEM_ERR_NOT_FOUND`; 406 (the signing
    call failed) → `EHEM_ERR_DEVICE`; 409 (self-test failure state, not
    initialised, busy, repository not ready, or the ML-DSA lock not
    obtained in 30 s at the signing step) → `EHEM_ERR_STATE`; 500 →
    `EHEM_ERR_DEVICE`;
  - verify (OAS 7773-7795; api_crypto.c:5041-5046): 400 (fields, mode
    rules, a key that is not an ML-DSA key with a public part) →
    `EHEM_ERR_ARG`; 403 → `EHEM_ERR_SCOPE_DENIED`; 404 (not found, record
    unreadable) → `EHEM_ERR_NOT_FOUND`; 409 (as for sign, the lock timeout
    included — `"verified": false` before 1.3.1, OAS 502) →
    `EHEM_ERR_STATE`; there is
    no 406, and a 500 comes only from the dispatcher (→ `EHEM_ERR_DEVICE`).

**Rationale:** completes the M6 "remaining ML-DSA parameter sets"
milestone item (ARCHITECTURE §11) — M4's REQ-OPS-001 covered only the
`exdsa` endpoint (ECDSA/EdDSA); ML-DSA signs via its own `pqc` endpoint
with a different response shape (`alg` + raw `sign`) and no client-side
`alg` selector. ML-DSA keys became creatable at M5 (`ATT,PKEY,PQC,MLDSA…`).

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.3.1 answers
every valid verify request with 200 and puts the outcome in a boolean
`verified` (OAS 339, 7722-7728; `verify_reply`, api_crypto.c:169-173,
"the SDK must check the field"). The 1.x binding took any 200 as "valid",
so on 1.3.1 it reports a forged or tampered ML-DSA signature as `EHEM_OK`
— seen live in the baseline run for a flipped bit and for a wrong context
(root cause 1) — and the encedo-pkcs11 consumer maps that to `CKR_OK`.
Reading the field and failing closed restores the contract, with the same
dedicated `EHEM_ERR_VERIFY_FAILED` the user chose for all three verify
calls (decision D2, study design question 1). The 1.2.2 raw-status quirk
is gone (the lock timeout that 1.2.2 reported as `false` is a 409 now, OAS
502), so its defensive branch goes too. 1.3.1 adds the optional `mode`
(HashML-DSA with SHA-256/384/512 and external mu, OAS 7600-7612): the user
took it into 2.0.0 as a parameter right after `kid` changed in place at the
major version (decisions D3, D14; study design questions 2 and 15),
pre-validating only what is certain for the known literals so that a later
mode needs no SDK change. Verify now also works on imported ML-DSA public
keys (OAS 439, 7715-7717), which makes external interoperability testable.
The status table of 1.3.1 (OAS 434-435, 7673-7703, 7773-7795) replaces the
1.x "sign 406 = not ML-DSA / not found / crypto failure" and is mapped by
REQ-API-013 without a remap. An ML-DSA-87 verify with a long message is
the one documented SDK call whose body passes the device's 7300-byte limit
(OAS 7732-7734; study item mldsa-verify-body-cap), refused locally by the
shared rule of REQ-NET-007 (decision D8). The 1.2.2 records stay below
(fw 1.2.2, history).

**Acceptance criteria:**
- [x] Unit (behaviour unchanged since rev 2; split from the rev-2 unit
      criterion, which moved to History): with a context the sign body is
      exactly `{kid, msg(b64), ctx(b64)}` and the verify body
      `{kid, msg(b64), sign(b64), ctx(b64)}`; `sig` is decoded into a
      caller-owned buffer; `_free` NULL-safe. — tests/unit/test_pqc.c
      `test_mldsa_sign_and_verify_bodies` (the verify reply it feeds
      becomes `{"verified":true}` in STEP-M14-040).
- [x] Rev 3 (unit, STEP-M14-040): `{"verified":true}` → `EHEM_OK`;
      `{"verified":false}` → `EHEM_ERR_VERIFY_FAILED` with http_status 200
      and the detail above; `{}`, `{"verified":"true"}`, `{"verified":1}`,
      `{"verified":null}`, an empty 200 body and a non-JSON 200 body →
      `EHEM_ERR_PROTOCOL`; none of them returns `EHEM_OK`
      (`test_mldsa_verify_out_of_range_status` and the empty-200 → OK pin
      are replaced).
      — 2026-11-27 (STEP-M14-040): tests/unit/test_pqc.c new
      `test_mldsa_verify_result_field` (true → OK, http 0; false →
      VERIFY_FAILED, 200, the whole detail; those six plus a sign-shaped
      `{"alg":…}` → PROTOCOL, message asserted; review fix: trailing data
      and a second document → PROTOCOL / 0, a duplicated `verified` in
      either order → PROTOCOL / 200, trailing `\r\n` still OK);
      `test_mldsa_sign_and_verify_bodies` feeds `{"verified":true}`;
      `test_mldsa_verify_out_of_range_status` removed; against the
      pre-change binding `{"verified":false}` returns `EHEM_OK`.
- [x] Rev 3 (unit, STEP-M14-220): with `mode` NULL both bodies are
      byte-identical to the rev-2 ones, and a NULL `sig_ctx` leaves `ctx`
      out of both; with `EHEM_MLDSA_MODE_HASH_SHA256` and a 32-byte digest
      the body ends in `"mode":"HashML-DSA-SHA256"`;
      an unknown `"ML-DSA-X"` with a 100-byte `msg` is sent verbatim.
      — 2026-11-27 (STEP-M14-220): tests/unit/test_pqc.c
      `test_mldsa_sign_and_verify_bodies` (NULL mode, with and without a
      ctx: the four rev-2 bodies byte-exact, no `mode` member) and new
      `test_mldsa_mode_bodies` (sign and verify bodies byte-exact, `mode`
      the last member: HashML-DSA-SHA256 / 32 B, -SHA384 / 48 B with a ctx,
      -SHA512 / 64 B, mu / 64 B, mu with a non-NULL 0-length sig_ctx (no
      ctx), `EHEM_MLDSA_MODE_PURE` with a ctx, `"ML-DSA-X"` / 100 B; the
      five literal values; one token). Mutation: with the `mode` member
      dropped the test fails (scratchpad step-m14-220/mut/mutation.log).
- [x] Rev 3 (unit): `HashML-DSA-SHA256` with `msg_len` 31 and 33,
      `-SHA384` with 47, `-SHA512` with 63, `ML-DSA-mu` with 63, `ML-DSA-mu`
      with a 1-byte `sig_ctx`, and `mode` `""` → `EHEM_ERR_ARG` with zero
      transport calls; `ML-DSA-mu` with 64 bytes and no context is sent;
      the rev-2 guards (malformed `kid`, `msg_len` 0 / 2049, `sig_ctx_len`
      256, `sig_len` 0 / 4628) still hold.
      — 2026-11-27 (STEP-M14-220): test_pqc.c new `test_mldsa_mode_guards`
      (each case on sign AND verify: ARG, http_status 0, the whole detail;
      also mu 65 and an unknown mode with msg 0; the rev-2 guards with mode
      NULL and `EHEM_MLDSA_MODE_PURE`; zero requests, no token
      acquisition); mu with 64 B and no ctx sent in
      `test_mldsa_mode_bodies`. Mutations: without the per-mode length
      check, and without the mu ctx check, the test fails.
- [x] Rev 3 (unit): sign 400 / 403 / 404 / 406 / 409 / 500 →
      `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` / `EHEM_ERR_DEVICE`, and verify
      400 / 403 / 404 / 409 / 500 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_STATE` /
      `EHEM_ERR_DEVICE`, each with the device status in http_status.
      — 2026-11-27 (STEP-M14-040): test_pqc.c new
      `test_mldsa_sign_device_statuses` and
      `test_mldsa_verify_device_statuses` (each row, http_status asserted;
      plus verify 100 → the table's PROTOCOL / 100 — the fw-1.2.2
      raw-status branch that made it DEVICE is gone).
- [x] Rev 3 (unit, with REQ-NET-007): a verify with a 4627-byte signature
      and a 1000-byte message → `EHEM_ERR_ARG` with zero transport calls
      (no token request either); a 4627-byte signature with a 790-byte
      message is sent.
      — 2026-11-27 (STEP-M14-220): test_pqc.c new
      `test_mldsa_verify_body_limit` on the final body builder: 1000 B →
      ARG / 0, detail `request body 7569 B exceeds the device limit of
      7300 B (use HashML-DSA or ML-DSA-mu for long messages)`, zero
      requests and no acquisition; 790 B → sent (7289 B); with 786 B and
      an 8 / 9 / 10-character unknown mode: 7299 B and 7300 B sent (the
      `,"mode":"…"}` tail asserted), 7301 B refused; a mu verify fits;
      test_status_map.c's 798 / 799-byte pin still green with the mode
      argument.
- [x] Rev 3: include/ehem/crypto.h documents the `verified` contract, the
      modes and their `msg` rules, imported-key verify, the 1.3.1 statuses
      (the seed-load 404 and the lock 409), the per-set verify message
      maxima and the 65 s timeout advice — no "empty-body 200", "FIRMWARE
      QUIRK" or "406" text is left for ML-DSA; docs/API-GUIDE.md has the
      five `EHEM_MLDSA_MODE_*` entries and the "Migrating from 1.x" lines
      for both signatures and the new verify meaning.
      — 2026-11-27 (STEP-M14-220): the rest — crypto.h: the
      `EHEM_MLDSA_MODE_*` block (what `msg` is per mode, mu's formula, no
      ctx with mu, unknown strings verbatim), `ehem_mldsa_sign` (hedged,
      keys, the sign table with the seed-load 404 and the signing-lock
      409, "THE ML-DSA LOCK" with the ≥ 65 s `total_timeout_ms` advice)
      and `ehem_mldsa_verify` (modes, imported keys 1312 / 1952 / 2592 B,
      the per-set maxima 798 / 726 / 537 and 2048 / 2046 / 1857 B, "no
      406"); the only 406 left for ML-DSA is the 1.3.1 sign row "the
      signing call failed", which this REQ's table requires. API-GUIDE:
      one row for the five macros, the sign / verify rows rewritten, the
      ML-DSA lock paragraph under "Error model", "Migrating from 1.x" rows
      for the two signatures and the ML-DSA statuses / keys.
      *(2026-11-27, STEP-M14-040 — partly: the `ehem_mldsa_verify` doc
      states the `verified` contract with the detail and the verify
      statuses (400 / 403 / 404 / 409 incl. the lock / 500), and its
      "empty-body 200", "FIRMWARE QUIRK" and "406" texts are gone; the
      API-GUIDE "Migrating from 1.x" verify row and the module row are
      written. Open for STEP-M14-220: the modes, imported-key verify, the
      sign statuses (the `ehem_mldsa_sign` doc still points to
      ehem_mlkem_encaps's 406 text), the per-set maxima, the 65 s advice,
      the five macros and the two signature rows.)*
- [x] Rev 3 (docs sweep, STEP-M14-270): KNOWN-ISSUES.md entry 2 of "PQC
      endpoint response bugs" is closed as fixed in 1.3.1.
      — 2026-11-28 (STEP-M14-270): the History entry "FIXED in fw 1.3.1 —
      PQC endpoint response bugs", item 2 closed with its 1.3.1 outcome (200
      `{"verified": false}` for an invalid signature, OAS 339; 409 for a busy
      lock, OAS 502, 7786; `ehem_mldsa_verify` reads `verified` and maps the
      409 to `EHEM_ERR_STATE`). The current part gains "The ML-DSA lock (30 s)
      and the default request timeout (30 s)". docs/COVERAGE.md lists
      `POST /api/crypto/pqc/mldsa/sign` (OAS 7591) and `…/verify` (OAS 7706)
      as BOUND with REQ-OPS-008.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM): an
      `EHEMTEST` MLDSA65 key signs (pure, `mode` NULL) → `alg` "MLDSA65",
      3309-byte signature; device verify → `EHEM_OK`; with one flipped bit
      → `EHEM_ERR_VERIFY_FAILED`, http_status 200; a ctx round trip →
      `EHEM_OK` and the same signature verified with another ctx →
      `EHEM_ERR_VERIFY_FAILED`; an `EHEMTEST` MLDSA44 key round-trips with a
      2420-byte signature, and that signature verified against the MLDSA65
      key → `EHEM_ERR_VERIFY_FAILED` (wrong size); cleanup per
      REQ-TEST-003.
      — 2026-11-27 (STEP-M14-040), `v1.3.1-sim`: test_pqc_live
      `test_mldsa_roundtrips_ctx_and_negatives` — "MLDSA65" / 3309 B,
      `EHEM_OK` (http 0); flipped bit `EHEM_ERR_VERIFY_FAILED` http 200 with
      the REQ detail; ctx round trip `EHEM_OK`, another ctx and no ctx
      `EHEM_ERR_VERIFY_FAILED` http 200; "MLDSA44" / 2420 B `EHEM_OK`, that
      signature against the MLDSA65 key `EHEM_ERR_VERIFY_FAILED` http 200;
      tracked cleanup. (Pure = today's call without a `mode` argument —
      the NULL-mode body STEP-M14-220 keeps byte-identical.)
- [x] Live (rev 3): `HashML-DSA-SHA256` over SHA-256(msg) on the MLDSA65
      key: sign → verify in the same mode `EHEM_OK`; the same signature
      verified in pure mode over the digest → `EHEM_ERR_VERIFY_FAILED`.
      — 2026-11-27 (STEP-M14-220), `v1.3.1-sim`: test_pqc_live
      `test_mldsa_modes_and_statuses` (gcc / wolfSSL 5.6.6, OpenSSL 3.0.13
      and OpenSSL 3.5.9 builds): as stated (VERIFY_FAILED with http 200);
      also -SHA384 with a ctx and -SHA512 round trips, the SHA-512
      signature in mu mode → VERIFY_FAILED, and an unknown "ML-DSA-X" →
      ARG / 400.
- [x] Live (rev 3): `ML-DSA-mu` — mu computed host-side from
      `ehem_key_get(kid).pubkey`, a ctx and the message (tests/support
      crypto_ref SHAKE256, on both backends): sign in mode mu → a pure
      verify (`mode` NULL) of the message with that ctx → `EHEM_OK`; a
      verify in mode mu with the same mu → `EHEM_OK`.
      — 2026-11-27 (STEP-M14-220), the same runs (crypto_ref
      `ref_shake256` on wolfSSL and OpenSSL; the pubkey 1952 B): both OK,
      and the pure verify without the ctx → VERIFY_FAILED / 200.
- [x] Live (rev 3): an `EHEMTEST` MLDSA87 key: sign and verify a 798-byte
      message (pure, no ctx) → `EHEM_OK` (the largest body that fits); the
      same verify with a 2048-byte message → `EHEM_ERR_ARG`, http_status 0,
      without contacting the device (REQ-NET-007).
      — 2026-11-27 (STEP-M14-220), the same runs:
      `test_mldsa87_long_verify_refused_locally` — 798 B signs (4627 B,
      "MLDSA87") and verifies OK (a 7297-B body); the 2048-B verify → ARG
      / 0 `request body 8965 B exceeds the device limit of 7300 B (use
      HashML-DSA or ML-DSA-mu for long messages)` (refused before the
      token lookup — test_pqc.c shows zero requests for the same path).
- [x] Live (rev 3): sign with an `EHEMTEST` MLKEM768 kid →
      `EHEM_ERR_ARG`, http_status 400; sign and verify with an unknown kid
      → `EHEM_ERR_NOT_FOUND`, http_status 404.
      — 2026-11-27 (STEP-M14-220), the same runs: as stated (the unknown
      kid an MLDSA44 key deleted in the test).
- [x] Live, external cross-check (rev 3; a build on the OpenSSL backend,
      OpenSSL ≥ 3.5 — a wolfSSL or OpenSSL 3.0 build reports
      `CRYPTO_REF_UNSUPPORTED` and the case is recorded as skipped): a
      tests/support crypto_ref ML-DSA-65 key pair; its raw
      public key imported as an `EHEMTEST` key; a local pure signature with
      a ctx verifies on the device by that kid → `EHEM_OK`, a tampered copy
      → `EHEM_ERR_VERIFY_FAILED`; sign on the imported kid → `EHEM_ERR_ARG`,
      http_status 400; in the other direction a device MLDSA65 signature
      verifies locally against `ehem_key_get(kid).pubkey`.
      — 2026-11-27 (STEP-M14-220): test_pqc_live
      `test_mldsa_external_crosscheck` on the deps-openssl scratch build
      (OpenSSL 3.5.9; `ref_mldsa_*` on EVP ML-DSA-65 with the context
      string): every leg as stated (the imported key 1952 B, signature
      3309 B); the wolfSSL and OpenSSL 3.0.13 builds printed "SKIP …
      CRYPTO_REF_UNSUPPORTED".
- [x] Recorded in docs/FW-1.3.1-DIFFERENCES.md: whether the virtual HEM
      implements the modes and the 7300-byte limit as the OAS describes
      (the limit probed with a raw HTTP client, not through the SDK).
      — 2026-11-27 (STEP-M14-220): two rows — the modes, sign statuses
      and imported-key verify as the OAS; the limit on this route probed
      with raw `curl` without a bearer: 7299 / 7300 B → 401 (past the size
      check), 7301 / 8965 B → 413.
- [x] Physical validation (STEP-M14-310): the MLDSA65 round trip, the
      flipped-bit `EHEM_ERR_VERIFY_FAILED` and the HashML-DSA round trip
      repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_pqc_live (#76). MLDSA65 own
      signature: EHEM_OK, http 0. One flipped bit: EHEM_ERR_VERIFY_FAILED,
      http 200. The ctx round trip is OK, and the wrong or missing ctx gives
      VERIFY_FAILED. HashML-DSA-SHA256 sign and same-mode verify: EHEM_OK;
      verified as pure ML-DSA it gives VERIFY_FAILED. HashML-DSA-SHA384 (with
      ctx) and HashML-DSA-SHA512 round trips: EHEM_OK.

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(ticked when moved here: the rev-2
`verified` status rests on STEP-M6-050 — tests/unit/test_pqc.c and
tests/integration/test_pqc_live.c, live green 2026-07-17)*
- [x] Against the fake transport: sign body carries exactly
      `{kid, msg(b64)}` + `ctx(b64)` only when given; verify adds
      `sign(b64)`; `sig` decoded to a caller-owned buffer, `_free`
      NULL-safe; a verify response with an out-of-range status (e.g.
      65307) → `EHEM_ERR_DEVICE`, not `EHEM_ERR_PROTOCOL`/crash; error
      mapping and `EHEM_ERR_ARG` pre-validation with zero transport calls
      (unit tests). *(1.x mapping: 403 → `EHEM_ERR_SCOPE_DENIED`; 400 and
      sign 406 → `EHEM_ERR_DEVICE`; empty-body 200 verify → `EHEM_OK`.)*
- [x] Live round-trip (test_pqc_live, my.ence.do fw v1.2.2-DIAG,
      2026-07-17) on an `EHEMTEST` MLDSA65 key: sign → alg `"MLDSA65"`,
      3309-byte signature; device verify → `EHEM_OK`; ctx round-trip OK
      and cross-ctx verify failed as required; MLDSA44 round-tripped with
      a 2420-byte signature; cleanup clean.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-17):** an invalid ML-DSA
      signature produced **HTTP status 795** — a raw firmware error code
      in the status line, NOT the documented 406 (device > doc; garbage
      status confirmed, upstream filing = non-blocking follow-up). The
      SDK reported `EHEM_ERR_DEVICE` with the raw status retrievable,
      exactly per the defensive mapping; unit tests additionally pin
      65307/−229/100 → `EHEM_ERR_DEVICE`.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      the statement ended "`ehem_mldsa_verify(..., sig, sig_len)` over
      `POST /api/crypto/pqc/mldsa/verify` (empty-body 200 → `EHEM_OK`)";
      request shapes were cited from api_crypto.c:2231-2553 of fw v1.2.2;
      "**Verify failure status (doc/firmware CONFLICT, device
      arbitrates):** mldsa-verify.md documents 406 for an invalid
      signature, but the fw v1.2.2 handler has no 406 mapping — it passes
      `CRYPTO_MLDSA_Verify`'s raw failure code straight into the HTTP
      status line (httpio.c:1223) … the SDK therefore maps any non-200
      completion of a verify request to `EHEM_ERR_DEVICE` (403 excepted)";
      "**Errors:** 403 → `EHEM_ERR_SCOPE_DENIED`; 400 → `EHEM_ERR_DEVICE`;
      sign 406 (not ML-DSA / not found / crypto failure) →
      `EHEM_ERR_DEVICE` with detail"; verify needed the device-generated
      private key.
