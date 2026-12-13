---
id: REQ-SYS-021
title: Logger key proof verification (ehem_logger_key_verify)
status: verified
priority: should
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-180 done): approved → implemented — every criterion but the physical one ticked (413dd6b: ehem_logger_key_verify over 'encedo-logger-key:v1:' || nonce through the crypto shim on both backends, RFC 8032 fixtures, VERIFY_FAILED on any mismatch incl. a non-point key / S >= L, no I/O; live on the virtual HEM); the physical criterion is carried by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — `nonce_signed` over "encedo-logger-key:v1:" ‖ nonce (EHEM_LOGGER_KEY_PROOF_LABEL); new `ehem_logger_key_verify` with the shim's Ed25519, EHEM_ERR_VERIFY_FAILED on mismatch; decision D2 — EHEM_ERR_VERIFY_FAILED for a verification that ran and said "not valid", including a logger proof mismatch; decision D3 — the logger-key proof verifier is in the 2.0.0 scope, an offline audit-log v2 verifier is not); ARCHITECTURE.md §11 M14 phase 3 ("`logger/key` `nonce_signed` over a labelled nonce") and the decomposition decisions ("the logger-key proof check"); OAS 1.3.1 512-513 (DEV-519: `nonce_signed` signs the label followed by the nonce, was the raw nonce), 7994-8003 (`GET /api/logger/key`: the device log key; the signed message — the 21-byte ASCII label without a terminator, then the raw nonce; the label separates the proof from the log header certificate), 8071 (the challenge form signs the same label ‖ challenge), 12799-12807 (`LoggerKeyReply.nonce_signed`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_logger.c:333 (`LOGGER_KEY_PROOF_LABEL` "encedo-logger-key:v1:"), :441-443 (`wc_ed25519_sign_msg` over label ‖ nonce with `Session.EIDkeySign`) at tag 1.3.1; the M14 system study 2026-11-26 (item logger-key-label; design question 9); baseline run 2026-11-26 on the virtual HEM, finding N1 (the captured triple fails over the raw nonce and verifies over the label followed by the nonce — checked offline with python cryptography; tests/integration/test_logger_live.c:51 fails; include/ehem/logger.h:37-41 documents the raw-nonce proof)
depends_on: ["REQ-SYS-009", "REQ-API-003", "REQ-API-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Logger key proof verification (ehem_logger_key_verify)

The SDK SHALL provide `ehem_logger_key_verify(ctx, info)` that checks
`info->nonce_signed` as an Ed25519 signature by `info->key` over the
21-byte label `encedo-logger-key:v1:` followed by the first
`info->nonce_len` bytes of `info->nonce`, returning `EHEM_OK` when it
verifies and `EHEM_ERR_VERIFY_FAILED` when it does not.

- **Public surface:** `#define EHEM_LOGGER_KEY_PROOF_LABEL
  "encedo-logger-key:v1:"` (21 characters, no terminator in the signed
  message) and `EHEM_API ehem_rc ehem_logger_key_verify(ehem_ctx *ctx,
  const ehem_logger_key_info *info);` in `include/ehem/logger.h`. The
  input is what `ehem_logger_key` (REQ-SYS-009) or
  `ehem_logger_key_challenge` (REQ-SYS-020) returns, or a struct the
  caller filled from its own copy of the reply.
- **Local:** no network I/O and no token; the signature is checked by the
  crypto shim's `ehem_ed25519_verify` (src/crypto_shim.h), under both
  crypto backends (wolfSSL and OpenSSL, REQ-BUILD-007). The message
  buffer (label ‖ nonce, at most 85 bytes) holds no secret.
- **Results:** valid → `EHEM_OK`; not valid — including a signature made
  over the raw nonce (the 1.x proof) — → `EHEM_ERR_VERIFY_FAILED` with
  http_status 0 and the detail "logger key proof does not verify"; a
  failure of the crypto backend itself returns the shim's rc (never
  `EHEM_OK`, never `EHEM_ERR_VERIFY_FAILED`).
- **Pre-validation** (`EHEM_ERR_ARG`): NULL `ctx` or `info`;
  `info->nonce_len` 0 or above `EHEM_LOGGER_NONCE_MAX`.
- **What it proves:** that the holder of the private half of `key` signed
  this nonce under the logger-key label. With the plain route the nonce
  is the device's own and replayable; with the challenge form
  (REQ-SYS-020) the proof is fresh. `key` is the device log key that
  certifies the per-file keys of the v2 audit log and equals
  `ehem_config_info.eid_sign` (REQ-SYS-009, REQ-SYS-004); verifying the
  log files themselves is not part of this requirement (BACKLOG.md,
  decision D3).

**Rationale:** firmware 1.3.1 signs the logger-key proof over a labelled
message (DEV-519 H6; api_logger.c:333, 441-443; OAS 512-513, 7999-8003)
so that it cannot be confused with the log header certificate, where the
same key signs a raw 32-byte per-file key. Every caller who followed the
1.x header and verified over the raw nonce now gets "invalid" — the
baseline run's own live test did (finding N1). The user decided that the
SDK ships the label and the check (D17, the study's design question 9),
so callers do not each rebuild the message, and that a failed check uses
the code appended for verifications that ran and said "not valid" (D2),
the same contract as `ehem_verify` (REQ-OPS-003).

**Acceptance criteria:**
- [x] Unit (tests/unit/test_logger_storage.c, STEP-M14-180, both
      backends): fixed fixtures made offline with the RFC 8032 test-1
      key (Ed25519 signatures are deterministic) — a signature over
      label ‖ a 32-byte nonce and one over label ‖ a 64-byte challenge →
      `EHEM_OK` for each; zero transport calls. — 2026-11-27
      (STEP-M14-180): `test_logger_key_verify_label` on the wolfSSL 5.6.6
      and the OpenSSL 3.0.13 builds (`./dev ci`, `./dev ci --openssl`,
      gcc and clang each) — the fixtures signed with `openssl pkeyutl
      -sign -rawin` and cross-checked with python cryptography (recipe in
      the test source): label ‖ the OAS example device nonce (OAS 8032)
      and label ‖ bytes 0x00..0x3f (`nonce_len` 64) → OK with a clean
      detail; zero requests on the context's fake transport.
- [x] Unit: the same key's signature over the raw nonce (the 1.x proof)
      → `EHEM_ERR_VERIFY_FAILED` with the detail; one flipped bit in
      `key`, in `nonce` or in `nonce_signed` → `EHEM_ERR_VERIFY_FAILED`;
      `nonce_len` 31 with a proof over 32 bytes → `EHEM_ERR_VERIFY_FAILED`.
      — 2026-11-27 (STEP-M14-180): `test_logger_key_verify_label` — each
      case VERIFY_FAILED, http_status 0, message "logger key proof does
      not verify", no payload: the raw-nonce signature; `key[0]` bit 1 (a
      curve point) and bit 0 (not a curve point); `nonce[5]` bit 4;
      `nonce_signed` bit 0 of R, bit 0 of S and the top bit of S (S above
      the group order); `nonce_len` 31; the 64-byte proof read with
      `nonce_len` 32. Both backends agree because the wolfSSL shim now
      reads a non-point key (5.7.x: the import's key check) and an S not
      below the order (the verify's refusal) as clean mismatches, as
      OpenSSL does — test_crypto `test_ed25519_verify` asserts both on
      each backend; probes on wolfSSL 5.6.6 and 5.7.2 (scratchpad
      step-m14-180/probe/). Mutations (step-m14-180/mut/mut.log): a check
      over the raw nonce, the S refusal kept as PROTOCOL, `nonce_len` 65
      accepted — killed.
- [x] Unit: NULL `ctx`, NULL `info`, `nonce_len` 0 and 65 →
      `EHEM_ERR_ARG`; `EHEM_LOGGER_KEY_PROOF_LABEL` is exactly the 21
      bytes "encedo-logger-key:v1:". — 2026-11-27 (STEP-M14-180):
      `test_logger_key_verify_label` — NULL ctx (bare ARG), NULL info
      (ARG / 0 "logger/key_verify: info is NULL"), `nonce_len` 0, 65 and
      `SIZE_MAX` → ARG naming `nonce_len`; the macro is 21 bytes by
      `sizeof` and `strlen` and equals the firmware string; test_arg_refusal
      `test_logger_refusals` — the three refusals replace a stale device
      500, nothing sent.
- [x] include/ehem/logger.h and docs/API-GUIDE.md document the macro,
      the function, the message layout and what the proof shows
      (docs_coverage gate); the 1.x "signature over the raw nonce bytes"
      text is gone. — 2026-11-27 (STEP-M14-180): logger.h
      `EHEM_LOGGER_KEY_PROOF_LABEL` (21 ASCII bytes, no terminator, why the
      label), the `ehem_logger_key_info` comment (label ‖ nonce[0 ..
      nonce_len)) and `ehem_logger_key_verify` (results, guards, backend
      failures, what it proves and does not prove — genuineness is
      attestation, freshness needs a challenge); because a caller may
      fill the struct itself, its size and layout are fixed for the
      whole 2.x line — said at the struct, in the ehem.h ABI promise and
      in the API-GUIDE "The 2.x ABI promise" list (review fix, the
      REQ-API-012 rule for caller-allocated structs); API-GUIDE `<ehem/logger.h>`
      rows for the function and the macro and the "Migrating from 1.x"
      key-info / proof row; docs_coverage and export_symbols
      (`ehem_logger_key_verify` added to tests/unit/exports_baseline_2.0.txt)
      green.
- [x] Live on the virtual HEM (`./dev test it --virtual`):
      tests/integration/test_logger_live.c `test_logger_key_signature`
      verifies the `ehem_logger_key` triple with `ehem_logger_key_verify`
      → `EHEM_OK` (replacing its own raw-nonce check), and the same
      triple with one nonce bit flipped → `EHEM_ERR_VERIFY_FAILED`. —
      2026-11-27 (STEP-M14-180): `Encedo nGINE FW v1.3.1-sim`, under the
      hem.lock. The final tree (after the review fixes): the binary alone
      on the wolfSSL 5.6.6 build (19:04:09-19:04:17Z) and the OpenSSL
      3.0.13 build (19:04:17-19:04:25Z), and `EHEM_TEST_REPEAT=1 ./dev test
      it --virtual` (wolfSSL, 19:04:48-19:16:25Z). Before the fixes, kept
      as history: the suites on wolfSSL (18:15:40-18:27:26Z, already with
      the final Ed25519 shim) and with `--openssl` (18:27:26-18:38:21Z),
      and three runs of the binary alone (the wolfSSL ones at 18:02Z and
      18:14:35Z on a library that predated the last shim edit).
      `test_logger_key_signature` OK each time — the proof over
      label ‖ the device nonce → `EHEM_OK`; a copy with `nonce[0]` bit 0
      flipped → `EHEM_ERR_VERIFY_FAILED`, http_status 0, "logger key proof
      does not verify". Baseline finding N1 (`test_logger_live.c:52`) is
      closed.
- [x] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA on fw 1.3.1: test_logger_live
      test_logger_key_signature passed on all three builds. The device log-key
      proof over label plus device nonce verified with ehem_logger_key_verify.
      A flipped-nonce copy returned EHEM_ERR_VERIFY_FAILED with http 0.
