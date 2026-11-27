---
id: STEP-M14-040
title: "Verify calls read verified — ehem_verify, ehem_hmac_verify and ehem_mldsa_verify return EHEM_OK only for verified:true, EHEM_ERR_VERIFY_FAILED for verified:false, EHEM_ERR_PROTOCOL for anything else (fail closed)"
milestone: M14
implements: ["REQ-OPS-003", "REQ-OPS-005", "REQ-OPS-008"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the three verify bindings fail closed on firmware 1.3.1: a 200
body `{"verified": true}` is `EHEM_OK`, `{"verified": false}` is
`EHEM_ERR_VERIFY_FAILED` with `http_status` 200, and a missing, `null` or
non-boolean field, a non-JSON or non-object body or an empty 200 is
`EHEM_ERR_PROTOCOL`; non-2xx statuses go through the STEP-M14-030 table. On
the virtual HEM a tampered Ed25519 signature, a flipped MAC bit and a
tampered or cross-context ML-DSA signature are all VERIFY_FAILED — today
they return EHEM_OK (baseline root cause 1; the fail-open bug).

**Notes:**

*Device facts* — every completed verification answers 200 with
`{"verified": true|false}` and "clients must read the field" (OAS 339;
exdsa/verify OAS 5870-5874, schema 12013-12021; hmac/verify OAS 5443-5447,
schema 11796-11806; mldsa/verify OAS 7722-7728, schema 12771-12777; firmware
`verify_reply`, `Firmware/src/api_crypto.c:169-173`). hmac/verify mode 0:
kid not found or a symmetric non-HMAC key → 404, an asymmetric key →
verified:false; modes 1 / 2: every key or ECDH failure → verified:false (OAS
5491-5494, 11803-11806). mldsa/verify: false also covers a signature whose
size does not fit the key and internal failures (OAS 7724-7728); a busy
ML-DSA lock is 409 since 1.3.1 (OAS 339, 7729-7730).

*Code* — `src/proto_crypto.c`: one shared helper (e.g.
`verify_result(ctx, path, root)`) so the three behave identically: POST via
`ehem_proto_request_json`, read `verified` with `ehem_json_get_bool` (strict:
rejects `1` and `"true"`, `src/json.c:138-148`); true → OK; false →
`ehem_ctx_fail(ctx, EHEM_ERR_VERIFY_FAILED, 200, …, "<endpoint>: <detail>")`
with the REQ texts — exdsa "signature not valid", hmac "MAC does not
match", ML-DSA "signature not valid (or not the key's signature size, or the
device could not run the check)"; otherwise PROTOCOL. `ehem_verify`
(:312-330): drop the "tolerate a body anyway" branch and the empty-200
detour. `ehem_hmac_verify` (:643-659): same; keep the derived-flow alg guard
(:485-491) — without it a missing alg would read as verified:false.
`ehem_mldsa_verify` (:1666-1691): same, and delete the fw-1.2.2 raw-status
branch (:1676-1691), so 400 → ARG, 404 → NOT_FOUND, 409 → STATE come from
the table. `implements:` tags: REQ-OPS-003 at `ehem_verify`, REQ-OPS-005 at
`ehem_hmac_verify`, REQ-OPS-008 at `ehem_mldsa_verify`.

*Headers* — `include/ehem/crypto.h` `ehem_verify` (:103-123),
`ehem_hmac_verify` (:239-252), `ehem_mldsa_verify` (:529-544) rewritten:
EHEM_OK = verified; VERIFY_FAILED = checked and invalid; PROTOCOL = no
boolean result; 400 → ARG, 404 → NOT_FOUND, 409 → STATE; the hmac mode-0
rule; the fw-1.2.2 quirk text goes. The ECDSA input format (raw r||s) is
STEP-M14-050's text; the ML-DSA mode parameter is STEP-M14-220's.

*Unit tests* — `tests/unit/test_verify.c`: `test_verify_body_and_ok` and
`test_verify_with_sig_ctx_and_body_200` (which pins acceptance of `{"ok":1}`)
replaced by `{"verified":true}` → OK; `{"verified":false}` → VERIFY_FAILED,
`http_status` 200, the detail; `{}`, `{"verified":"true"}`, `{"verified":1}`,
`{"verified":null}`, an empty 200 and a non-JSON 200 → PROTOCOL;
`test_verify_device_errors`: 400 → ARG, 403 → SCOPE_DENIED, 404 →
NOT_FOUND, 409 → STATE, the "406 = invalid" comment dropped (`verifies:
REQ-OPS-003`). `tests/unit/test_hmac.c`: `test_hmac_verify_ok_and_token_share`
pushes `{"verified":true}`; new false / missing-field / non-boolean /
empty-200 cases, verify 404 → NOT_FOUND, hash 406 → DEVICE (no remap), 400 /
403 / 409 on both (`verifies: REQ-OPS-005`). `tests/unit/test_pqc.c`:
`test_mldsa_verify_out_of_range_status` replaced by the same result set
(incl. `null` and non-JSON) plus verify 400 / 403 / 404 / 409 / 500 and sign
400 / 403 / 404 / 406 / 409 / 500 per the table;
`test_mldsa_sign_and_verify_bodies` pushes `{"verified":true}` instead of an
empty body (`verifies: REQ-OPS-008`).

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_verify_live.c` `test_sign_then_device_verify`
(:92-104): flipped bit and truncated message → VERIFY_FAILED with
`http_status` 200; add a 63-byte Ed25519 signature → VERIFY_FAILED and an
unknown-kid verify → NOT_FOUND (404) (the ECDSA legs are STEP-M14-050's).
`tests/integration/test_hmac_live.c` `test_direct_sha2_roundtrip_and_tamper`
(:102-108): flipped MAC → VERIFY_FAILED, 200; add mode-0 verifies against an
AES key → NOT_FOUND (404) and against an Ed25519 key → VERIFY_FAILED, and an
`ehem_hmac` with an unknown kid → DEVICE (406); the derived verify stays OK
(and the derived MAC still byte-matches the local HMAC over the raw ECDH
secret). The REQ-OPS-005 leg "`ehem_hmac` on a SHA1 key → DEVICE / 406"
needs type SHA1, so STEP-M14-100 adds it to this file. `tests/integration/test_pqc_live.c`
`test_mldsa_roundtrips_ctx_and_status_probe` (:158-168 bit flip, :179-182
cross-ctx) → VERIFY_FAILED with 200; add a wrong-size signature (an ML-DSA-44
signature against an ML-DSA-65 key) → VERIFY_FAILED. The ML-KEM truncated-ct
pin in the same binary (:114-118, DEVICE / 406) becomes ARG / 400 (status
reform, OAS 7147-7149) so the binary can pass; the rest of the ML-KEM 1.3.1
work is STEP-M14-220.

*Docs* — API-GUIDE crypto module rows (verify semantics); "Migrating from
1.x": the three verify calls return `EHEM_ERR_VERIFY_FAILED` for an invalid
signature / MAC (1.x: DEVICE, and EHEM_OK on fw 1.3.1). Consumers:
encedo-pkcs11 maps EHEM_OK → CKR_OK and DEVICE → CKR_SIGNATURE_INVALID
(`hem.c:1480`, `:1502`) — it maps VERIFY_FAILED → CKR_SIGNATURE_INVALID at
its pin bump (record). No new public symbol. The KNOWN-ISSUES entry "PQC
endpoint response bugs" item 2 is closed by STEP-M14-270's sweep (fixed in
1.3.1).

*Difference log* — verified:true / false on the virtual HEM for the three
endpoints; what the ML-DSA wrong-size signature returns (OAS:
verified:false); the hmac mode-0 AES-key 404.

*Size:* S.

**Definition of done**
- [ ] The three verify bindings read `verified` through one helper; the
      empty-200 detours and the ML-DSA raw-status branch deleted;
      `implements:` tags at the three functions.
- [ ] Unit: true → OK, false → VERIFY_FAILED with `http_status` 200 and the
      REQ detail, `{}` / `"true"` / `1` / `null` / empty / non-JSON 200 →
      PROTOCOL, the device statuses per the table, for each of the three
      (`verifies: REQ-OPS-003`, `REQ-OPS-005`, `REQ-OPS-008`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_crypto.c`.
- [ ] `./dev test it --virtual`: `test_verify_live`, `test_hmac_live` and
      `test_pqc_live` green with the new negative legs; no integration test
      green before this step fails after it.
- [ ] `include/ehem/crypto.h` verify docs rewritten; API-GUIDE rows and the
      "Migrating from 1.x" row written.
- [ ] REQ-OPS-003 / 005 / 008 criteria this step meets ticked with evidence
      (the ECDSA and prehash legs of REQ-OPS-003 are STEP-M14-050's, the
      SHA1 leg of REQ-OPS-005 STEP-M14-100's, the ML-DSA modes / MLDSA87 /
      cross-check legs of REQ-OPS-008 STEP-M14-220's, the physical ones
      STEP-M14-310's); difference-log rows added; TRACE regenerated.
