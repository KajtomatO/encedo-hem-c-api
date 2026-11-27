---
id: REQ-SYS-018
title: Attestation bound to a caller nonce (GET /attestation/{nonce})
status: approved
priority: should
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D17 — new `ehem_system_attestation_nonce` with a 32..64-byte challenge, base64url in the path, the genuine prefix checked; decision D11 — GET attestation keeps the scope `system:config`; decision D8 — nonce / challenge lengths pre-validated; decision D3 — attestation verification helpers stay in BACKLOG.md; decision D2 — device status mapping, REQ-API-013); ARCHITECTURE.md §11 M14 phase 4 ("POST attestation and GET with a nonce"); OAS 1.3.1 252-257 (GET attestation needs any valid token), 398-400 (the `/<nonce>` segment is new; both builds), 2610-2612 (prefix route: anything after `/` is the nonce), 2891-2966 (`GET /api/system/config/attestation/{nonce}`: same handler, access and fields as the nonce-less GET, `genuine` = `<nonce>.<SKID>.<TS>.<SIG>` with SIG raw r‖s over SHA-256 of `<nonce>.<SKID>.<TS>` 2897-2903, provisioning refuses a nonce-bound token 2905-2907, the whole path remainder is the nonce 2909-2911, check order 2913-2914, 400 rules 2932-2937, 409 2944-2948, 500 tags 2952-2963), 8993-9006 (`SystemAttestationNonce`: unpadded base64url, 32..64 B, 43..86 chars, a length of 1 mod 4 invalid), 10735-10743 (`genuine` with a nonce) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3558-3565 (PPA: the path nonce decoded, 32..64 B) and :3665 (`atecc608_attestation_token_ts_nonce`), :3719-3723 (EPA: the same) and :3750 (`epa_att_genuine` with the nonce) at tag 1.3.1; the M14 system study 2026-11-26 (item attestation-get-nonce; design question 7 — a separate function, the SDK checks the prefix echo; ehem_tls_recover keeps the nonce-less form)
depends_on: ["REQ-SYS-011", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Attestation bound to a caller nonce (GET /attestation/{nonce})

The SDK SHALL provide `ehem_system_attestation_nonce(ctx, nonce,
nonce_len, &out)` over `GET /api/system/config/attestation/{nonce}`,
sending the caller's 32..64-byte challenge as unpadded base64url and
returning the reply as `ehem_attestation_info` only when its `genuine`
token begins with that encoded challenge followed by a dot.

- **Public surface:** `#define EHEM_ATTEST_NONCE_MIN 32`, `#define
  EHEM_ATTEST_NONCE_MAX 64`, `EHEM_API ehem_rc
  ehem_system_attestation_nonce(ehem_ctx *ctx, const uint8_t *nonce,
  size_t nonce_len, ehem_attestation_info **out);` — the result type and
  `ehem_attestation_free` are REQ-SYS-011's (`crt_b64`, `csr_b64`,
  `key_b64`, `genuine`).
- **Path:** `/api/system/config/attestation/` followed by the RFC 4648 §5
  base64url encoding of the `nonce_len` bytes without padding (43..86
  characters, canonical trailing bits — the SDK encoder produces nothing
  else, OAS 8993-9006).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; decision D8): NULL
  `ctx`, `nonce` or `out`; `nonce_len` outside 32..64.
- **Auth:** scope `system:config` (decision D11 — the same request and
  token as `ehem_system_attestation`; the device accepts any valid token
  on an initialised device and none on one that is not, OAS 252-257).
- **Reply:** parsed exactly as REQ-SYS-011 (the shapes per build;
  `genuine` required). The bound token is `<nonce>.<SKID>.<TS>.<SIG>` —
  the nonce exactly as sent, SKID and TS as in the nonce-less form, SIG
  the raw ECDSA P-256 `r ‖ s` (64 bytes, standard base64) over SHA-256 of
  the text `<nonce>.<SKID>.<TS>` (OAS 2897-2903). The SDK checks that
  `genuine` starts with the encoded challenge plus `.` and has four
  dot-separated non-empty segments; otherwise `EHEM_ERR_PROTOCOL` ("genuine
  token is not bound to the sent nonce"), and `*out` stays NULL.
- **No verification:** the SDK does not verify SIG against `crt` /
  `csr` (attestation verification helpers are BACKLOG.md, decision D3);
  the header states how a verifier does it.
- **Statuses** (REQ-API-013; OAS 2913-2914, 2932-2963): 409 (software
  install or disk format busy, an FLS state, or EPA without an
  attestation key) → `EHEM_ERR_STATE`; 400 (a nonce segment the device
  rejects — the SDK's encoding cannot produce one) → `EHEM_ERR_ARG`;
  401 → the auth path; 500 with a bare `atecc_1` … `atecc_5` tag →
  `EHEM_ERR_DEVICE` with the tag in `device_payload`.
- **Not for provisioning:** `POST /api/system/config/provisioning` and
  the Encedo provisioning cloud take the nonce-less token (a bound token
  is at least 166 characters, over the 150 provisioning accepts — OAS
  2905-2907); `ehem_tls_recover` (REQ-SYS-013) keeps using
  `ehem_system_attestation`.

**Rationale:** the nonce-less `genuine` token is signed over the device
time alone, so anyone who saw one can replay it within its validity; a
token bound to a verifier-chosen challenge proves freshness (DEV-474;
OAS 398-400, 2891-2966). The user chose a separate function over extra
arguments on `ehem_system_attestation` and asked for the prefix check
(D17, the study's design question 7): a reply whose token is not bound to
the challenge sent would defeat the purpose silently. The path form,
lengths and alphabet are the device's (OAS 8993-9006; api_system.c
:3558-3565, :3719-3723), so a local length check spares a request the
device would refuse with 400.

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-260): a 32-byte and a 64-byte
      challenge produce `/api/system/config/attestation/<43 chars>` and
      `…/<86 chars>` — unpadded base64url, no `+`, `/` or `=`, byte-exact
      against a reference encoding; the request declares scope
      `system:config`.
- [ ] Unit: `nonce_len` 31 and 65, a NULL `nonce`, NULL `out` and NULL
      `ctx` → `EHEM_ERR_ARG` with zero transport calls.
- [ ] Unit: a reply whose `genuine` begins with the encoded challenge and
      a `.` and has four segments → `EHEM_OK` with the REQ-SYS-011 members
      filled; a `genuine` without the prefix, with another nonce, or with
      three segments → `EHEM_ERR_PROTOCOL` and `*out` NULL.
- [ ] Unit: 409 → `EHEM_ERR_STATE`; 400 → `EHEM_ERR_ARG` (http_status
      400); 500 `atecc_5` → `EHEM_ERR_DEVICE` with the tag in
      `device_payload`.
- [ ] include/ehem/system.h and docs/API-GUIDE.md document the function,
      the two constants, the token format and how a verifier checks SIG
      (docs_coverage gate).
- [ ] Live on the virtual HEM (`./dev test it --virtual`;
      tests/integration/test_config_live.c): random 32- and 64-byte
      challenges → `EHEM_OK`, `genuine` begins with the encoded challenge,
      its last segment decodes to 64 bytes; the shape (crt / csr / key)
      matches the nonce-less call's; differences are logged in
      docs/FW-1.3.1-DIFFERENCES.md.
- [ ] Physical validation (STEP-M14-310): the same live test on the
      physical PPA after its 1.3.1 upgrade (ATECC signer).
