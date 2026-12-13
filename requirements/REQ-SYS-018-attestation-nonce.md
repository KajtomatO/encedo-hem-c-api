---
id: REQ-SYS-018
title: Attestation bound to a caller nonce (GET /attestation/{nonce})
status: verified
priority: should
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-260 done): approved → implemented — every criterion but the physical one ticked (9ed8346: ehem_system_attestation_nonce, 32..64 B pre-validated, unpadded base64url in the path, the genuine prefix echo checked; test_attest.c / test_config_live with random 32- and 64-byte challenges on the virtual HEM, both backends); the physical criterion is carried by STEP-M14-310. Rev 1: 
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
- [x] Unit (fake transport, STEP-M14-260): a 32-byte and a 64-byte
      challenge produce `/api/system/config/attestation/<43 chars>` and
      `…/<86 chars>` — unpadded base64url, no `+`, `/` or `=`, byte-exact
      against a reference encoding; the request declares scope
      `system:config`. — 2026-11-27 (STEP-M14-260): tests/unit/test_attest.c
      `test_nonce_paths` on every build (`./dev ci` gcc / clang, `./dev ci
      --openssl` gcc / clang, `./dev test asan`) — the pattern 0xA2 + i of
      32 and 64 bytes → the exact paths against base64url references made
      offline with python (`-` and `_` in both, no `+` / `/` / `=`, 43 / 86
      characters), GET with no body, a bearer; the login's eJWT `scope`
      claim is `"system:config"`, one login for both calls;
      `test_nonce_oas_example` — the 32 bytes of the OAS 1.3.1 example
      (9005) → its segment `0_Q1mVz…`, the example reply (2928-2931)
      verbatim; `test_nonce_statuses` — 48 bytes → 64 characters;
      `test_nonce_needs_session` (2026-11-28 fixer) — a never-logged-in
      context: this call and the nonce-less GET → `EHEM_ERR_AUTH_EXPIRED`
      naming `system:config`, http_status 0, `*out` NULL, nothing sent, no
      login — the SDK has no tokenless GET, also where the device would
      answer one (before its initialisation). Mutation (scratchpad
      step-m14-260/fix/mut/): the GET sent with the any-token posture —
      killed.
- [x] Unit: `nonce_len` 31 and 65, a NULL `nonce`, NULL `out` and NULL
      `ctx` → `EHEM_ERR_ARG` with zero transport calls. — 2026-11-27
      (STEP-M14-260): `test_nonce_guards` — `nonce_len` 0, 31 and 65 (the
      detail "32..64"), NULL `nonce`, NULL `out` ("system/config/
      attestation"), NULL `ctx` (bare ARG) → `EHEM_ERR_ARG`; each refusal
      replaces a stale device 500 (http_status 0, no payload), `*out` NULL,
      no request and no login. Mutations (scratchpad step-m14-260/mut/,
      re-run on the fixed tree in step-m14-260/fix/mut/): `nonce_len` 31
      accepted; a NULL `nonce` refused before `*out` is cleared (killed
      since the 2026-11-28 fix re-seeds `*out` before that call) — each
      killed.
- [x] Unit: a reply whose `genuine` begins with the encoded challenge and
      a `.` and has four segments → `EHEM_OK` with the REQ-SYS-011 members
      filled; a `genuine` without the prefix, with another nonce, or with
      three segments → `EHEM_ERR_PROTOCOL` and `*out` NULL. — 2026-11-27
      (STEP-M14-260): `test_nonce_paths` (crt / csr / key / genuine filled
      for both shapes) and `test_nonce_unbound` — the nonce-less token,
      another challenge (the OAS one), the challenge followed by one more
      character, three and five segments, an empty middle segment, an
      empty last segment and the bare challenge → `EHEM_ERR_PROTOCOL` / 200
      "genuine token is not bound to the sent nonce", `*out` NULL; a reply
      without `genuine` → PROTOCOL naming it. Mutations: the prefix check
      dropped, the four-segment rule dropped, the binding check not called
      — each killed.
- [x] Unit: 409 → `EHEM_ERR_STATE`; 400 → `EHEM_ERR_ARG` (http_status
      400); 500 `atecc_5` → `EHEM_ERR_DEVICE` with the tag in
      `device_payload`. — 2026-11-27 (STEP-M14-260): `test_nonce_statuses`
      — each with its http_status, `atecc_5` exactly in `device_payload`,
      `*out` NULL.
- [x] include/ehem/system.h and docs/API-GUIDE.md document the function,
      the two constants, the token format and how a verifier checks SIG
      (docs_coverage gate). — 2026-11-27 (STEP-M14-260): system.h
      `EHEM_ATTEST_NONCE_MIN` / `_MAX` and `ehem_system_attestation_nonce`
      (the path encoding, the binding check and its detail, the statuses,
      the 166-character note for provisioning), the `ehem_attestation_info`
      comment (the bound token `<nonce>.<SKID>.<TS>.<SIG>`, SIG over
      SHA-256 of `<nonce>.<SKID>.<TS>`, checked with the P-256 key of
      `crt_b64` / `csr_b64`); the API-GUIDE `<ehem/system.h>` row for the
      three symbols; docs_coverage and export_symbols
      (`ehem_system_attestation_nonce` in exports_baseline_2.0.txt) green.
- [x] Live on the virtual HEM (`./dev test it --virtual`;
      tests/integration/test_config_live.c): random 32- and 64-byte
      challenges → `EHEM_OK`, `genuine` begins with the encoded challenge,
      its last segment decodes to 64 bytes; the shape (crt / csr / key)
      matches the nonce-less call's; differences are logged in
      docs/FW-1.3.1-DIFFERENCES.md. — 2026-11-27 (STEP-M14-260): new
      `test_attestation_nonce_live` on `Encedo nGINE FW v1.3.1-sim`, under
      the hem.lock — alone on wolfSSL 5.6.6 (22:56:48-22:57:00Z) and
      OpenSSL 3.0.13 (22:58:22-22:58:32Z), and in both full suites
      (`EHEM_TEST_REPEAT=1 ./dev test it --virtual` 23:00:19-23:15:37Z and
      `--openssl` 23:15:37-23:29:44Z, 28 / 28 each). Challenges from
      `ehem_random` (32 / 64 bytes) encoded by a local reference encoder
      (43 / 86 characters): `EHEM_OK`; `genuine` begins with that segment
      and a dot, 4 segments, 178 / 221 characters, SIG 64 bytes; the SKID
      segment equal to the nonce-less call's, the shape `crt` only as
      there and the `crt` string identical. The rows: the 2026-11-27
      `GET /api/system/config/attestation/{nonce}` row (matches the OAS)
      and the STEP-M14-260 run.
- [x] Physical validation (STEP-M14-310): the same live test on the
      physical PPA after its 1.3.1 upgrade (ATECC signer).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA on fw 1.3.1: test_attestation_nonce_live
      passed. For 32 B and 64 B challenges, genuine had 4 segments with the
      challenge prefix echoed (43 / 86 chars) and SIG 64 bytes. The SKID and
      the crt material equal the nonce-less call's, so the PPA's ATECC signer
      is used.
