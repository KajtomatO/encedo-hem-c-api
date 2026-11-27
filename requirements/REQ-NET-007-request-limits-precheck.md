---
id: REQ-NET-007
title: Device request limits checked before sending (7300 B body, TLS-only paths on http://)
status: approved
priority: must
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D8 — client-side pre-validation wherever the device rejects deterministically, among them a JSON body > 7300 B and /api/keymgmt/* or /api/crypto/* on an http:// context, REQ-NET-007; decision D2 — 413 / 418 → EHEM_ERR_ARG); ARCHITECTURE.md §11 M14 phase 3 (transport); OAS 1.3.1 104 (JSON body 7300 B → 413, connection closed), 352, 9112-9113 (413 sent before the body is read), 7732-7734 (an ML-DSA-87 verify fits only about 780 B of msg), 289-296, 354, 9115-9116 (418 on every /api/keymgmt/* and /api/crypto/* endpoint over plain HTTP; all other endpoints work over HTTP), 452-463 (after the upgrade the device is wiped over plain HTTP: auth/token and POST /api/system/config work there) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.h:78 (MAX_POST_JSON_BODY = ipconfigTCP_MSS × 5), Firmware/src/api.c:1963-1965 (content_len > MAX_POST_JSON_BODY → 413), Firmware/src/api_keymgmt.c:226-235 (the bearer is checked — 401 — before the TLS check — 418) at tag 1.3.1; the M14 cross-cutting study 2026-11-26 (items body-limit-precheck-413, tls-required-418, wipe-over-plain-http; SDK src/proto_common.c:123-153 — the token is acquired before the first send —, src/context.c:62-75 — http:// accepted)
depends_on: ["REQ-NET-001", "REQ-API-004", "REQ-API-013", "REQ-AUTH-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Device request limits checked before sending

Before it acquires a token for, or sends, a device request, the SDK SHALL
refuse with `EHEM_ERR_ARG` and without any network I/O a request whose
JSON body is longer than 7300 bytes, and a request for a path under
`/api/keymgmt/` or `/api/crypto/` on a context whose base URL is
`http://`.

- **Where:** in the shared request path (`ehem_proto_request_raw`),
  before the bearer acquisition of REQ-AUTH-003, so a refused request
  costs no login and never puts a `keymgmt` / `crypto` bearer on a
  cleartext connection. It applies to device requests only (paths starting
  with `/`); the cloud legs (absolute URLs) are not device requests.
- **Body limit:** the length is the JSON body exactly as it would be sent
  (`strlen` of the built body); 7300 bytes pass, 7301 are refused. The
  detail names both numbers: "request body <n> B exceeds the device limit
  of 7300 B". The limit is an internal constant documented in
  docs/API-GUIDE.md (no public macro), and the bindings whose
  documented maxima can add up to more (`ehem_mldsa_verify` with an
  ML-DSA-87 signature and a long message; `ehem_hpke_*`; large `hkdf_args`)
  say so in their header notes.
- **TLS-only paths:** the test is the context's scheme (`http://` — the
  only other scheme `ehem_ctx_create` accepts is `https://`) and the path
  prefix. The detail reads "TLS required: the device serves /api/keymgmt/
  and /api/crypto/ only over https://". Every other device path stays
  usable over `http://` — notably `auth/token`, `GET /api/system/status` /
  `version` and `POST /api/system/config` (the wipe after the 1.3.1
  upgrade, OAS 452-463). `POST /api/system/config/attestation` with a
  `kid` is TLS-only too (OAS 293); its binding checks that itself
  (REQ-SYS-019), the shared rule does not cover it.
- A device 413 or 418 that still arrives (a device whose limit differs)
  maps to `EHEM_ERR_ARG` by REQ-API-013, with the device status in
  `http_status`; the pre-check leaves `http_status` 0.

**Rationale:** the device refuses a JSON body over 7300 B
(`MAX_POST_JSON_BODY` = 5 × 1460, Firmware/src/api.h:78) with 413 before
reading it and closes the connection (OAS 104, 9112-9113), and refuses
keymgmt and crypto over plain HTTP with 418 (OAS 289-296). Both are
deterministic, so sending is pointless; worse, the SDK today acquires the
bearer first (src/proto_common.c:141-151), and the device checks that
bearer before its TLS check (Firmware/src/api_keymgmt.c:226-235), so an
`http://` context would hand a `keymgmt` / `crypto` token to anyone on the
link before learning about the 418. The documented SDK maxima already
allow bodies over the limit (an ML-DSA-87 verify with a 2048-B message is
about 8.9 KB; OAS 7732-7734). A local check also makes the outcome
independent of whether the virtual HEM enforces either rule.

**Acceptance criteria:**
- [ ] Unit (fake transport): a device POST whose built body is 7301 B →
      `EHEM_ERR_ARG`, http_status 0, the detail with both numbers, and
      zero transport calls — no token request either; a 7300-B body is
      sent.
- [ ] Unit: `ehem_mldsa_verify` with an ML-DSA-87-sized signature and a
      2048-B message → `EHEM_ERR_ARG` with zero transport calls, on a
      context that has no cached token (the refusal comes before the
      login).
- [ ] Unit: on an `http://` context, `ehem_key_list` and `ehem_sign` (a
      `/api/keymgmt/` and a `/api/crypto/` path) → `EHEM_ERR_ARG` with the
      TLS detail and zero transport calls; on the same context
      `ehem_system_status`, the login (`auth/token`) and
      `ehem_system_wipeout`'s `POST /api/system/config` are sent.
- [ ] Unit: an absolute-URL request (a cloud leg) with a body over 7300 B
      is not refused by this rule.
- [ ] Unit: a device 413 and a device 418 → `EHEM_ERR_ARG` with
      http_status 413 / 418 (REQ-API-013 table).
- [ ] Live on the virtual HEM: `ehem_mldsa_verify` with an ML-DSA-87
      `EHEMTEST` key, a valid signature and a 2048-B message →
      `EHEM_ERR_ARG` without contacting the device (the integration test
      asserts the rc and http_status 0); cleanup per REQ-TEST-003.
- [ ] Recorded in docs/FW-1.3.1-DIFFERENCES.md: whether the virtual HEM
      exposes plain HTTP at all, and whether it answers 413 / 418 like the
      OAS (probed with a raw HTTP client, not through the SDK).
- [ ] Physical validation (STEP-M14-310): over `http://` the physical
      1.3.1 device is wiped and initialised through the SDK (the paths
      this rule leaves open), and an `ehem_key_list` on that `http://`
      context is refused locally.
