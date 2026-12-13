---
id: REQ-SYS-011
title: Binding for /api/system/config/attestation — device attestation material
status: verified
priority: should
revision: 8   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 7: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 6: 2026-11-27 (STEP-M14-260 done): needs-reverify → implemented — every rev-5 criterion but the physical one ticked (9ed8346: csr_pem renamed csr_b64, every build, 409 → STATE, the 500 atecc_N tag kept, the OAS ppaDiag / epaDiag examples in test_config.c; test_config_live on the virtual HEM, both backends); the physical criterion (the crt shape with the ATECC identity on the upgraded PPA) is carried by STEP-M14-310. Rev 5: 2026-11-26 (M14): MEANING CHANGE — the route exists on every build (PPA and, since DEV-505, EPA — signer the EPA attestation key, 409 without it); the CSR member is renamed `csr_pem` → `csr_b64` (standard base64 DER PKCS#10 v1, as the device always sent it; decision D17); the `genuine` token's signature is raw r‖s; the 1.3.1 statuses map by REQ-API-013 (409 busy / FLS / no EPA key → EHEM_ERR_STATE); the "PPA-only, EPA 404" text and the fw 1.2.2 live records move to History; verified → needs-reverify until STEP-M14-260 is done
source: ARCHITECTURE.md §11 (M7: system group); encedo-hem-api-doc system/config-attestation.md, system/config-provisioning.md (provisioning EXCLUDED — factory-only, 403 once initialised); encedo_firmware api_system.c:2285 api_get_system_config_attestation (fw v1.2.2); approved 2026-07-17; rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D17 (`ehem_attestation_info.csr_pem` renamed `csr_b64`, base64 DER), D11 ("GET attestation keeps system:config"), D6 (ECDSA signatures raw r‖s) and D2 (device status mapping, REQ-API-013) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 4 ("POST attestation and GET with a nonce") — the companion bindings REQ-SYS-018 / REQ-SYS-019; OAS 1.3.1 252-257 (GET attestation needs any valid token, no scope), 398-400 (both attestation routes also on EPA), 436 (genuine token raw r‖s), 2561-2688 (`GET /api/system/config/attestation`: build table 2571-2580, PPA / EPA material 2582-2597, access 2599-2601, check order 2603-2608, prefix route 2610-2612, `genuine` format 2614-2619, 404 2655-2659, 409 2660-2666, 500 tags 2670-2685) and 10707-10743 (`SystemAttestationGetReply`: `csr` "standard base64 DER PKCS#10 v1 CSR (not PEM)" 10719-10728, `genuine` 10735-10743) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:3510 (PPA `api_get_system_config_attestation`) and :3696 (EPA, DEV-505: 409 without the attestation key) at tag 1.3.1; the M14 system study 2026-11-26 (item attestation-get; design question 6 — the CSR was base64 DER on 1.2.2 as well, `atecc608a_gen_csr` Base64_Encode_NoNl of the DER; SDK src/proto_system.c:879-927, include/ehem/system.h:381-395); baseline run 2026-11-26 on the virtual HEM (attestation returned the provisioned `crt` shape, issuer "Encedo EPA Custody CA"; test_attestation_live passes)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-SYS-006", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/system/config/attestation — device attestation material

The SDK SHALL provide `ehem_system_attestation(ctx, &out)` over
`GET /api/system/config/attestation`, returning the device's attestation
material in a caller-owned struct with nullable variant fields.

- **Builds and shapes** (rev 5, tolerant parse; OAS 2571-2597): every
  build answers — PPA signs with ATECC608 slot 0, EPA (since DEV-505)
  with the EPA attestation key derived from the bootstrap `att`:
  - PPA, chip provisioned (the normal path): `{crt, genuine}` — `crt` is
    the base64-DER device certificate, inspectable with the existing
    public `ehem_cert_inspect` (REQ-SYS-006);
  - PPA, chip not provisioned: `{csr, key, genuine}` — `csr` the
    standard base64 DER PKCS#10 v1 CSR for the slot-0 key, `key` the
    base64-DER SubjectPublicKeyInfo of the slot-1 attestation key;
  - EPA: `{crt, genuine}` when the HEM attestation certificate is known,
    otherwise `{csr, genuine}` — never `key`;
  - DIAG builds add `csr` (PPA also `key`) next to `crt`.
  The struct exposes `crt_b64`, `csr_b64` (rev 5: renamed from
  `csr_pem`, decision D17 — the CSR is base64 DER, never PEM, OAS
  10719-10728), `key_b64` (each NULL when absent) and `genuine` (always
  present; missing → `EHEM_ERR_PROTOCOL`). The rename is listed in
  docs/API-GUIDE.md "Migrating from 1.x".
- **`genuine`** (no nonce): `<SKID>.<TS>.<SIG>` — SKID = base64 SHA-1 of
  the signing public key `04‖X‖Y`, TS = base64 of the decimal string
  "device time + 60", SIG = base64 of the raw ECDSA P-256 `r ‖ s`
  (64 bytes) over SHA-256 of that decimal TS string (OAS 2614-2619; raw
  since 1.3.0, DEV-484 — was DER). It verifies with the public key of
  `crt` (or `csr`); the SDK passes it through verbatim and does not
  verify it (verification helpers are BACKLOG.md, decision D3). The
  nonce-bound form is REQ-SYS-018; `ehem_tls_recover` (REQ-SYS-013) uses
  this nonce-less form, the one provisioning accepts.
- **Auth:** an initialised device accepts any valid bearer, no scope check
  (OAS 252-257, 2599-2600); a device that is not initialised needs none.
  The SDK requests `system:config` (D11: same choice and rationale as
  REQ-SYS-007, shares that token).
- **Errors** (REQ-API-013; OAS 2603-2608): 409 → `EHEM_ERR_STATE` —
  software install or disk format busy, an FLS state, or (EPA) no
  attestation key; 500 with a bare `atecc_1` … `atecc_5` tag (PPA
  secure-element step failed; not JSON) → `EHEM_ERR_DEVICE` with the tag
  preserved in `device_payload`; 500 with an empty body →
  `EHEM_ERR_DEVICE`; 404 only for a path that is neither the route nor
  route + `/…` (not produced by the SDK).
- *(Re-dispositioned 2026-08-07 (user decision: provisioning moves to
  milestone M11) and again 2026-10-07 (user decision: M11 retired,
  provisioning parked in `BACKLOG.md`) — the exclusion below is not
  permanent, but the factory-context caveats it records still hold.)*
- **`POST /api/system/config/provisioning` is deliberately NOT bound:**
  factory-first-run-only (403 on any initialised device, one-shot per
  ATECC608) — zero consumer value for an SDK client; recorded here so
  the M9 sweep doesn't re-litigate it. (Still in BACKLOG.md for 2.0.0,
  decision D3.)

**Rationale:** M7 milestone "remaining system group". Attestation lets a
consumer prove device genuineness (CC-evaluation material); the cert
path reuses the REQ-SYS-006 inspection surface rather than growing a new
ASN.1 seam.

**Revision 5 (2026-11-26, M14 — firmware 1.3.1):** DEV-505 brought the
route to EPA (OAS 398-400, 2571-2597), so "PPA-only; absent route → 404"
no longer holds: an EPA answers with its own attestation key, or 409
when it has none. The 1.x member name `csr_pem` was wrong from the start
— the device sends base64 DER (OAS 10719-10728), and so did 1.2.2
(`atecc608a_gen_csr` base64-encodes the DER despite its "PEM" comment,
per the system study) — and 2.0.0 is the place to fix it (D17, design
question 6). The `genuine` signature became raw `r ‖ s` (DEV-484, OAS
436), matching decision D6 for every ECDSA signature the SDK handles.
The route is now a prefix route whose `/<nonce>` form binds the token to
a caller challenge (REQ-SYS-018), and `POST` on the same path issues a
signed attestation JWT (REQ-SYS-019). The 1.2.2 live records stay below
(fw 1.2.2, history).

**Acceptance criteria:**
- [x] Rev 5 (unit, tests/unit/test_config.c): the OAS `ppaDiag` example
      (crt + csr + key + genuine) parses with `csr_b64` and `key_b64` set;
      a `{crt, genuine}` fixture → `csr_b64` / `key_b64` NULL; the OAS
      `epaDiag` example (crt + csr, no key) parses; absent `genuine` →
      `EHEM_ERR_PROTOCOL`; the request declares scope `system:config`.
      — 2026-11-27 (STEP-M14-260): `test_attestation_both_shapes` on every
      build (`./dev ci` gcc / clang, `./dev ci --openssl` gcc / clang,
      `./dev test asan`) — the OAS 1.3.1 `ppaDiag` (2636-2639) and `epaDiag`
      (2643-2645) examples verbatim (checked byte for byte against the OAS
      lines): `crt_b64` / `csr_b64` / `key_b64` / `genuine` equal to the
      members, `epaDiag` `key_b64` NULL; a `{crt, genuine}` reply → both
      NULL; a fresh-chip `{csr, key, genuine}` → `crt_b64` NULL; GET with no
      body to the exact route, a bearer sent, one login for all; a device
      403 names "declared scope 'system:config'". `test_attestation_errors`:
      a reply without `genuine` → `EHEM_ERR_PROTOCOL` naming it, `*out`
      NULL. No code, header or test names `csr_pem` any more (`git grep`,
      and grep over the two new test files: the API-GUIDE migration row,
      the 2026-11-27 GET attestation row of docs/FW-1.3.1-DIFFERENCES.md,
      one source comment and the requirement / step records only).
- [x] Rev 5 (unit): 409 → `EHEM_ERR_STATE`; 500 body `atecc_1` →
      `EHEM_ERR_DEVICE` with the tag in `device_payload`; 500 empty →
      `EHEM_ERR_DEVICE`. — 2026-11-27 (STEP-M14-260):
      `test_attestation_errors` — an empty 409 → `EHEM_ERR_STATE` / 409;
      the bare `atecc_1` 500 → `EHEM_ERR_DEVICE` / 500 with
      `device_payload` exactly `atecc_1`; an empty 500 → `EHEM_ERR_DEVICE`
      / 500; `*out` NULL each time (a pre-set pointer cleared). Mutation
      (scratchpad step-m14-260/mut/): dropping the `csr` member parse —
      killed.
- [x] Rev 5: include/ehem/system.h names `csr_b64` (base64 DER PKCS#10)
      and documents both builds, the `genuine` format with raw `r ‖ s`,
      the 409 causes and the `atecc_N` tags; no "PEM", "PPA-only" or
      "EPA 404" text is left; docs/API-GUIDE.md "Migrating from 1.x"
      lists the rename. — 2026-11-27 (STEP-M14-260): the attestation
      section of system.h — the per-build table (PPA provisioned / not /
      DIAG, EPA certificate known / not / DIAG: crt / csr / key and the
      signer), `csr_b64` "standard base64 DER PKCS#10 (version 0) … no
      armour lines", `genuine` with and without the nonce (SKID, TS, SIG raw
      r||s 64 bytes, what a verifier checks), 409 = busy / FLS / EPA without
      its attestation key, the `atecc_1` … `atecc_5` tags, plain HTTP
      allowed; `grep -i 'pem\|PPA-only\|404'` on system.h finds nothing.
      API-GUIDE: the `ehem_system_attestation` row (every build), the
      "Migrating from 1.x" row `ehem_attestation_info.csr_pem` → `csr_b64`
      with the EPA / 409 / raw-SIG outcomes; docs_coverage green.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_config_live.c `test_attestation_live` →
      `EHEM_OK`; the shape (crt / csr / key) is printed and recorded in
      docs/FW-1.3.1-DIFFERENCES.md; `genuine` has three dot-separated
      segments whose last decodes to exactly 64 bytes (raw `r ‖ s`); with
      `crt` present `ehem_cert_inspect` parses it; the 1.x "404 → EPA skip"
      branch becomes a note for a 409. — 2026-11-27 (STEP-M14-260):
      `Encedo nGINE FW v1.3.1-sim` (`PPA rev 2.2`, after the lead's 17:19Z
      re-initialisation), under the hem.lock: the binary alone on the
      wolfSSL 5.6.6 build (22:56:48-22:57:00Z) and the OpenSSL 3.0.13 build
      (22:58:22-22:58:32Z), and in `EHEM_TEST_REPEAT=1 ./dev test it
      --virtual` (wolfSSL 23:00:19-23:15:37Z, 28 / 28) and `--openssl`
      (23:15:37-23:29:44Z, 28 / 28). Each time `EHEM_OK`, shape printed
      `crt` present, `csr_b64` / `key_b64` absent (the provisioned shape);
      the `crt` parsed by `ehem_cert_inspect` (serial `02`, a `#<serial
      hex>` subject CN, valid 2026-11-08 .. 2029-11-07; the issuer, read
      offline, still `Encedo EPA Custody CA`); `genuine` 134 characters, 3
      segments, SIG 64 bytes (a local decoder). A 409 is now a printed note
      and a skip (`attestation_or_skip`); the 404 branch is gone. Recorded in
      docs/FW-1.3.1-DIFFERENCES.md (the 2026-11-27 GET row, the
      STEP-M14-260 run).
- [x] Physical validation (STEP-M14-310): on the physical PPA after its
      1.3.1 upgrade, the `crt` shape with the ATECC device identity; the
      `genuine` SIG is 64 bytes.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA rev 2.2 on fw 1.3.1: test_attestation_live
      passed. Shape crt present, csr_b64 and key_b64 absent. The crt leaf
      parsed with ehem_cert_inspect, and its subject CN is the '#'-prefixed
      ATECC608 serial form (the device identity; printed, not asserted).
      genuine: 3 segments, SIG 64 bytes (raw r||s).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): both shapes parsed (crt-variant,
      csr-variant); absent `genuine` → `EHEM_ERR_PROTOCOL`; 500 body
      `"atecc_1"` lands in last-error detail; 404/409 mapping.
- [x] Live (2026-07-18): `crt` variant returned (provisioned device,
      PPA build — route present); `ehem_cert_inspect` parsed the leaf:
      serial `8E`, subject CN `#0123fd3c60540abbee` (the ATECC device
      identity); `genuine` non-empty.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-18):** the attestation cert is a
      DIFFERENT identity from the TLS chain (device-id CN + serial 8E vs
      the my.ence.do ZeroSSL leaf) — consumers must not conflate the
      two; the attestation cert proves hardware genuineness, the TLS
      cert proves endpoint identity.
- [x] Record of the 1.x text replaced at rev 5: "returning the ATECC608
      attestation material"; "fresh chip: `{csr, key, genuine}` — PEM CSR
      + base64-DER attestation public key. The struct exposes `crt_b64`,
      `csr_pem`, `key_b64` …"; "PPA-only; absent route → 404 →
      `EHEM_ERR_NOT_FOUND`, tests skip"; "Errors: 409 (install busy /
      fls_state) → `EHEM_ERR_DEVICE`; 500 with `"atecc_N"` body
      (secure-element I/O failure) → `EHEM_ERR_DEVICE` with the body
      preserved in detail".
