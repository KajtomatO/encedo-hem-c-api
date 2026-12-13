---
id: REQ-SYS-004
title: Binding for /api/system/config — read config and install a TLS certificate
status: implemented
priority: must
revision: 8   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 7: 2026-11-27 (STEP-M14-080 done): needs-reverify → implemented — devid removed, the new optional fields, canonical chains — unit and virtual-HEM criteria ticked (5008dc6); the physical criterion is carried by STEP-M14-310. Rev 6: 2026-11-27 (STEP-M14-080): record only — `ehem_cert_inspect` (REQ-SYS-006) applies the install's canonical chain reading (CR / LF / space removed, then strict; refusal EHEM_ERR_PROTOCOL), recorded under "Certificate install" (status unchanged). Rev 5: 2026-11-26 (M14): MEANING CHANGE — the required core of ehem_system_config is `hostname` + `user` (`devid` was removed from the device in 1.3.0 and is removed from ehem_config_info; decisions D1 / D17); ehem_config_info gains `has_policy` / `policy` (EHEM_POLICY_* bitmask), `eid_sign`, `has_http_dosprot_mode` / `http_dosprot_mode`; ehem_system_config_install_cert canonicalises the chain (CR / LF / space stripped, then strict base64, else EHEM_ERR_ARG without I/O; decision D26); the 1.3.1 statuses (400 with an empty body → EHEM_ERR_ARG, 409 busy → EHEM_ERR_STATE) replace the 1.x error criterion; a **Rationale** heading is added over the existing M2-scope text (editorial); the fw 1.2.2 live record moves to History; verified → needs-reverify until STEP-M14-080 is done
source: user decision 2026-07-16 (cert-install tooling); approved 2026-07-16; encedo-hem-api-doc system/config.md; live remediation 2026-07-16 (config tls.crt install verified working on fw v1.2.2); rev 2 = M9 sweep records (2026-08-06); rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D1 (public fields the 1.3.1 device no longer returns are removed — `ehem_config_info.devid`), D17 (ehem_config_info: devid removed; has_policy / policy with EHEM_POLICY_*, eid_sign, has_http_dosprot_mode / http_dosprot_mode; required core = hostname + user), D9 (the EHEM_POLICY_* constants shared with ehem_init_params, REQ-AUTH-011), D26 (install-cert chains canonicalised: strip CR / LF / space, then strict) and D2 (device status mapping, REQ-API-013) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 2 ("`ehem_system_config` without `devid`") and phase 3; OAS 1.3.1 437 (`devid` removed), 2038-2153 (`GET /api/system/config`: access — a valid token in every state, exact scope `system:config`, `logger:get` or `auth:ext:pair`, any role, 409 busy — 2048-2052, check order 2054-2055, the single-use `nonce` side effect 2057-2058, `devid` removed / `instanceid` 2061-2063, examples `ppa` 2078-2104 and `epa` 2105-2127), 2155-2168 (`POST`: 409 busy first, no FLS check), 2230-2241 (Mode 2 access and check order), 2280-2306 (TLS import: empty-body 400 / 500, certificate-only mode, the check, `reboot_required`, PPA `/tmp/tls.crt`), 2455-2466 (400 causes), 2518-2529 (409), 10322-10420 (`SystemConfigReply`: required list 10325, `instanceid` 10333-10339, `eid_sign` 10344-10347, limits 10348-10359, `policy` 10372-10377, `http_option_dosprot_mode` 10395-10399), 10285-10287 (the check-in `newcrt` claim: CR / LF tolerated), 10451-10459 (`crt` strict base64, the 7300-B body limit ≈ 5460 B DER) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:1220 (`api_get_system_config`), :1270 (DEV-505: `devid` removed), :1282-1293 (`eid_sign`, `user`, `hostname`, the policy booleans, `policy`), :1354 (`api_post_system_config`) at tag 1.3.1; the M14 system study 2026-11-26 (items config-get-devid, config-get-new-fields, config-install-cert, config-post-unbound; design questions 1, 2, 3, 18; SDK src/proto_system.c:563-631 requires `devid` at :575-578); baseline run 2026-11-26 on the virtual HEM (test_config_live fails: "system/config: missing required field 'devid'"; the reply carried iat, uts, instanceid, eid, eid_sign, user, email, hostname, dnsd, trusted_ts, trusted_backend, allow_keysearch, `policy: []`, origin, ctx, ip, http_option_hsts, http_option_dosprot_mode 0, genuine_id, storage_mode, storage_disk0size, storage_capacity, spk, nonce — root cause 5; finding N7)
depends_on: ["REQ-AUTH-003", "REQ-API-005", "REQ-SYS-003", "REQ-API-013", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/system/config — read config and install a TLS certificate

The SDK SHALL provide, for an initialised device (scope `system:config`):

1. `ehem_system_config(ctx, &out)` — `GET /api/system/config` parsed into a
   typed, caller-owned struct (tolerant parsing per ARCHITECTURE §6:
   required core fields `hostname`, `user`; everything else optional with
   `has_*`/NULL conventions; unknown fields ignored).
2. `ehem_system_config_install_cert(ctx, crt_b64)` —
   `POST /api/system/config` with body `{"tls":{"crt":"<base64 DER
   chain>"}}` (the cert-only variant: replaces the stored certificate,
   keeps the stored private key), the chain sent in canonical form (CR,
   LF and space removed, then strict padded base64). Returns the parsed
   `{updated, reboot_required}` so callers know a reboot must follow.

**Config read (rev 5, firmware 1.3.x — OAS 2038-2153, 10322-10420):**
- **`devid` is gone** (removed from the device in 1.3.0, PPA and EPA —
  OAS 437, 2061-2063; api_system.c:1270): `ehem_config_info.devid` is
  removed (D1, D17; listed in docs/API-GUIDE.md "Migrating from 1.x"),
  and a `devid` in a reply is ignored like any unknown field.
  `instanceid` (a UUID derived from the device key, present only on an
  initialised device) is the device identity and stays an optional
  string.
- **Required core** `hostname`, `user` — the two the firmware always
  emits (api_system.c:1286-1288); the OAS lists many more as required
  (OAS 10325), the SDK keeps them optional (design question 2).
- **New optional members** (D17): `bool has_policy; unsigned policy;` — the
  device policy array (`raw_ecdh_enabled`, `pubkey_in_search`,
  `pubkey_in_list`; set once at `auth/init`, read-only — OAS 10372-10377)
  as the bitmask `EHEM_POLICY_RAW_ECDH_ENABLED 0x1u`,
  `EHEM_POLICY_PUBKEY_IN_SEARCH 0x2u`, `EHEM_POLICY_PUBKEY_IN_LIST 0x4u`
  (the constants shared with `ehem_init_params.policy`, REQ-AUTH-011);
  `[]` → `has_policy` true and 0; an unknown name is ignored; a
  non-array → `has_policy` false. `char *eid_sign` — base64 of the
  device's Ed25519 identity key, the same key `ehem_logger_key` exports
  (REQ-SYS-009). `bool has_http_dosprot_mode; int64_t
  http_dosprot_mode;` (0 = off, 1..4 = header block time limit in s).
  `spk` and `nonce` stay unsurfaced (no passphrase-change binding in
  2.0.0 — BACKLOG.md, D3).
- **Side effect:** every call issues a fresh single-use 32-byte `nonce`
  on the device (15 min) — documented in the header (OAS 2057-2058).
- **Access:** a valid token in every device state; exact scope
  `system:config`, `logger:get` or `auth:ext:pair`, any role (OAS
  2048-2052). The SDK keeps requesting `system:config`.

**Certificate install (rev 5):**
- **Canonical chain** (decision D26): the SDK removes every CR, LF and
  space from `crt_b64`, then requires strict standard base64 (padded,
  canonical, non-empty) — otherwise `EHEM_ERR_ARG` with no network I/O;
  the canonical string is what the body carries (the device demands
  strict base64, OAS 10451-10455). A chain whose body would exceed
  7300 B (about 5460 B of DER, OAS 10455-10458) is refused by
  REQ-NET-007.
  *(Record, rev 6 — 2026-11-27, STEP-M14-080: `ehem_cert_inspect`
  (REQ-SYS-006) reads its chain with this same canonical reading — CR,
  LF and space removed, then strict padded base64 — so a chain it reads
  is one the install accepts (the D26 plan of STEP-M14-080); its refusal
  stays `EHEM_ERR_PROTOCOL`, so an unpadded or non-canonical string that
  1.x inspected is now `EHEM_ERR_PROTOCOL`, listed in docs/API-GUIDE.md
  "Migrating from 1.x".)*
- **Access:** exact scope `system:config` and role `U` or `M`; an
  external-authenticator bearer gets 403 (OAS 2232-2233).
- **Outcome:** 200 `{updated:true, reboot_required:true}`; a certificate
  identical to the stored one counts as imported; the HTTPS server uses it
  after a reboot (`ehem_system_reboot`); a PPA also rewrites
  `/tmp/tls.crt` (OAS 2294-2306).
- **Statuses** (REQ-API-013): 400 — not a certificate, issued for another
  host name, not matching the stored key, or no stored TLS key — arrives
  with an **empty** body (OAS 2280-2282, 2455-2466) → `EHEM_ERR_ARG`,
  http_status 400, `device_payload` NULL; 409 — software install or disk
  format busy (empty body), or a concurrent configuration save
  (`{"updated":false}`, the certificate stays imported; repeat) →
  `EHEM_ERR_STATE`; 500 (import failure, empty body) → `EHEM_ERR_DEVICE`;
  403 → `EHEM_ERR_SCOPE_DENIED`. The endpoint has no FLS check (OAS
  2163-2168).

**Rationale:** M2 scope is deliberately narrow: general config writes
(user, email, device options, storage layout, userkey rotation) remain
M7+ territory; only the TLS-cert install variant is bound because check-in
cert rotation is broken in device firmware v1.2.2 (REQ-SYS-003 root-cause
finding; fw 1.2.2, history — 1.3.1 installs the check-in certificate
itself, and the install path stays the manual route, REQ-SYS-006) and
this path is the working remediation (executed live 2026-07-16).

**Revision 5 (2026-11-26, M14 — firmware 1.3.1):** `devid` was the full
HKDF of the MCU UID — low entropy, an offline guessing oracle — and
1.3.0 removed it (DEV-505, OAS 2061-2063). The 1.x binding demanded it, so
every `ehem_system_config` on 1.3.x fails with `EHEM_ERR_PROTOCOL` "missing
required field 'devid'" — seen in the baseline run on the virtual HEM
(root cause 5; also the cause of the test_ext_login_live failure). The
user chose to remove the member rather than keep an always-NULL field
(D1, D17, design question 1). The device policy is new in 1.3.x and
decides whether raw ECDH and public keys in search / list replies are
available (REQ-OPS-004, REQ-KEY-010, REQ-KEY-011), so it is surfaced as
the bitmask `ehem_device_init` sets (D9). 1.3.1 rejects a TLS import with
an empty 400 (the 1.x "device payload in ehem_last_error" no longer
holds), and demands strict base64 for `crt` while the check-in chain the
SDK harvests may carry line breaks (OAS 1936, 10285-10287); canonicalising
before the strict check makes the harvested chain installable unchanged
(D26).

**M9 conformance-sweep records (2026-08-06, docs/COVERAGE.md):**
1. The narrow POST scope is now the RATIFIED 1.0 disposition, not an
   interim one: general config/administration writes — including the
   documented `wipeout` (factory reset), `userkey*` rotation, and
   `gen_csr` — stay deliberately unbound (no HEM-SDK-1..9 consumer need;
   `userkey*`/`gen_csr` remain `BACKLOG.md` candidates; `wipeout` became
   M10 scope on 2026-10-07 — its own REQ, drafted at M10 decomposition).
   *(Rev 5 record: on 1.3.1 a `userkey` change with a `U` token must also
   prove the current password — HMAC key X25519(new, `spk`) ‖
   X25519(current, `spk`) — and a failed proof is a 400 when nothing else
   changed (OAS 2247-2255); a future passphrase-change binding starts
   there. It stays in BACKLOG.md (D3).)*
2. *(fw 1.2.2, history — obsolete on 1.3.x: a valid token is needed in
   every device state, OAS 2048-2049.)* DISCREPANCIES-OFFICIAL-DOCS
   records that firmware answers an UNAUTHENTICATED
   `GET /api/system/config` with an identifying subset (`eid` etc.) for
   pairing/discovery clients, despite the doc's bearer-required marking.
   NOT live-verified by this SDK and not relied on — the SDK gets `eid`
   from the auth challenge (REQ-AUTH-001). Recorded as a sweep hook for
   any future discovery feature.

**Acceptance criteria:**
- [x] Config GET declares scope `system:config`, parses required + optional
      fields tolerantly, `_free` is NULL-safe (fake-transport unit tests;
      ASan/LSan clean) — rev 5: the fixture is the OAS `ppa` example (OAS
      2078-2104, no `devid`); a minimal reply with only `hostname` and
      `user` → `EHEM_OK`; a reply missing `hostname` or `user` →
      `EHEM_ERR_PROTOCOL` naming it; a reply carrying `devid` parses (the
      member is ignored). — 2026-11-27 (STEP-M14-080): tests/unit/test_config.c
      `test_config_get_full` (the `ppa` example, every member, the bearer on
      the GET), `test_config_get_epa` (the `epa` example),
      `test_config_get_minimal`, `test_config_missing_required` (`'user'`
      then `'hostname'` named), `test_config_devid_ignored`,
      `test_config_calls_declare_system_config` (a 403 names "declared
      scope 'system:config'" for the GET and the install), `test_free_null_safe`;
      ASan / LSan clean.
- [x] Rev 5 (unit): `policy: ["raw_ecdh_enabled"]` → `has_policy` true,
      `policy` 0x1; all three names → 0x7; `[]` → true / 0; an unknown name
      next to a known one → only the known bit; `eid_sign` and
      `http_option_dosprot_mode` parsed; `ehem_config_info` has no `devid`
      member (header gate). — 2026-11-27: `test_config_get_full` (0x1,
      `eid_sign`, dosprot 0), `test_config_get_epa` (`[]` → true / 0,
      dosprot 2), `test_config_policy_variants` (0x7; unknown + known →
      the known bit; a non-string element ignored; a non-array →
      `has_policy` false), `test_policy_constants`; the struct has no
      `devid` member — the 1.x unit code that read `cfg->devid` stopped
      compiling (`has no member named 'devid'`) and was rewritten, and
      `grep devid include/ehem/system.h` finds only the comment on its
      removal.
- [x] Cert install POSTs exactly `{"tls":{"crt": …}}`, declares scope
      `system:config`, surfaces `updated`/`reboot_required` (unit test) —
      rev 5: a chain with CR LF line breaks and spaces is sent with them
      removed (body bytes asserted); a chain that is not strict base64
      after the removal (bad padding, a non-alphabet character, empty) →
      `EHEM_ERR_ARG` with zero transport calls. — 2026-11-27:
      `test_install_cert_body_and_flags`, `test_install_cert_no_reboot_and_null_out`,
      `test_install_cert_wrapped_chain_canonicalised` (the leaf fixture
      wrapped every 64 chars with CR LF + space, a leading space and a
      trailing LF → the body is exactly `{"tls":{"crt":"<the unwrapped
      chain>"}}`), `test_install_cert_not_strict_refused` (`Zg=`, `Zh==`,
      `Zg`, `Z-==`, a tab, `!`, an inner `=`, empty, CR / LF / space only →
      ARG, http_status 0, 0 requests — not even the login),
      `test_install_cert_oversized_refused` (a 7300-char chain → ARG "…
      7300 B", 0 requests), `test_config_calls_declare_system_config`; the
      checker's vectors in tests/unit/test_ejwt.c `test_b64_std_strict_check`.
- [x] Rev 5 (unit): install 400 with an empty body → `EHEM_ERR_ARG`,
      http_status 400, no device payload; 409 empty and 409
      `{"updated":false}` → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`;
      config GET 409 → `EHEM_ERR_STATE`. — 2026-11-27:
      `test_install_cert_400_validator` (ARG, 400, "rejected input",
      `device_payload` NULL), `test_install_cert_409_and_500` (empty 409 →
      STATE with no payload; `{"updated":false}` 409 → STATE with that
      payload; 500 → DEVICE), `test_config_get_409_state`.
- [x] Rev 5: include/ehem/system.h documents the new members, the
      EHEM_POLICY_* constants, the `nonce` side effect, the 1.3.1 install
      statuses and "used after a reboot"; docs/API-GUIDE.md lists them and
      the `devid` removal in "Migrating from 1.x". — 2026-11-27: system.h
      (the policy bits with their meanings, `ehem_config_info` rewritten
      without `devid`, the `ehem_system_config` access / nonce / 409 text,
      the `ehem_system_config_install_cert` canonical chain, the device
      check, the 400 / 409 / 500 / 403 refusals and "the HTTPS server uses
      the new certificate after a reboot"); API-GUIDE: the system index
      rows and five "Migrating from 1.x" rows (`devid` removed, the struct
      members, the install-cert input and its refusals, the
      `ehem_cert_inspect` input; the sixth row, the firmware check, is
      REQ-SYS-015's); docs_coverage Passed.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_config_live.c reads the config → `EHEM_OK`
      without `devid`; `hostname` non-empty and compared only by the
      REQ-TEST-009 rule (no `my.ence.do` pin); `has_policy` true and the
      policy printed; the devid assert and print are gone. — 2026-11-27
      (STEP-M14-080, `v1.3.1-sim`, under the hem.lock): `test_config_live`
      3/3 functions green with `EHEM_TEST_HOSTNAME` unset (non-empty,
      printed) and set to the module's configured host name (compared),
      and in `./dev test it --virtual`; `has_policy` asserted, `policy=0x0
      []`, `instanceid`, `eid_sign` present and dosprot 0 printed; a
      control run with a wrong `EHEM_TEST_HOSTNAME` failed
      `test_config_hostname` as it must; the config row of
      docs/FW-1.3.1-DIFFERENCES.md records the reply.
- [ ] Physical validation (STEP-M14-310): the config read on the physical
      device after its 1.3.1 upgrade and re-initialisation shows the
      policy the init set; a certificate install with the chain a check-in
      delivered (when one is delivered) → `updated` / `reboot_required`
      true, and after `ehem_system_reboot` the device serves it.
      — 2026-12-13 (STEP-M14-310): partly shown: the config read on both
      1.3.1 units (2026-12-05, 2026-12-11) shows policy 0x6, the policy
      the user's own init set (not an `ehem_device_init`). Not run: the
      SDK init and the certificate install with a chain a check-in
      delivered. The user skipped the remaining physical tests on
      2026-12-13 ("Skip remaning tests"), and STEP-M14-310 closed
      without them. Open.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Device errors map per REQ-API-003 (400 validator failure → device
      payload in `ehem_last_error`; 409 install-in-progress → `EHEM_ERR_DEVICE`
      with detail) (unit test) — replaced at rev 5 by the REQ-API-013
      statuses above.
- [x] RESOLVED (STEP-M2-050, 2026-07-16): live `GET /api/system/config` via
      the C SDK (tests/integration/test_config_live.c) returns hostname
      `my.ence.do` (devid `3dfd39eb56787905`, user `usb C`). Response shape
      (fw v1.2.2): `devid, hostname, user, email (may be ""), eid, eid_sign,
      instanceid, origin, ip, genuine_id` (strings); `iat, uts, ctx,
      storage_mode, storage_disk0size, storage_capacity,
      http_option_dosprot_mode` (numbers); `dnsd, trusted_ts, trusted_backend,
      allow_keysearch, http_option_hsts` (booleans); plus session-crypto `spk`
      and `nonce` (deliberately NOT surfaced). The SDK types the core and
      ignores the rest tolerantly.
