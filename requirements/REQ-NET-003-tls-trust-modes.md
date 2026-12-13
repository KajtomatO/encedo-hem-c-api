---
id: REQ-NET-003
title: Three TLS trust modes selectable per context
status: verified
priority: must
revision: 5   # 2026-12-05 (STEP-M14-300 done): needs-reverify → verified — every criterion ticked (criterion 3 at the rev-4 decision of 2026-12-03); test_transport_curl.c (verifies) green on every ci.yml unit leg of runs 47445687566 and 47450597333. Rev 4: 2026-12-03 (STEP-M14-300, §6.1 change approved by the user — decision of 2026-12-03, "Amend wording (Recommended)": "§6.1, no behaviour change: the criterion names the check-in device legs as the only other relaxation, with no_auto_checkin switching the automatic ones off. Ticked with a grep of every VERIFYPEER/VERIFYHOST site and test_checkin's leg assertions."): MEANING CHANGE (wording; no behaviour change) — criterion 3 names the only other relaxation: the device legs (1 and 3) of a check-in, whose payloads are cloud-signed — an explicit one (`ehem_system_checkin`, REQ-SYS-003; the opt-in `checkin_on_login`, REQ-AUTH-005, which `no_auto_checkin` does not govern) or an automatic recovery (REQ-NET-005, REQ-AUTH-001, REQ-AUTH-007, REQ-AUTH-004, REQ-AUTH-009), which `no_auto_checkin` switches off; the cloud leg is always verified. Criterion 3 ticked with evidence produced today; verified → needs-reverify (§6.2 step 5). A test_context.c citation moved to the lines the new tracked context tests shifted it to. Rev 3: 2026-12-02 (STEP-M14-300, record only): the records sweep — criteria 1 and 2 ticked with evidence re-checked on the RC tree (local TLS handshakes, unit tests, CI run 46328263578); criterion 3 left open and reported to the lead: the check-in device legs (REQ-SYS-003) and the automatic expired-certificate recovery (REQ-NET-005) also disable verification, which its wording ("nothing else disables verification") does not name; no meaning change, status kept. Rev 2: 2026-11-26 (M14): record only — the RESOLVED certificate-model record is marked as fw 1.2.2 history; the 1.3.x listener model and the virtual HEM's TLS front end are recorded; criteria and status unchanged
source: ARCHITECTURE.md §7 (TLS trust); §12 risk 4 (device certificate model unknown); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 46 (HTTPS: TLS 1.3 only; the listener starts only with a certificate + key: the keystore record DNS:<hostname> on an initialised device, /tmp/tls.* on a PPA that is not initialised) and 1935-1949 (the check-in newcrt is matched to the host name and used after a reboot) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 cross-cutting study 2026-11-26 (REQ-NET-003 review: "record the virtual HEM's certificate model in phase 1"); the project's record of the virtual HEM (2026-11-15: TLS terminated by a Let's Encrypt `*.playground.ence.do` front end); rev 4 — §6.1 change, user decision 2026-12-03 at the STEP-M14-300 RC gate ("Amend wording (Recommended)"), verbatim: "§6.1, no behaviour change: the criterion names the check-in device legs as the only other relaxation, with no_auto_checkin switching the automatic ones off. Ticked with a grep of every VERIFYPEER/VERIFYHOST site and test_checkin's leg assertions."; REQ-SYS-003's security constraints (device legs 1 and 3 may relax, the cloud leg 2 is always verified); raised by the STEP-M14-300 records sweep (2026-12-02) and its verifier (the automatic recoveries besides REQ-NET-005)
depends_on: ["REQ-NET-002"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#12-risks--open-questions"]
---

# Three TLS trust modes selectable per context

Context options SHALL offer exactly three TLS trust modes: system trust
store (the default), caller-supplied CA bundle or pinned certificate, and
an explicit opt-in insecure mode that skips verification.

**Rationale:** HEM devices may present self-signed or device-specific
certificates; which model the real device uses is open (§12 risk 4) and is
confirmed at the M1 gate. The three modes cover every outcome of that
verification: public CA (system trust), device CA / pinned cert
(caller-supplied), and lab use (insecure, never a silent default).

**Revision 2 (2026-11-26, M14 — record only):** the three modes and the
default are unchanged. What the client meets differs by target in M14:
- **The virtual HEM** (the M14 test vehicle) is reached through the
  playground's TLS front end, a Let's Encrypt `*.playground.ence.do`
  certificate: `EHEM_TLS_SYSTEM` verifies it, but the module's own
  certificate is never what the client sees, so nothing about the
  device's certificate model can be learned there (and REQ-NET-005's
  recovery cannot be exercised there).
- **A 1.3.x device's own listener** is TLS 1.3 only (as on 1.2.2) and
  serves the keystore certificate `DNS:<hostname>` once initialised, or
  the PPA bootstrap `/tmp/tls.*` before (OAS 46); renewals come from the
  check-in `newcrt`, issued for the host name and applied at the next
  reboot (OAS 1935-1949). The physical device's model after the 1.3.1
  wipe and initialisation is observed at STEP-M14-310 and recorded in
  docs/FW-1.3.1-DIFFERENCES.md.

**Acceptance criteria:**
- [x] Default context verifies against the system trust store; a
      certificate that fails verification yields a TLS-related failure
      (`EHEM_ERR_UNREACHABLE` or `EHEM_ERR_NETWORK`) with detail via
      `ehem_last_error`, not a crash or silent acceptance. — 2026-12-02
      (STEP-M14-300): `ehem_options_init` and a NULL options argument give
      `EHEM_TLS_SYSTEM` (src/context.c:100, :120; test_context
      `test_options_init_and_apply`, test_context.c:195, green); in that
      mode the default transport sets VERIFYPEER 1 / VERIFYHOST 2 and
      leaves CAINFO at libcurl's built-in bundle (src/transport_curl.c:
      321-346; `curl-config --ca` on the dev host:
      /etc/ssl/certs/ca-certificates.crt; `CURLSSLOPT_NATIVE_CA` on
      Windows). A public-API probe with NULL options against a local
      `openssl s_server` on 127.0.0.1: a leaf signed by a scratch CA →
      `EHEM_ERR_NETWORK`, `ehem_last_error` "/api/system/status: SSL
      certificate problem: unable to get local issuer certificate"; a
      self-signed leaf → `EHEM_ERR_NETWORK`, "… self-signed certificate";
      the probe exits normally (no crash, nothing accepted), and the system
      bundle passed as the CA file gives the default's verdict. Unit:
      test_transport_curl `test_map_error_classes`
      (test_transport_curl.c:36: PEER_FAILED_VERIFICATION and
      SSL_CONNECT_ERROR → `EHEM_ERR_NETWORK`) green.
- [x] A caller-supplied CA file/pinned certificate option is honored. —
      2026-12-02 (STEP-M14-300): `EHEM_TLS_CA_FILE` + `ca_file` becomes
      CURLOPT_CAINFO for every context-default request
      (src/transport_curl.c:342-345; CA_FILE without a file is
      `EHEM_ERR_ARG`, src/context.c:188). Against the same local
      `s_server`: the scratch CA as the CA file → the handshake passes
      (`EHEM_ERR_PROTOCOL` "malformed JSON response", s_server's HTML
      page), the CA-signed leaf itself pinned → passes, a self-signed leaf
      pinned → passes; the system bundle as the CA file →
      `EHEM_ERR_NETWORK` "unable to get local issuer certificate", the
      scratch CA against the self-signed leaf → `EHEM_ERR_NETWORK`; the
      tracked tests/release/tls-probe (CA_FILE mode) gives the same two
      verdicts. CI dispatch run 46328263578 (7676cc6; no src change up to
      the RC tree, whose include / tests changes are comments and tests
      only): both live legs ran integration (29/29),
      disruptive (4/4) and disposable (2/2) with `EHEM_TEST_CACERT` set to
      the module's Caddy root, i.e. `EHEM_TLS_CA_FILE`
      (tests/support/integration_env.h:334-336) — read with `gh run view`.
- [x] Insecure mode requires an explicit option flag; nothing else disables
      verification except the device legs (1 and 3) of a check-in, whose
      payloads are cloud-signed (REQ-SYS-003's security constraints): an
      explicit one — `ehem_system_checkin` (REQ-SYS-003) or the opt-in
      proactive check-in `checkin_on_login` (REQ-AUTH-005, off by
      default) — or an automatic recovery: the expired device
      certificate (REQ-NET-005), the RTC-unset 403 of the login challenge
      (REQ-AUTH-001) and of `ext/request` / `ext/token` (REQ-AUTH-007),
      the clock-drift 401 of the token POST (REQ-AUTH-004) and of the
      broker's `event/new` (REQ-AUTH-009). `no_auto_checkin` switches the
      automatic ones off; the cloud leg (leg 2) is always verified. —
      2026-12-03 (STEP-M14-300): `git grep -nE 'VERIFYPEER|VERIFYHOST'
      -- src include tests examples` finds only src/transport_curl.c:332
      and :333 (`apply_tls_verify`), which set both to 0 only for the
      override `EHEM_TLS_REQ_RELAX` or, with the default override, a
      context in `EHEM_TLS_INSECURE` (:327-328). The context mode comes
      only from `ehem_options.tls_mode` (src/context.c:147-148; default
      `EHEM_TLS_SYSTEM`, :100, :120); no src/ code assigns
      `EHEM_TLS_INSECURE`. `EHEM_TLS_REQ_RELAX` is used only at
      src/proto_system.c:629: the device legs of `checkin_legs` (:642-643
      leg 1, :659-660 leg 3) when its `relax_device_tls` is set; leg 2
      passes `EHEM_TLS_REQ_VERIFY` (:651-652). Every caller sets it:
      `ehem_system_checkin` (:721); `checkin_on_login`
      (src/proto_auth.c:910 mobile, :951 passphrase; gated by the option,
      not by `no_auto_checkin`, :906, :948); and the recoveries, each
      gated by `!ctx->no_auto_checkin` — expired certificate
      src/proto_common.c:458 (gate :447-449), login-challenge 403
      src/proto_auth.c:646 (:640-641), token-POST drift 401 :972
      (:967-969), ext/request / ext/token 403 src/proto_ext.c:469
      (:464-465), broker drift 401 :846 (:838-839). Unit, green:
      test_checkin `test_checkin_happy_flow` (test_checkin.c:113, :128:
      legs 1 and 3 `EHEM_TLS_REQ_RELAX`; :119: leg 2
      `EHEM_TLS_REQ_VERIFY`); the opt-outs test_checkin
      `test_auto_recovery_optout` (:438), test_auth
      `test_rtc_unset_optout` (:407), `test_drift_401_optout` (:772),
      test_ext `test_request_403_no_auto_checkin` (:969). Loopback probe
      (public API; `openssl s_server` on 127.0.0.1, scratch certificates):
      `EHEM_TLS_INSECURE` accepts a scratch-CA leaf and a self-signed
      leaf, which the default mode refuses ("unable to get local issuer
      certificate", "self-signed certificate"); an explicit
      `ehem_system_checkin` with the device URL and the check-in URL both
      on the self-signed server passes leg 1 and fails leg 2 with "SSL
      certificate problem: self-signed certificate", in the default and
      in the INSECURE mode.
- [x] RESOLVED (M1 gate, 2026-07-15): the dev-machine HEM presents a
      **public-CA certificate** — `CN=my.ence.do`, issuer `ZeroSSL ECC Domain
      Secure Site CA` — **not** self-signed and **not** a per-device CA. The
      intended trust mode is therefore `EHEM_TLS_SYSTEM` (system trust store).
      At gate time the certificate was **expired** (valid 2026-01-18 →
      2026-04-18), so system trust correctly failed with `EHEM_ERR_NETWORK`
      ("SSL certificate problem: certificate has expired") and the gate run
      used `EHEM_TLS_INSECURE` (`hem-tool status --insecure`) to reach the
      device. Conclusion: `EHEM_TLS_SYSTEM` is the correct default once the
      cert is renewed; `--insecure` or a pinned cert via `--cacert` is needed
      only while the cert is lapsed. (Cross-check against the Python client's
      TLS handling still pending; not required for the M1 gate.)
      *(fw 1.2.2, history — the device it describes is wiped and
      re-initialised at the 1.3.1 upgrade, STEP-M14-310.)*
