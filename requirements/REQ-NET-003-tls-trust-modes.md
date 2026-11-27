---
id: REQ-NET-003
title: Three TLS trust modes selectable per context
status: verified
priority: must
revision: 2   # 2026-11-26 (M14): record only — the RESOLVED certificate-model record is marked as fw 1.2.2 history; the 1.3.x listener model and the virtual HEM's TLS front end are recorded; criteria and status unchanged
source: ARCHITECTURE.md §7 (TLS trust); §12 risk 4 (device certificate model unknown); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 46 (HTTPS: TLS 1.3 only; the listener starts only with a certificate + key: the keystore record DNS:<hostname> on an initialised device, /tmp/tls.* on a PPA that is not initialised) and 1935-1949 (the check-in newcrt is matched to the host name and used after a reboot) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 cross-cutting study 2026-11-26 (REQ-NET-003 review: "record the virtual HEM's certificate model in phase 1"); the project's record of the virtual HEM (2026-11-15: TLS terminated by a Let's Encrypt `*.playground.ence.do` front end)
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
- [ ] Default context verifies against the system trust store; a
      certificate that fails verification yields a TLS-related failure
      (`EHEM_ERR_UNREACHABLE` or `EHEM_ERR_NETWORK`) with detail via
      `ehem_last_error`, not a crash or silent acceptance.
- [ ] A caller-supplied CA file/pinned certificate option is honored.
- [ ] Insecure mode requires an explicit option flag; nothing else disables
      verification.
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
