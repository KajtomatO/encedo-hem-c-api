---
id: REQ-SYS-013
title: TLS recovery binding — obtain and install a full key+cert bundle from the provisioning cloud
status: implemented
priority: should
revision: 4   # 2026-12-13 (STEP-M14-310 done): needs-reverify → implemented — the rework of the rev-2 revision is complete (the unit and docs criteria ticked, the step done); the physical criterion stays open and records why it was not run — the user skipped the remaining physical tests. Rev 3: 2026-12-11 (record only): the rev-2 unit and docs criteria ticked (STEP-M14-310) — four unit tests added for the statuses (the code already met them) and the header text on when the binding is needed on 1.3.x, PPA-only and the open raw r‖s cloud dependency. Rev 2: 2026-11-26 (M14): criteria change — a physical re-verification on firmware 1.3.1 is added (the provisioning cloud must accept the 1.3.x `genuine` token, whose signature is raw r‖s since DEV-484; settled only on the physical device, STEP-M14-310); the 1.3.1 statuses of the three legs are recorded (attestation 409 in an FLS state → EHEM_ERR_STATE before any cloud call; an import failure is an empty 400 / 500; the register call keeps the cloud table); when the binding is needed on 1.3.1 is restated (after a re-initialisation, a factory wipe or the 1.3.1 upgrade — a classic wipe alone keeps HTTPS on a PPA); key + certificate import is PPA-only; the fw 1.2.2 live record moves to History; verified → needs-reverify until STEP-M14-310 is done
source: user decision 2026-07-22 ("add a recovery function to hem-tool so it will be easier in future" — after the wipe recovery performed manually the same day); Encedo provisioning tool (tmp/provis2.htm getFactoryCert); encedo_firmware api_system.c:1345 (tls emp/key/crt bundle install path); live-proven flow 2026-07-22; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D6 (raw r‖s) and D2 (device status mapping, REQ-API-013 — the cloud legs keep the 1.x table) and D17 (`csr_b64`) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 8 ("the physical HEM is upgraded to 1.3.1, wiped and initialised again"); OAS 1.3.1 46 (HTTPS starts only with a TLS key + certificate: initialised = the keystore record `DNS:<hostname>`, PPA not initialised = `/tmp/tls.json` / `/tmp/tls.crt`, kept by a classic wipe), 436 (genuine token raw r‖s), 452-463 (a key storage of earlier firmware is unreadable after the upgrade — no HTTPS until a wipe and a new initialisation), 540-543 (PPA: a classic wipe keeps `/tmp`), 2280-2306 (TLS import: empty-body 400 / 500, key + certificate mode PPA only 2283-2289, `reboot_required`, PPA rewrites `/tmp/tls.json` 2300-2306), 2603-2608 (attestation 409 busy / FLS), 2614-2619 (`genuine` format), 10422-10459 (`SystemConfigTlsImport`: `emp`, `key` 113 chars, `crt`; unknown members ignored 10428-10429) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/httpsd.c:319-326 (not initialised: TLS from `/tmp/tls.json`) and :680-686 (initialised: TLS only from the key storage) at tag 1.3.1; the M14 system study 2026-11-26 (item config-tls-recover; SDK src/proto_system.c:945-1045 unchanged) and the cross-cutting study (item wipe-over-plain-http)
depends_on: ["REQ-SYS-011", "REQ-SYS-004", "REQ-AUTH-003", "REQ-NET-001", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#11-milestones"]
---

# TLS recovery binding — obtain and install a full key+cert bundle from the provisioning cloud

The SDK SHALL provide `ehem_tls_recover(ctx, register_url, &out)`: fetch
the device's attestation, present its `genuine` token to the Encedo
provisioning cloud, and install the returned TLS bundle on the device —
restoring HTTPS on a device that has lost its TLS key material entirely.

- **Why it exists:** a device wipe deletes the stored `TLS PrivateKey` /
  `TLS Certificate`, after which `httpsd` cannot start and the device is
  HTTP-only (fw 1.2.2 at once; on 1.3.1 a PPA bridges the time until its
  re-initialisation with the `/tmp` copies — next bullet). `cert-install` (REQ-SYS-003/006/TOOL-003) cannot help — it
  installs a CERT-ONLY blob against an existing key. The provisioning
  cloud closes the gap: given a valid ATECC `genuine` token it returns a
  full bundle `{emp, key, crt, ...}` in which the fresh TLS PRIVATE key
  is AES-encrypted to the device's secure element (the firmware ECDHs
  its ATECC slot-0 key against `emp` to decrypt — api_system.c:1345).
  The SDK relays the bundle VERBATIM and can never read the key.
- **When it is needed on 1.3.x** (rev 2): an initialised device loads its
  HTTPS material only from the key-storage record `DNS:<hostname>`
  (httpsd.c:680-686; OAS 46). A PPA that is not initialised starts HTTPS
  from `/tmp/tls.json` / `/tmp/tls.crt`, which a **classic** wipe keeps
  (OAS 540-543), so right after a classic wipe the device still serves
  HTTPS — but once it is initialised again (and rebooted) it has no key
  record and is HTTP-only until this binding runs. The same holds after a
  factory wipe (REQ-SYS-022 — `/tmp` is formatted away) and after the
  upgrade to 1.3.1, whose key storage format cannot read the old one, TLS
  key included (OAS 452-463).
- **Flow:** `ehem_system_attestation` (REQ-SYS-011) → POST
  `{"genuine": …}` to `register_url` (NULL → the factory default
  `https://api.encedo.com/domain/register/my`; devices on custom domains
  pass their own register endpoint) — a cloud call over the transport's
  absolute-URL path, always fully TLS-verified (`EHEM_TLS_REQ_VERIFY`),
  exactly like the check-in relay leg — → validate the response is a
  JSON object containing `crt` → POST `{"tls": <bundle verbatim>}` to
  `/api/system/config` (scope `system:config`) → return the
  `{updated, reboot_required}` result (the existing
  `ehem_cert_install_info`). The caller reboots (REQ-SYS-005) to start
  `httpsd` with the new material.
- **PPA only in effect** (rev 2): the key + certificate import decrypts
  `key` with the PPA secure element; on EPA, whose secure element is not
  initialised, the mode does not work (OAS 2283-2285). The device ignores
  unknown bundle members (OAS 10428-10429) and, on a PPA, rewrites
  `/tmp/tls.json` after a successful import (OAS 2300-2306).
- Works over an `http://` device URL by design — that is the state the
  device is in when this binding is needed (none of its device paths is
  TLS-only, REQ-NET-007).
- Errors: attestation/cloud/config failures map per the shared path
  (cloud 4xx payload preserved); a response that is not a JSON object
  with `crt` is `EHEM_ERR_PROTOCOL` ("the cloud delivered no usable
  bundle"). Rev 2 (REQ-API-013): the attestation step answers 409 while
  busy or in an FLS state → `EHEM_ERR_STATE` with no cloud call; the
  import answers an **empty** 400 (bundle rejected: `emp` / `key` / `crt`
  malformed, decryption or padding failed, certificate for another host
  name or not matching the key) → `EHEM_ERR_ARG`, or an empty 500 →
  `EHEM_ERR_DEVICE` (OAS 2280-2282); the register call is a cloud leg and
  keeps the generic table.

**Rationale:** performed manually on 2026-07-22 after the device wipe
(token → attestation → domain/register/my → config tls → reboot →
`"https": true` with the publicly-valid my.ence.do cert). Codifying it
makes wipe recovery a one-command operation and keeps hem-tool
public-API-only (the cloud call needs SDK transport machinery). Baking
the provisioning-cloud endpoint into the SDK follows the
EHEM_DEFAULT_CHECKIN_URL precedent.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** the wire flow is
unchanged (src/proto_system.c:945-1045), but one link of it is outside
the SDK and cannot be checked offline: since 1.3.0 the `genuine` token's
signature is raw `r ‖ s` instead of DER (DEV-484, OAS 436, 2614-2619),
and whether the provisioning cloud accepts the new form is unknown — the
virtual HEM cannot answer it, because the cloud issues bundles only to a
genuine ATECC device. Phase 8 needs exactly this path: after the 1.3.1
upgrade the physical device is wiped over `http://`, initialised and
then recovered with this binding (the cross-cutting study's
wipe-over-plain-http item). Hence the physical criterion below and the
status `needs-reverify` until it is recorded. The 1.3.1 classic wipe
keeping `/tmp` changes when the binding is needed, not how it works.

**Acceptance criteria:**
- [x] Unit (fake transport, tests/unit/test_config.c, 2026-07-22):
      attestation GET; register POST to the DEFAULT URL with
      `{"genuine":…}` and to a caller URL when given; config POST whose
      `tls` value is the cloud response VERBATIM with a bearer (register
      itself unauthenticated); `{updated, reboot_required}` parsed; a
      bundle without `crt` → `EHEM_ERR_PROTOCOL` and no config POST.
- [x] Rev 2 (unit): an attestation 409 → `EHEM_ERR_STATE` and no register
      call; a config 400 with an empty body → `EHEM_ERR_ARG` (http_status
      400); a register 409 or 503 from the cloud → `EHEM_ERR_DEVICE` (the
      cloud table); on an `http://` context all three requests are sent.
      *Evidence (2026-12-11, STEP-M14-310):* tests/unit/test_config.c
      `test_tls_recover_attestation_409_state` (409 → `EHEM_ERR_STATE`,
      http_status 409, three requests: no register call),
      `test_tls_recover_import_empty_400_500` (empty 400 → `EHEM_ERR_ARG` /
      400; empty 500 → `EHEM_ERR_DEVICE`), `test_tls_recover_cloud_409_503_device`
      (409 and 503 → `EHEM_ERR_DEVICE`, no import) and
      `test_tls_recover_over_http` (on `http://192.168.7.1` the attestation,
      register and import requests are all sent); green on the wolfSSL and
      OpenSSL builds (`./dev test ut`, 54/54 each). The code already behaved
      so (src/proto_system.c, src/proto_common.c's two tables) — tests only.
- [x] Rev 2: include/ehem/system.h states when the binding is needed on
      1.3.x (after a re-initialisation, a factory wipe or the 1.3.1
      upgrade; a classic wipe alone keeps HTTPS on a PPA until the next
      initialisation), that it is PPA-only in effect, and the open cloud
      dependency on the raw `r ‖ s` genuine token; docs/API-GUIDE.md
      describes the 1.3.1 upgrade procedure (wipe over `http://`, check-in,
      init, `ehem_tls_recover`, reboot).
      *Evidence (2026-12-11, STEP-M14-310):* include/ehem/system.h, the
      `ehem_tls_recover` comment: when it is needed on 1.3.x (after a
      re-initialisation, a factory wipe or the 1.3.1 upgrade; a classic wipe
      alone keeps HTTPS on a PPA until the next initialisation), PPA only in
      effect, the open cloud dependency on the raw r‖s `genuine` token, and
      the status mapping of the three legs; docs/API-GUIDE.md
      "Upgrading a device to firmware 1.3.1" (wipe over `http://`, check-in,
      init, `ehem_tls_recover()`, reboot — present since STEP-M14-250).
- [ ] Physical validation (STEP-M14-310, attended): on the physical PPA
      after the 1.3.1 upgrade, the wipe and the re-initialisation,
      `ehem_tls_recover` over the device's `http://` URL → the register
      endpoint accepts the 1.3.x `genuine` token, the import answers
      `updated` / `reboot_required` true, and after `ehem_system_reboot`
      `https://<hostname>` verifies under system trust. A refusal by the
      cloud is recorded here with its status and body, and the criterion
      stays open.
      — 2026-12-13 (STEP-M14-310): not run. The user skipped the
      remaining physical tests on 2026-12-13 ("Skip remaning tests"),
      and STEP-M14-310 closed without them. Open until
      `ehem_tls_recover` runs on a physical PPA after an SDK wipe and
      init.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Live (2026-07-22): the binding restored HTTPS on the real device
      via the `hem-tool tls-recover --force` demo (REQ-TOOL-015) —
      attestation → domain/register/my → config `tls` install → reboot
      → `https://my.ence.do` serving a system-trusted cert
      (curl verify=0).
