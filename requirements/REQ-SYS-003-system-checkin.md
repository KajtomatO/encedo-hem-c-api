---
id: REQ-SYS-003
title: Binding for the /api/system/checkin handshake (device + cloud relay)
status: implemented
priority: must
revision: 4   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 3: 2026-11-27 (STEP-M14-090 done): needs-reverify → implemented — 7 of 8 criteria ticked (1b5d24d: cert_updated = newcrt OK, the failed leg named in the detail, leg-2 tls_expired 0; test_checkin_live on the virtual HEM); the physical criterion (a delivered newcrt OK, served after a reboot) is carried by STEP-M14-310. Rev 2: 2026-11-26 (M14): criteria change — `cert_updated` is derived from the leg-3 `newcrt` being exactly "OK" (was: present and non-empty, so "ERROR" counted as updated; decision D17); the device legs' 409 (software install / disk format busy) maps to EHEM_ERR_STATE by REQ-API-013 while the cloud leg keeps the generic table; the 1.3.1 leg-3 facts (status values, the W action without a reply, the RTC window, "used after a reboot") are recorded; the result type name in the statement is corrected to the header's `ehem_checkin_info` and the security-constraint bullets lose their uppercase MUST / MAY (editorial, same obligations); the fw 1.2.2 live records move to History; verified → needs-reverify until STEP-M14-090 is done
source: user decision 2026-07-15 ("check-in is critical"); encedo-hem-api-doc system/checkin.md; encedo-hem-python-api transport.py/system.py (relay semantics, cloud TLS posture); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D17 (`ehem_checkin_info.cert_updated` = (`newcrt` == "OK")) and D2 (device status mapping, REQ-API-013; cloud legs keep the 1.x table) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3 ("409 while software is installed or the disks are formatted"); OAS 1.3.1 540-543 (DEV-519: the check-in `newcrt` replaces the stored certificate again), 548-552 (DEV-518: RTC window), 1800-1870 (`GET /api/system/checkin`: 409 busy 1810-1812 and 1860-1861, `csn` rule 1833-1835), 1872-1960 (`POST /api/system/checkin`: 409 busy before the body 1881-1884, check order 1907-1912, actions 1914-1933 — `W` runs before the reply, no HTTP response 1923-1925 —, `newcrt` 1935-1949 — "The renewed certificate is used after a reboot." 1949 —, `iat` window 1951-1960), 10291-10320 (`SystemCheckinReply`: `status` enum 10296-10303, `newcrt` OK / ERROR 10304-10314) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:515 (`api_get_system_checkin`), :939 (`api_post_system_checkin`) at tag 1.3.1; the M14 system study 2026-11-26 (items checkin-challenge, checkin-apply-result; design question 15; SDK src/proto_system.c:371-390 — `cert_updated` at :386 is true for "ERROR"); baseline run 2026-11-26 on the virtual HEM (test_checkin_live passes)
depends_on: ["REQ-API-001", "REQ-NET-001", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport"]
---

# Binding for the /api/system/checkin handshake (device + cloud relay)

The SDK SHALL provide `ehem_system_checkin()` implementing the three-leg
check-in handshake — the mechanism by which the device verifies firmware,
sets its RTC, and **refreshes its TLS certificate** from the Encedo cloud:

1. `GET /api/system/checkin` on the device (no auth) → `{"check": ...}`;
2. `POST` the leg-1 response **verbatim** to the cloud check-in endpoint
   (default `https://api.encedo.com/checkin`, overridable via context
   options for testing), `Content-Type: application/json` → `{"checked": ...}`;
3. `POST` the leg-2 response **verbatim** to `/api/system/checkin` on the
   device → `{newcrt, newfws, newuis, status}` returned as a typed,
   caller-owned `ehem_checkin_info` freed by `ehem_checkin_result_free()`.

**Leg-3 result (rev 2, firmware 1.3.x — OAS 10291-10320):**
- `status` is `OK`, `L`, `W`, `R`, `B`, `U` or `???` (the decoded remote
  action; reported also when the device option `trusted_backend` is off,
  which then runs no action). With `trusted_backend` on, `W` wipes the
  device **before** replying, so leg 3 ends without an HTTP response and
  the call returns the transport error (`EHEM_ERR_NETWORK`) while the
  device wipes (OAS 1923-1925) — the header documents this.
- `newcrt` is present only when the cloud JWT carried a certificate:
  `"OK"` = the stored certificate was replaced, or its first certificate
  already had that serial; `"ERROR"` = busy, not decodable, wrong host
  name or key, no stored certificate `DNS:<hostname>` to replace, or the
  save failed (OAS 10304-10314). The HTTPS server uses a renewed
  certificate only after a reboot (OAS 1949).
- `cert_updated` (derived, decision D17) is true exactly when `newcrt` is
  the string `"OK"` — "accepted; applied at the next reboot" — and false
  for `"ERROR"` and for an absent `newcrt`.
- The RTC is set from the cloud's `iat` only when 1631050000 < `iat` <
  4102444800, after the reply (OAS 1951-1960); a check-in outside that
  window leaves the clock alone.

**Rationale:** The M1 gate found the dev device's certificate expired; only a
check-in renews it. The flow requires an external relay (the device cannot
reach the cloud itself), so the SDK performs both sides. Response fields are
treated as optional strings (tolerant parsing) since firmware variants may
omit them; `cert_updated` was derived from a non-empty `newcrt` up to rev 1
(rev 2: from `newcrt` == "OK").

**Security constraints:**
- The **cloud leg (leg 2) always uses full TLS verification**, regardless of the
  context's TLS mode — the check-in data is the trust anchor being delivered;
  relaying it via an unverified connection would expose the flow to MITM
  (matches the python client's mandatory `verify=True` for the backend).
- The **device legs (1 and 3) may relax certificate verification** only
  within the check-in flow, since they must work precisely when the device's
  certificate is invalid, and the payload is cloud-signed data the device
  itself validates.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** on firmware 1.2.2 the
device answered `"newcrt":"OK"` without installing anything (the History
root-cause record), so `cert_updated` could only mean "a certificate was
delivered". 1.3.1 really replaces the stored certificate (OAS 540-543,
1935-1949) and answers `"ERROR"` when it cannot — and the 1.x derivation
(src/proto_system.c:386) reported that `"ERROR"` as `cert_updated` true.
The user fixed the semantics and kept the name (D17, the study's design
question 15); REQ-NET-005 reads the same `newcrt` for its recovery detail
(D18). Both device legs answer 409 while software installs or the disks
are formatted (OAS 1810-1812, 1881-1884), which REQ-API-013 maps to
`EHEM_ERR_STATE`; the cloud leg is not a device request and keeps the
generic table. The challenge's `csn` claim now appears only with a loaded
certificate and a host name `<name>.ence.do` (OAS 1833-1835, REQ-SYS-006).

**Acceptance criteria:**
- [x] `ehem_system_checkin(ctx, &out)` performs the three legs with verbatim
      body relay and correct Content-Type (unit test via fake transport
      asserting the full request sequence). — 2026-11-27 (re-verified on the
      rev-2 tree, STEP-M14-090): `tests/unit/test_checkin.c`
      `test_checkin_happy_flow` (GET challenge → POST to
      `EHEM_DEFAULT_CHECKIN_URL` with the challenge body verbatim and
      `Content-Type: application/json` → POST the cloud body verbatim to
      `/api/system/checkin`, also with `Content-Type: application/json`;
      3 requests), `test_checkin_custom_cloud_url`.
- [x] Leg 2 goes to the configured cloud URL with TLS verification forced on;
      legs 1/3 may run with relaxed verification only inside this flow (unit
      test asserts the per-request TLS override values). — 2026-11-27
      (re-verified, STEP-M14-090): `test_checkin_happy_flow` (legs 1 / 3
      `EHEM_TLS_REQ_RELAX`, leg 2 `EHEM_TLS_REQ_VERIFY`),
      `test_checkin_custom_cloud_url` (the `checkin_url` option); the
      recovery's retry runs under `EHEM_TLS_REQ_DEFAULT` (`test_auto_recovery`).
- [x] `ehem_checkin_info` fields are optional (tolerant parsing);
      `ehem_checkin_result_free(NULL)` is a no-op; ASan/LSan clean. —
      2026-11-27 (re-verified, STEP-M14-090): an unknown member ignored and
      `newuis` absent (`test_checkin_happy_flow`), `newcrt` absent → NULL
      (`test_checkin_cert_updated_from_newcrt`), `test_result_free_null_safe`;
      `./dev test asan` 48/48 (ASan / LSan clean, the new leg-error and
      recovery paths included).
- [x] Rev 2 (unit, tests/unit/test_checkin.c): leg 3 `{"status":"OK",
      "newcrt":"OK"}` → `cert_updated` true; `{"status":"OK",
      "newcrt":"ERROR"}` → `cert_updated` false with `newcrt` "ERROR";
      `{"status":"OK"}` → false with `newcrt` NULL; `{"status":"???"}` is
      passed through (the 1.x fixture `CHECKIN_OK` with placeholder values
      is replaced by these). — 2026-11-27 (STEP-M14-090):
      `test_checkin_cert_updated_from_newcrt` — the four rows as stated,
      plus `{"status":"R","newcrt":"OK"}` → true and `{"status":"L",
      "newcrt":""}` → false (an empty answer is not "OK"); `CHECKIN_OK` is
      now `{"status":"OK","newcrt":"OK",…}` (`test_checkin_happy_flow`:
      `cert_updated` true); `src/proto_system.c` `parse_checkin`
      (`implements: REQ-SYS-003`): `cert_updated = (newcrt != NULL &&
      strcmp(newcrt, "OK") == 0)`.
- [x] Rev 2 (unit): a 409 on leg 1 or on leg 3 → `EHEM_ERR_STATE` with
      http_status 409 and no further leg; a device 400 / 401 on leg 3 →
      `EHEM_ERR_ARG` / `EHEM_ERR_AUTH_FAILED` (REQ-API-013); a cloud 409
      or 503 on leg 2 → `EHEM_ERR_DEVICE` (generic table); `ehem_last_error`
      detail names the leg. — 2026-11-27 (STEP-M14-090):
      `test_checkin_leg_errors` — eight rows, each asserting the rc, the
      `http_status`, the request count (= the failing leg's number: no
      further leg: the reply queued for it is never consumed), `*out` NULL,
      `tls_expired` 0 and the whole detail: leg 1 409 / leg 3 409 → STATE
      "system/checkin leg 1 (device challenge): /api/system/checkin: HTTP
      409 (device state: …)" / "… leg 3 (device apply): …"; leg 3 400 → ARG
      "… HTTP 400 (rejected input)", 401 → AUTH_FAILED "… HTTP 401
      (authentication)"; leg 2 409 / 503 → DEVICE "system/checkin leg 2
      (cloud relay): https://api.encedo.com/checkin: HTTP 409" / "503" with
      the cloud's body kept in `device_payload`; leg 3 without a reply (the
      remote-wipe case) → NETWORK "… leg 3 (device apply):
      /api/system/checkin: <transport detail>"; an expired CLOUD
      certificate on leg 2 → NETWORK "system/checkin leg 2 (cloud relay):
      https://api.encedo.com/checkin: certificate has expired" with
      `tls_expired` 0 (the flag means the device certificate,
      `include/ehem/ehem.h`; the row fails when the leg-2 verdict is kept).
      The leg is named by `ehem_system_checkin` only (`name_failed_leg`,
      `src/proto_system.c`); the internal recoveries keep embedding the
      check-in's own record.
- [x] Rev 2: include/ehem/system.h documents `cert_updated` = `newcrt`
      "OK" (applied after a reboot), the `status` values, the `W` no-reply
      case and the RTC window; the 1.2.2 "never installs it" note on
      `newcrt_chain` is replaced (REQ-SYS-006). — 2026-11-27
      (STEP-M14-090): `ehem_checkin_info` — `status` (OK / L / W / R / B /
      U / ???, the `W` reply-less wipe → `EHEM_ERR_NETWORK`, reported also
      with `trusted_backend` off), `newcrt` (OK = replaced or already
      current, served after a reboot; the ERROR causes of OAS 10304-10314),
      `cert_updated` (exactly "OK"; the 1.x meaning noted), `newcrt_chain`
      (1.3.1 installs it itself; kept for inspection and a manual install),
      `current_serial` (the 1.3.1 `csn` rule); `ehem_system_checkin` — the
      leg-3 order (action → certificate → reply → RTC), the RTC window
      1631050000 < iat < 4102444800, no reboot, the leg-named detail, the
      device / cloud status mapping and the cloud leg's expired certificate
      (`tls_expired` 0); docs/API-GUIDE.md module row and a "Migrating from
      1.x" row.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_checkin_live.c completes the three legs
      against the virtual HEM and the configured cloud URL → `EHEM_OK`,
      `status` "OK"; `cert_updated` is consistent with `newcrt`; the leaf
      CN pin `my.ence.do` is replaced by the REQ-TEST-009 host-name rule;
      whether the virtual HEM's challenge carries `csn` is logged in
      docs/FW-1.3.1-DIFFERENCES.md. — 2026-11-27 (STEP-M14-090, `v1.3.1-sim`,
      the default cloud URL `https://api.encedo.com/checkin`, under the
      hem.lock): `test_checkin_roundtrip` now asserts `status` "OK" and
      `cert_updated` == (`newcrt` == "OK") and prints status / newcrt /
      cert_updated / the `csn` presence — green alone (gcc / wolfSSL
      21:57Z, about 2 s; OpenSSL 22:12Z) and in `EHEM_TEST_REPEAT=1 ./dev
      test it --virtual` (26 / 26, 21:57-22:10Z): `status` OK, no `newcrt`
      (the cloud delivered none) → `cert_updated` false, `newuis` echoed, no
      `csn`; the leaf identity check follows REQ-TEST-009 since
      STEP-M14-010 (EHEM_TEST_HOSTNAME, else the device's configured name —
      not reached here: no chain delivered). Difference log: the rows
      "`GET /api/system/checkin` — the `csn` claim" (absent: the module's
      TLS is the playground front end's, the firmware reads the serial from
      its own HTTPS server, httpsd.c:491-493) and "`POST /api/system/checkin`
      — the reply".
- [ ] Physical validation (STEP-M14-310): a check-in on the physical
      1.3.1 device; when the cloud delivers a certificate, `newcrt` "OK" →
      `cert_updated` true, and after `ehem_system_reboot` the device serves
      it (the serial equals the harvested leaf's, REQ-SYS-006). If no
      certificate is delivered, that is recorded here and the criterion
      stays open.
      — 2026-12-13 (STEP-M14-310): no certificate was delivered. On the
      release unit test_checkin_live saw `status` OK, no `newcrt` and
      `cert_updated` 0 (2026-12-11, the verbose run: "checkin: status=OK
      newcrt=(absent) cert_updated=0"), and it was green in every later
      integration run; `ehem_system_checkin` answered `EHEM_OK` again on
      2026-12-12. With no delivered certificate, the reboot and the
      served serial could not be checked. The user skipped the remaining
      physical tests on 2026-12-13 ("Skip remaning tests"), and
      STEP-M14-310 closed without them. Open, as this criterion
      provides.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Device/cloud errors map per REQ-API-003 with `ehem_last_error` detail
      (device: 400 bad args, 401 validation failed per the doc) — the 1.x
      generic table; replaced at rev 2 by REQ-API-013 for the device legs.
- [x] RESOLVED (live, 2026-07-15): three-leg flow verified against the real
      dev-machine HEM (fw v1.2.2-DIAG) and https://api.encedo.com —
      test_checkin_live green; `hem-tool checkin` reports `status: OK`,
      `cert refreshed: yes` (`newcrt` present). Response shape matches the doc.
      **Device-behavior finding:** the device *accepts* the certificate update
      (status OK, newcrt non-empty) but **keeps serving the old certificate on
      its running TLS server** — at gate time the served cert (expired
      2026-04-18) was unchanged after repeated successful check-ins. Either
      the device applies certificates only on reboot/TLS restart, or the cloud
      is re-delivering the same stale certificate; indistinguishable from
      outside. Consequence handled in REQ-NET-005: an effective-refresh check
      after recovery, with an explanatory error when the device still serves
      the old cert. Re-verify (and record which hypothesis held) after the
      device is next rebooted (reboot binding lands in M7, or manual).
- [x] RESOLVED (root cause, 2026-07-16): reboot did NOT apply the cert —
      neither hypothesis; it is a **firmware v1.2.2 bug**. Evidence:
      - Cloud is fine: decoding the leg-2 `checked` JWT shows a fresh `newcrt`
        (base64 DER chain, CN=my.ence.do, serial C173D2A9…, valid
        2026-07-08 → 2026-10-06) while the device serves the old serial
        116965F1… (expired 2026-04-18) after reboot.
      - Firmware (encedo_firmware @ release/1.2.2 = the device's v1.2.2-DIAG),
        `Firmware/src/api_system.c` `api_post_checkin_newcrt_callback()`:
        the `if (!is_initialised())` guard is commented out
        (`//deprecated … TBD`), so EVERY device takes the uninitialised
        branch — save the cert string to `/tmp/tls.crt` and `return 0`
        (reported as `"newcrt":"OK"`). The initialised-device logic below
        (serial compare → `REPO_DeleteKey_byKID` → `REPO_SaveDER`) is
        unreachable dead code, and nothing in the firmware ever reads
        `/tmp/tls.crt`.
      - The TLS server (`httpsd.c`) loads the cert for an initialised device
        exclusively from the flash key repo (`REPO_GetDER_byDESCR`,
        "TLS cert from Flash") at start — which check-in never updates.
      Consequences: check-in cert rotation can never take effect on an
      initialised fw-1.2.2 device; the SDK's honest error and
      effective-refresh semantics (REQ-NET-005) are correct as shipped.
      Working remediation — EXECUTED successfully 2026-07-16: harvested the
      chain from the check-in leg-2 `newcrt` claim (safety-checked that its
      public key matches the served cert's, so the stored private key stays
      valid), then authenticated `POST /api/system/config` with
      `{"tls":{"crt":"<base64 DER chain>"}}` (scope `system:config`) →
      `{"updated":true,"reboot_required":true}` → `GET /api/system/reboot`.
      Device now serves the new cert (serial C173D2A9…, valid to 2026-10-06);
      system-trust verification passes: `hem-tool status` exit 0 and
      `ctest -L integration` 2/2 green with NO `EHEM_TEST_INSECURE`.
