---
id: REQ-NET-005
title: Automatic certificate recovery via check-in on expired-cert failure
status: implemented
priority: must
revision: 9   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 8: 2026-11-27 (STEP-M14-090 done): needs-reverify → implemented — both rev-6 unit criteria ticked (1b5d24d: the recovery detail names what the check-in delivered — accepted / refused / none — and no request ever goes to /api/system/reboot); the physical criterion (expired certificate → 'reboot required to apply' → reboot → verifies) is carried by STEP-M14-310. Rev 7: 2026-11-27 (STEP-M14-030): record only — cross-reference to REQ-API-013's busy-409 exception for the certificate recovery (status unchanged). Rev 6:2026-11-26 (M14): criteria change — after a retry that still sees the expired certificate the detail follows the check-in's leg-3 `newcrt` (OK → "accepted; reboot required to apply (ehem_system_reboot)", ERROR → "device refused the delivered certificate", absent → "cloud delivered no certificate"; decision D18), the recovery never reboots, the 1.2.2 live records move to History and a physical-validation criterion is added (1.3.1 stores the renewal and applies it at the next reboot, OAS 1949); needs-reverify until STEP-M14-090 (unit) and STEP-M14-310 (physical). Rev 5 = 2026-11-03 (STEP-M13-020 done): the M13 criterion ticked — tls-probe drives the classifier check, green under both TLS backends locally (the pinned prefixes) and in release run 41670085883 (both Linux package steps); needs-reverify → verified (record only, no meaning change). Rev 4 = 2026-10-28 (M13 decomposition, §6.2 approved with the hem-tool split plan 2026-10-27): the end-to-end proof driver changes — `hem-tool recovery` leaves with hem-tool; `tls-probe` (tests/release/tls_probe.c, public API only) drives scripts/release/check-expired-classifier.sh instead; the classification contract is unchanged; needs-reverify until the release job's classifier step is green under both backends (STEP-M13-020, the new criterion). Rev 3 = 2026-10-13 (STEP-M12-030): rework done — the classifier no longer accepts -150; criteria recorded against the tests (no meaning change)
source: user decision 2026-07-15 ("Lib should run check-in automatically when needed, e.g. when TLS is expired"); M1 gate finding (device cert expired 2026-04-18); rev 2 — M12 decomposition 2026-10-12 (§6.2 report approved in chat): the classifier of STEP-M10-065 also accepts wolfSSL verify result `-150`, which is `ASN_BEFORE_DATE_E` (certificate NOT YET valid) in wolfSSL 5.6.6 and 5.7.2 alike — not an older spelling of "expired" as REQ-BUILD-005's record claimed — so the "only expired" criterion is violated; an explicit not-yet-valid criterion is added, status → needs-reverify, rework = STEP-M12-030 (user decision 2026-10-12, ARCHITECTURE.md §11 M12 part A); rev 6 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D18 of the M14 decomposition (inspect the leg-3 `newcrt`, three detail texts, never auto-reboot); OAS 1.3.1 540-543 (PPA: the check-in `newcrt` replaces the stored certificate again, DEV-519) and 1935-1949 (refused while busy; matched to the host name; "The renewed certificate is used after a reboot."), 10304-10314 (the `newcrt` reply: OK / ERROR and the ERROR causes) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 system study 2026-11-26 (item checkin-auto-recovery; SDK src/proto_common.c:163-198 runs the check-in with out = NULL); ARCHITECTURE.md §11 M14 phases 3 and 8
depends_on: ["REQ-SYS-003", "REQ-NET-002", "REQ-NET-003", "REQ-API-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#12-risks--open-questions"]
---

# Automatic certificate recovery via check-in on expired-cert failure

When a device request fails TLS verification **specifically because the
device's certificate has expired**, the SDK SHALL automatically run the
check-in flow (REQ-SYS-003) to refresh the certificate and then retry the
original request once, on a fresh connection, under the context's normal TLS
mode.

**Rationale:** The device's certificate lapses whenever no check-in has run
for a while (found at the M1 gate); without recovery every SDK consumer hits
an opaque TLS failure. Expiry is the one verification-failure class that is
(a) precisely classifiable from the TLS stack and (b) recoverable by
check-in. Broader failures (self-signed, hostname mismatch) stay hard errors
— auto-relaxing on *any* verification failure would let an active MITM
trigger the relaxed path (user-confirmed trigger scope, 2026-07-15).

**When check-in runs** (research: Encedo Manager runs it at every launch to
refresh the cert, set the RTC, and discover updates):
- **Automatic:** the expired-certificate failure above — enabled by default,
  disabled via a context option (`no_auto_checkin`).
- **Manual:** `ehem_system_checkin()` for session-start refresh, RTC-unset
  recovery, or update discovery. These are documented, not automated (a
  read-only call must not mutate device state implicitly).

**After an unsuccessful retry (rev 6, firmware 1.3.x):** when the retry on
the fresh connection still fails on the expired certificate, the SDK
returns the ORIGINAL TLS error (`tls_expired` 1, `ehem_cert_refreshed()`
false) with a detail that follows the leg-3 reply of the check-in it ran:
- `newcrt` `"OK"` → "…; check-in completed: the device accepted the
  renewed certificate; reboot required to apply (ehem_system_reboot)";
- `newcrt` `"ERROR"` → "…; check-in completed, but the device refused
  the delivered certificate";
- no `newcrt` in the reply → "…; check-in completed, but the cloud
  delivered no certificate".

The recovery never reboots the device itself: a reboot ends every bearer
token of every user of the module (OAS 216-221) and interrupts whatever
else runs on it, so it stays the caller's decision.

**Revision 6 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.2.2 never
installed a check-in `newcrt` on an initialised device (the FOLLOW-UP
record below), so the recovery could only ever report "still serves the
old certificate". 1.3.1 fixes that: the check-in replaces the stored
certificate again (OAS 540-543) — but the HTTPS listener keeps the
certificate it loaded, and "the renewed certificate is used after a
reboot" (OAS 1949). An in-call retry therefore still meets the expired
certificate on 1.3.1 too; what changed is that a reboot now helps, and
whether it will is visible in the leg-3 reply (`newcrt` OK / ERROR, or
absent when the cloud sent none; OAS 10304-10314 lists the ERROR causes:
busy, no memory, not a certificate, wrong host name or key, no stored
certificate to replace, save or delete failure — and `OK` also covers a
delivered certificate with the stored one's serial, nothing to do).
Telling the caller which of the three happened turns an opaque
"may be required" into an actionable message (user decision D18). The
classifier, the single retry, the opt-out and the `cert_refreshed`
semantics are unchanged. The virtual HEM cannot exercise any of this —
its TLS is terminated by the playground front end, not by the module —
so the live proof is physical (STEP-M14-310).

**Exception (REQ-API-013; 2026-11-27, STEP-M14-030):** when the recovery's own check-in meets a device 409 (busy: software install or disk format; self-test failure state), the call returns `EHEM_ERR_STATE` with the check-in's `http_status` 409 and the original cause first in the detail — the device state is the actionable fact; every other check-in failure keeps the original rc as stated above. Record only: the exception is REQ-API-013's approved "a 409 during a recovery surfaces as EHEM_ERR_STATE" rule.

**Acceptance criteria:**
- [x] Expired-cert failure with auto-recovery enabled: check-in runs, the
      original request is retried once on a fresh connection, and the caller
      sees the retried result (unit test via fake transport asserting the
      request sequence).
      *(`tests/unit/test_checkin.c` `test_auto_recovery`: 5 requests — status,
      the three check-in legs, the retry on a fresh connection under the
      normal posture — caller gets the retried result, `ehem_cert_refreshed`
      true.)*
- [x] The trigger classifies **only** expired certificates (TLS verify result
      `certificate has expired` — OpenSSL verify result 10, wolfSSL `-151`
      `ASN_AFTER_DATE_E`, or the stacks' texts); other TLS failures return
      unchanged (unit test).
      *(2026-10-13, STEP-M12-030: the verdict is the pure, hidden
      `ehem_curl_tls_expired()` (`src/transport_curl.c`, declared in
      `transport_curl.h`), unit-tested in `tests/unit/test_transport_curl.c`
      `test_tls_expired_classifier` — expired by code (10, -151) and by text,
      self-signed / hostname / unknown-CA / non-TLS codes unclassified;
      `test_checkin.c` `test_non_expired_failure_no_recovery` pins the
      unchanged return. Measured the same day against local endpoints: libcurl
      8.5.0 + OpenSSL 3.0.13 reports verify result 10 and "SSL certificate
      problem: certificate has expired"; the release pin libcurl 8.10.1 +
      wolfSSL 5.7.2 reports verify result **0** and "server verification
      failed: certificate has expired." — there the text decides.)*
- [x] Not-yet-valid is NOT expired (rev 2, 2026-10-12): a verify result of
      wolfSSL `-150` (`ASN_BEFORE_DATE_E`) or OpenSSL `9`
      (`X509_V_ERR_CERT_NOT_YET_VALID`) returns the original TLS error
      unchanged — no check-in leg, `tls_expired` false (unit test). *(The
      STEP-M10-065 classifier accepted `-150` on a mistaken record; `-150`
      is "not yet valid" in 5.6.6 and 5.7.2 alike. Rework: STEP-M12-030.)*
      *(2026-10-13, STEP-M12-030: `-150` removed; `9` / `-150` now return 0
      before the text fallback, so no wording can turn them into "expired";
      the texts "certificate is not yet valid" (OpenSSL), "certificate not
      valid yet." (libcurl 8.10.1 + wolfSSL 5.7.2, verify result 0) and
      "current date before" are unclassified — `test_tls_expired_classifier`;
      `test_checkin.c` `test_not_yet_valid_no_recovery`: one request, the
      original `EHEM_ERR_NETWORK` with the not-yet-valid text,
      `tls_expired` 0, no check-in. End to end against real handshakes:
      `scripts/release/check-expired-classifier.sh` now also serves a
      not-yet-valid leaf (`make-expired-cert.py` mints `future-*.pem`) and
      requires that `hem-tool recovery` does NOT diagnose it as expired while
      its https probe fails on the date — passed 2026-10-13 on the dev build
      (libcurl 8.5.0 / OpenSSL) and on a Release build against the pinned
      wolfSSL 5.7.2 + libcurl 8.10.1 prefix, both cases each; the release
      job runs it on every build.)*
- [x] `no_auto_checkin` option disables the behavior: no extra requests, the
      original error is returned (unit test).
      *(`test_checkin.c` `test_auto_recovery_optout`: one request, the
      original error, no refresh.)*
- [x] Recovery failure (check-in itself fails): the ORIGINAL TLS error is
      returned with `ehem_last_error` detail noting the failed recovery
      attempt; no recursion (check-in legs never trigger auto-recovery —
      guard unit test).
      *(`test_checkin.c` `test_recovery_failure_reports_original` (detail
      "automatic check-in recovery failed") and `test_recursion_guard` (an
      expired failure inside the check-in: 2 requests, no nested recovery).)*
- [x] A performed refresh is queryable via `ehem_cert_refreshed(ctx)` so
      consumers (hem-tool, REQ-TOOL-002) can inform the user.
      *(`test_auto_recovery` true after an effective refresh;
      `test_device_still_serves_old_cert` false when the retry still fails.)*
- [x] M13 (rev 4): `scripts/release/check-expired-classifier.sh` drives
      `tls-probe` (`tests/release/tls_probe.c`, public API only): the expired
      leaf → `tls_expired=1`, the not-yet-valid leaf → `tls_expired=0` with the
      date text — green locally on both backends and in the release job's
      classifier steps under both backends (run id; STEP-M13-020).
      *(2026-11-03: tls-probe creates the context with the CA file and the
      automatic check-in OFF — the verdict is set either way — so nothing but
      the one handshake leaves the process. Locally: the dev builds (Ubuntu's
      libcurl 8.5.0 on OpenSSL 3.0.13) and the Release builds against the
      pinned prefixes — libcurl 8.10.1 on wolfSSL 5.7.2 reports "server
      verification failed: certificate has expired." → `tls_expired=1` and
      "… certificate not valid yet." → `tls_expired=0`; libcurl 8.10.1 on
      OpenSSL 3.5.9 "certificate has expired" / "certificate is not yet valid"
      likewise. Release run 41670085883 (dispatch on development, ef63648):
      the classifier check runs inside the two Linux package steps of
      package.sh (wolfSSL build on ports 8443/8444, OpenSSL build on
      8445/8446), both green.)*
- [x] Rev 6 (STEP-M14-090): the automatic recovery runs its internal
      check-in with a result and, when the retry still fails on the expired
      certificate, returns the original error with the detail for leg-3
      `newcrt` "OK", "ERROR" and absent as stated above — three unit cases
      (`tests/unit/test_checkin.c`, next to `test_device_still_serves_old_cert`)
      asserting the rc, `tls_expired` 1, `ehem_cert_refreshed()` false and
      the detail text. — 2026-11-27: `test_device_still_serves_old_cert`
      (`newcrt` OK), `test_still_expired_cert_refused` (ERROR),
      `test_still_expired_no_cert_delivered` (absent), each through
      `run_still_expired`: `EHEM_ERR_NETWORK`, `tls_expired` 1,
      `http_status` 0, `ehem_cert_refreshed()` false, five requests (status,
      the three legs, the retry on a fresh connection) and the whole detail
      "/api/system/status: certificate has expired; check-in completed: the
      device accepted the renewed certificate; reboot required to apply
      (ehem_system_reboot)" / "…; check-in completed, but the device refused
      the delivered certificate" / "…; check-in completed, but the cloud
      delivered no certificate". `src/proto_common.c` (`implements:
      REQ-NET-005`): `ehem_checkin_run(ctx, 1, &delivered)` and
      `recovery_outcome()` (OK = `cert_updated`; any other present value
      reads as refused); the single retry, the recursion guard, the opt-out
      and `cert_refreshed` unchanged (`test_auto_recovery`,
      `test_recursion_guard`, `test_auto_recovery_optout` green as before).
- [x] Rev 6: in every recovery sequence (success, still-expired, failed
      check-in) the fake transport sees no reboot request — the recovery
      never calls `/api/system/reboot` (unit, request paths asserted). —
      2026-11-27 (STEP-M14-090): `assert_no_reboot()` walks every captured
      request path in `test_auto_recovery` (success), the three still-expired
      cases (a reply queued after the retry stays unconsumed: exactly five
      requests), `test_recovery_failure_reports_original` (failed check-in),
      `test_recovery_checkin_409_state` (busy check-in) and
      `test_recursion_guard`; also after explicit check-ins that return
      `newcrt` OK (`test_checkin_cert_updated_from_newcrt`).
- [ ] Physical validation (STEP-M14-310): on the physical 1.3.1 device
      with an expired certificate (when one occurs or can be arranged), a
      request under system trust triggers the recovery and reports
      "reboot required to apply" (`newcrt` OK); after `ehem_system_reboot`
      the same request verifies under system trust. If no expired
      certificate can be arranged, that is recorded here and the criterion
      stays open.
      — 2026-12-13 (STEP-M14-310): not run: no expired certificate
      occurred on either unit during the step, and none was arranged.
      The user skipped the remaining physical tests on 2026-12-13 ("Skip
      remaning tests"), and STEP-M14-310 closed without them. Open.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] RESOLVED (live, 2026-07-15): demonstrated against the real dev-machine
      HEM with its expired certificate. `hem-tool status` under system trust
      triggered the full recovery: expired-cert classification (curl
      CURLE_PEER_FAILED_VERIFICATION + CURLINFO_SSL_VERIFYRESULT==10) →
      3-leg check-in through https://api.encedo.com (succeeded, device
      accepted the cert update) → fresh-connection retry. The retry still
      failed because the device keeps serving the old certificate until
      reboot (see REQ-SYS-003 finding), so the SDK returned the ORIGINAL
      error with the explanatory detail "...check-in completed and the device
      accepted a certificate update, but it still serves the old certificate —
      a device reboot may be required to apply it". Semantics pinned by this
      finding: `ehem_cert_refreshed()` reports true only when the refresh
      took EFFECT (retry verified), not merely when the check-in flow
      completed. Full happy-path (retry succeeds → caller gets the result +
      cert_refreshed) is covered by unit tests; live re-verification of the
      happy path awaits a device whose cert applies immediately or a
      post-reboot run.
- [x] FOLLOW-UP (2026-07-16): a device reboot did NOT apply the cert. Root
      cause is a firmware v1.2.2 bug (see REQ-SYS-003 root-cause finding):
      `api_post_checkin_newcrt_callback` never updates the flash key repo on
      an initialised device (dead code behind a commented-out guard), so
      auto-recovery can never take live effect against fw 1.2.2 — the cloud
      does deliver a fresh cert, and the SDK's behavior (return the ORIGINAL
      error + "still serves the old certificate" detail, cert_refreshed
      false) is confirmed correct. Live happy-path verification is deferred
      until a firmware with fixed newcrt handling, or until the cert is
      installed manually via `POST /api/system/config` `{"tls":{"crt":…}}`
      + reboot (after which the trigger no longer reproduces until the next
      expiry).
