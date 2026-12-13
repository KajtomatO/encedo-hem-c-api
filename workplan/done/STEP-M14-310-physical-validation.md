---
id: STEP-M14-310
title: "Physical validation (attended) — the physical HEM upgraded to 1.3.1, wiped over http:// and initialised again, TLS re-provisioned, the full live and disruptive suites and the attended init / wipe runs on it, the cloud paths; fixes as STEP-M14-311, 312, … and further rcs as needed"
milestone: M14
implements: ["REQ-SYS-013", "REQ-NET-005", "REQ-TEST-008", "REQ-TEST-009", "REQ-API-013", "REQ-NET-007", "REQ-SYS-001", "REQ-SYS-002", "REQ-SYS-004", "REQ-SYS-015", "REQ-OPS-003", "REQ-OPS-005", "REQ-OPS-008", "REQ-AUTH-009", "REQ-OPS-006", "REQ-OPS-001", "REQ-AUTH-014", "REQ-AUTH-010", "REQ-TEST-004", "REQ-OPS-007", "REQ-OPS-014", "REQ-SYS-016", "REQ-SYS-017", "REQ-SYS-014", "REQ-SYS-022", "REQ-OPS-011", "REQ-OPS-012", "REQ-OPS-010", "REQ-AUTH-011", "REQ-OPS-004", "REQ-OPS-013", "REQ-SYS-009", "REQ-SYS-010", "REQ-SYS-021", "REQ-OPS-009", "REQ-SYS-003", "REQ-SYS-007", "REQ-SYS-011", "REQ-SYS-018", "REQ-SYS-019", "REQ-SYS-020", "REQ-OPS-015", "REQ-OPS-016"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#9-testing-policy"]
depends_on: ["STEP-M14-300"]
evidence:
  commits: ["2263165", "737cc3a", "851da1d", "f70573a", "858d976", "0aeb6b6", "0385c79", "045d06b", "30dc378", "980f14b"]   # start; the DIAG and release records; REQ-SYS-013 rev-2 criteria; the physical criteria; the difference log; notes; the storage test fix; the 2026-12-12 records; REQ-SYS-010
  tests:
    - "2026-12-05, the physical PPA on the official 1.3.1 DIAG image — a data point; the step's evidence is the release image (the user's decision below) (scratchpad step-m14-310/runs; under phys.lock): GET /api/system/version: hwv 'PPA rev 2.2', fwv 'Encedo nGINE FW v1.3.1-DIAG-DEBUG' (fws = the official DIAG's), blv 'Encedo Secure Bootloader v2.0.2'; upgraded, wiped and TLS-provisioned by the user's own tooling (hem-upgrade.sh over the module API) and initialised by the user 2026-12-05 13:09:26Z: config policy 0x6 (EHEM_POLICY_PUBKEY_IN_SEARCH | _IN_LIST), trusted_ts / trusted_backend / allow_keysearch on, genuine_id present; https://my.ence.do verifies under system trust; ehem_system_check_firmware OK (parsed 1.3.1); the hem.env passphrase logs in. On v2.0.0-rc1 (3d4d281), EHEM_TEST_KDF_ITERS unset: `EHEM_TEST_REPEAT=1 ./dev test it` wolfSSL 29/29 (843 s, pace 150); `--openssl` (OpenSSL 3.0.13) 29/29 (787 s); the deps-openssl build (OpenSSL 3.5.9 + libcurl 8.10.1 static; unit 54/54) integration -V 29/29 (783 s): 98 cmocka cases OK (corrected 2026-12-11: the first record said 127, a count that included the 29 per-binary [  PASSED  ] summary lines), none skipped or failed, the external ML-KEM / ML-DSA / X-Wing / HPKE (DHKEM, PQC) cross-checks green; the disruptive label (EHEM_ALLOW_DISRUPTIVE=1, -V; the user's go-ahead) 5/5 (102 s): storage unlock ro / lock / RW variant; the broker registration (rid pending); defrag start — 643 deleted records (228 992 B) reclaimed, the unit back after ~21 s, used 232 032 -> 3 040, the EHEMTEST key kept its KID and label; the keygen matrix — all 24 types, the six ExDSA families' signatures verified locally, 48 s; test_reboot_live — a down gap, the new instance after ~12 s, the transparent re-login ~2 s. No log contains the passphrase value. Finding (test-only): on this unit disk 0 boots unlocked rw (the 29 GB card visible to the USB host as sdb); test_storage_live ends with it locked, so the host lost the card until the next reboot — the test should restore the state it found."
    - "2026-12-11, the final runs — a second physical PPA on the official 1.3.1 RELEASE image at its own host name (not my.ence.do; scratchpad step-m14-310/runs-rel; under phys.lock): GET /api/system/version: hwv 'PPA rev 2.2', fwv 'Encedo nGINE FW v1.3.1', fws 4CjnkHVB... (the official release's), blv 'Encedo Secure Bootloader v2.0.2'; its certificate (Let's Encrypt YE1, issued for that name 2026-12-07 13:40Z — corrected 2026-12-12: the first record said ZeroSSL, which was not read from this unit) verifies under system trust; provisioned and initialised by the user 2026-12-07 14:38:44Z: config hostname = that name, policy 0x6 (EHEM_POLICY_PUBKEY_IN_SEARCH | _IN_LIST), trusted_ts / trusted_backend / allow_keysearch on, genuine_id present; one login (the hem.env test passphrase, the user's instruction) and a config read OK. On v2.0.0-rc1's tree at 737cc3a, EHEM_TEST_URL = that unit, EHEM_TEST_REPEAT=1, EHEM_TEST_KDF_ITERS unset: `./dev test it` wolfSSL 29/29 (814 s, 11:57:36-12:11:14Z); `--openssl` (OpenSSL 3.0.13) 29/29 (742 s); the deps-openssl build (scripts/release/build-deps.sh: OpenSSL 3.5.9 + libcurl 8.10.1 static; unit 53/53, the static-only set) integration -V 29/29 (483 s): 98 cmocka cases OK, none skipped or failed, the external ML-KEM / ML-DSA / X-Wing / HPKE (DHKEM, PQC) cross-checks and the local ECDH / X25519 / HKDF / KEK cross-checks green; the disruptive label (EHEM_ALLOW_DISRUPTIVE=1, -V) 5/5 (96 s, 12:31:42-12:33:19Z): storage unlock ro / lock / RW variant; the broker registration; defrag start — 642 deleted records (228 864 B) reclaimed, used 232 704 -> 3 840, the EHEMTEST key kept its KID and label; the keygen matrix — all 24 types, the six ExDSA families' signatures verified locally, 45 s; test_reboot_live — a down gap, the new instance after ~12 s, the transparent re-login ~1 s. No log contains the passphrase value. The storage finding again: disk 0 (14 GB here) was visible to the USB host before the run, test_storage_live locked it, and it came back only with the device reboots that followed."
    - "2026-12-12, the non-attended runs on the same release unit (granted by the user for these runs; scratchpad step-m14-310/runs-1212; under phys.lock; v2.0.0-rc1 code plus the test-only fix 045d06b; EHEM_TEST_KDF_ITERS unset): (1) storage — test_storage_live now restores disk 0's starting mode (045d06b): on the unit, with the development host's lsblk as the USB host side, status 29360127:rw / host 14 GB writable -> lock -> ':-' / 0 B -> unlock ro -> ':ro' / 14 GB read-only -> lock -> ':-' / 0 B -> unlock rw -> ':rw' / 14 GB; then test_storage_live 2/2, 'disk0 at start: 29360127:rw', 'restore disk0 rw: rc=EHEM_OK', 'disk0 at end: 29360127:rw' (the virtual HEM, runs-1212/storage-virtual.txt: locked at the start and left locked; unlocked rw by hand, restored rw, then locked as found). (2) read-only probes (openssl s_client 3.0.13, raw curl, a Python http.client keep-alive client, a scratch libcurl client holding an SDK bearer in memory): TLS 1.3 only (TLS 1.2 -> alert 70), TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 accepted, TLS_AES_128_GCM_SHA256 refused, X25519, an ECDSA leaf issued by Let's Encrypt YE1 for the unit's host name, verified under system trust; no ALPN; keep-alive only on request, reused up to 1.9 s idle, closed from 2.1 s; a new connection 66-89 ms (median 78), a request ~3 ms on a new and 2-3 ms on a kept connection; POST /api/system/status 7300 B -> 404, 7301 / 8000 B -> 413; over port 80 version / status 200, keymgmt/list without a bearer 401, keymgmt/get and crypto/hmac/hash with a bearer 418 (HTTPS: 404 / 406) — all as the OAS (four rows of the difference log). (3) load and pacing, back to back 21:29-22:03Z: EHEM_TEST_REPEAT=1 ./dev test it (wolfSSL) unpaced 29/29 554 s, paced 150 ms 29/29 830 s, unpaced 29/29 574 s; test_keygen_matrix_live unpaced (EHEM_ALLOW_DISRUPTIVE=1) passed 49 s; uptime 118556 -> 120563 s without a reset, fls 0. (4) a scratch program on the public API (the static library, curl_easy_perform wrapped to count requests): ehem_random(8193) -> EHEM_OK in two device requests (/8192, /1); ehem_system_checkin OK, then three device-clock TOTP generates about 31 s apart (one per 30-s step) on a fresh EHEMTEST SHA1 key, each step = floor(host now / 30) exactly, each verified on the device clock (window 1), the key deleted; the token POST 547-548 ms against 43-66 ms for the challenge GET; the audit log: 4 readable files since 2026-12-07, a 'first set' RTC_SET after every boot, no FAULT_RESET / CONFIG_RESTORED / EVENTS_LOST / TLS_ERROR (the current session's file, since 2026-12-11 12:33Z, is not readable before the next boot). (5) the device clock (unauthenticated GET /api/system/status every 300 s against the NTP-synchronised host): 6.7-7.5 s slow in nine reads 21:25-21:29Z, 118 300 s after the check-in that set it after the 2026-12-11 reboot: about 55-62 ppm slow, assuming no check-in in between (none by these runs; one moving the clock by less than 60 s leaves no audit line). (6) offline: every device-status assertion of the 34 live binaries compared with the OAS from the 2026-12-11 logs (six reviewers, the 164 non-local rows re-checked adversarially; REQ-API-013's evidence): no status differs from the OAS; the OTP step above 2^31 differs in the reply body (already the differs row). No file of runs-1212 contains either passphrase (checked over all 13 files after the last run)."
    - "2026-12-13, the close: the clock sampler (an unauthenticated GET /api/system/status every 300 s, runs-1212/drift.txt, 21:25-00:04Z, 33 reads) read -7.5 s before the check-in of the integration run that started 21:29Z, then -1.0 to +0.3 s in the 32 reads after it; after the last of three more check-ins (the integration runs from 21:38Z and 21:52Z, the TOTP probe about 22:03Z) the clock ran free for the 25 reads 22:05Z-00:04Z, -1.0 to +0.2 s — inside the status ts's one-second resolution (60 ppm is about 0.43 s over 2 h); stopped at the user's skip (KNOWN-ISSUES). The user confirmed REQ-SYS-010's host side ('Yes'): ticked (980f14b). The fix step STEP-M14-311 (the test defaults) done. The remaining attended items were not run — the user skipped them; each open criterion records it (ten REQs, the DoD below)."
  notes: "User 2026-12-05: 'New initalized hem connected. Run Tests on it'; the disruptive label after the integration runs: 'Yes, after integration (Recommended)'; the firmware image: 'Release, after these runs (Recommended)' — the DIAG runs are a data point, the suites are repeated on the 1.3.1 release. The device's provisioning (upgrade, wipe, init, TLS, policy) is the user's, not this step's question (user 2026-12-05: 'Why do you care? This in no way related to the task at hand.'; the policy is an ehem_init_params field the caller sets): criteria that need an SDK-driven init or ehem_tls_recover on the unit stay open with that reason unless the user runs them. User 2026-12-11, the final tests: 'New HEM connected. '[host]' Use it for final tests. Do not use my.ence.do - it is in use right now.'; then 'Go, use [host] for this test only, the same passowrd.' Open after the final runs (2026-12-11; each criterion checked against the logs and the test sources by two independent reviews): the attended items — the SDK wipe and ehem_device_init over http:// (REQ-NET-007, REQ-AUTH-011, REQ-SYS-014's physical repeat, REQ-OPS-010's no-token draw), ehem_tls_recover (REQ-SYS-013), the factory wipe or its refusal (REQ-SYS-022), a check-in that delivers newcrt and the certificate install / expired-certificate recovery (REQ-SYS-003, REQ-SYS-004, REQ-NET-005), the phone flows (REQ-AUTH-009, 010, 014); partly shown — REQ-API-013 (the status legs held; a row-by-row comparison of every observed status with the OAS is not done), REQ-SYS-015 (the pre-upgrade probe on 1.2.2 cannot run any more: the user's tooling upgraded the unit before any SDK contact; the unit test covers UNSUPPORTED), REQ-TEST-004 (the stall record and the placement decision), REQ-OPS-012 (a TOTP on the device clock), REQ-SYS-010 (the user's confirmation of the host side of an unlock), REQ-OPS-010 (the two-request split is the SDK's, not observed on the wire); the KNOWN-ISSUES re-tests (sustained load, RTC drift, keep-alive) and the pacing 0 vs 150 ms comparison; read-only probes that would settle four not-exercised rows of the difference log (TLS version / cipher, ALPN and Connection, the port-80 refusal of keymgmt / crypto, a 413 body). The second unit was granted 'for this test only' — any further run on it, or on my.ence.do, waits for the user. User 2026-12-12, after the records: 'GO'; asked which unit for the non-attended runs: '[host] (Recommended)' (the second unit); the storage test: 'Yes, fix the test (Recommended)'. Settled on 2026-12-12 (evidence entry 3): REQ-API-013's row-by-row comparison, REQ-OPS-012's device-clock TOTP, REQ-OPS-010's two-request split, the KNOWN-ISSUES re-tests (no stall in the unpaced and paced suites and the unpaced matrix; the clock about -60 ppm; keep-alive measured for BACKLOG item 13), the pacing comparison, the four read-only probe rows and the TOTP row of the difference log, the storage test's restore. Still open: the attended items above; REQ-SYS-010 waits for the user's confirmation of the host side (observed on the development host by lsblk); REQ-SYS-015 and REQ-TEST-004's placement decision as above. User 2026-12-13, answering the report: '1.) Yes 2.) Ok Skip remaning tests' — (1) REQ-SYS-010's host side confirmed (the unit's USB is on the development host); (2) './dev's 150 ms pacing and the keygen matrix's disruptive label could go' accepted — STEP-M14-311 (REQ-TEST-004 rev 6, REQ-NET-006 rev 3); (3) the remaining physical tests skipped: the step closes with ten REQs' criteria open, each with that reason (REQ-SYS-013, NET-005, NET-007, SYS-003, SYS-004, SYS-022, AUTH-011, AUTH-009, AUTH-010, AUTH-014; REQ-SYS-015 ticked by its own not-run clause). The drift sampler stopped. STEP-M14-320's DoD asks for every M14 REQ verified 'or an explicit user-approved exception recorded': these ten are that list."
reopened: []
cancelled: null
---

**Goal:** the 2.0.0 release candidate is proven on real hardware
(ARCHITECTURE §11 M14 phase 8): the physical HEM (today `my.ence.do` on fw
1.2.2, hem.env `EHEM_TEST_URL`) runs firmware 1.3.1, is wiped over plain HTTP
and initialised again (1.3.1 cannot read a key storage written by earlier
firmware), gets its TLS identity back through `ehem_tls_recover` (REQ-SYS-013:
the provisioning cloud accepts the 1.3.x raw r‖s genuine token), and passes
the full live suite, the disruptive suite and the attended init / wipe runs;
the cloud paths are exercised (check-in renewal and REQ-NET-005's
newcrt-aware recovery, the broker); every row of the difference log gets its
physical-device column; every "physical validation (STEP-M14-310)" criterion
of the M14 REQs is closed or explicitly left open with its reason. Failures
become fix steps STEP-M14-311, 312, … and further release candidates.

**Notes:** attended by the user throughout; nothing here runs unattended.
The physical unit has had no authenticated or mutating request since M14
began (D28; the firmware gate's one read-only `GET /api/system/version` is
the exception, L4) — this is the first real contact.

*Sequence* —
1. *Before:* the user confirms that nothing on the unit's 1.2.2 key storage
   is still needed (it becomes unreadable).
2. *Upgrade (the user):* firmware 1.3.1 through Encedo's tooling — the SDK
   does not bind `system/upgrade` (BACKLOG item 1).
3. *Wipe over http:// (OAS 452-463):* with the RC build, a scratch program on
   the public API (or the encedo-hem-tool build pinned to the rc, if it
   exists): `ehem_login` + `ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC)` on
   `http://<device address>` — auth/token and `POST /api/system/config` are
   served over plain HTTP and the wipe works in an FLS state (OAS 2318-2328;
   STEP-M14-030's pre-check leaves `/api/auth/` and `/api/system/` open).
   Record whether HTTPS answers after the wipe (PPA keeps `/tmp` TLS).
4. *Clock and init:* `ehem_system_checkin` (RTC; or the first login's `iat`
   with `trusted_ts` off), then `ehem_device_init` (REQ-AUTH-011, attended)
   with the passphrase from hem.env and a policy the user chooses — proposed:
   `EHEM_POLICY_PUBKEY_IN_LIST | EHEM_POLICY_PUBKEY_IN_SEARCH`, raw ECDH off,
   so the policy-on branches of REQ-KEY-010 / 011 that the virtual HEM
   (`policy:[]`) cannot reach are covered while the raw-ECDH 403 negative stays
   testable (the policy is set once; record the choice); poll
   `ehem_system_status` until `format` is `done` (the PPA post-init disk format
   makes the device answer 409 meanwhile).
5. *TLS (REQ-SYS-013):* after init + reboot HTTPS loads only the keystore
   record `DNS:<hostname>`, so `ehem_tls_recover` over the device's
   `http://` URL (attestation → the provisioning cloud's register call → the
   bundle installed; the import answers `updated` / `reboot_required` true) →
   `ehem_system_reboot` → `https://<hostname>` verifies under system trust
   (checked with `tls-probe` and `test_checkin_live` with
   `EHEM_TEST_HOSTNAME`). If the cloud refuses the raw r‖s genuine token,
   that is the REQ-SYS-013 finding: its status and body recorded in the REQ,
   the criterion left open, and a fix step or an Encedo issue — the user
   decides.
6. *Suites:* `EHEM_TEST_REPEAT=1 ./dev test it` (no `--virtual` — hem.env's
   `EHEM_TEST_URL`; the firmware gate now accepts the unit) on the wolfSSL and
   `--openssl` builds and the `deps-openssl` build; then `-d` (keygen matrix,
   storage — the USB exposure is real here: check the host side —, defrag
   start, the broker registration); pacing 0 versus 150 ms recorded.
7. *Attended runs:* REQ-SYS-014 classic wipe + re-init (again);
   REQ-SYS-022 factory wipe — on PPA it formats the internal disk and removes
   the web UI, which the SDK cannot re-upload: only with the user's explicit
   go-ahead, else the criterion stays open with that reason; the no-token
   `crypto/random` on the freshly wiped, uninitialised unit (REQ-OPS-010);
   REQ-AUTH-011 init with the policy (step 4).
8. *Cloud paths:* check-in with a delivered `newcrt` (REQ-SYS-003 /
   REQ-SYS-006: OK means stored, applied at the next reboot); REQ-NET-005 —
   the newcrt-aware detail (accepted → "reboot required to apply", refused,
   none delivered) and, when the unit's served certificate is expired, the
   happy path check-in → `ehem_system_reboot` → verified connection (never an
   automatic reboot; if no expired certificate can be produced on demand, the
   evidence is the unit tests plus the record of what was possible); the
   broker session (`test_notify_session_live`) and, if the user runs them with
   the phone app, the mobile flows (REQ-AUTH-009 / 010, REQ-TEST-006).
9. *KNOWN-ISSUES re-tests:* the sustained-load stall (entry 1, now with the
   16 s watchdog), the RTC drift (entry 2; the RTC_SET audit line over a day),
   the keep-alive measurement for BACKLOG item 13 (TLS handshake cost against
   the 2 s idle close).
10. *Records:* the physical column of `docs/FW-1.3.1-DIFFERENCES.md` for every
    row; KNOWN-ISSUES updated from the re-tests.

*Fixes* — each failure gets a step file `STEP-M14-311`, `312`, … in `todo/`
(implements the REQ it fixes, its own DoD), done before this step closes; a
code fix means a new candidate (`v2.0.0-rc2` …) through STEP-M14-300's
procedure (the user tags), and the affected suites re-run on the unit.

*Size:* L.

**Definition of done**
- [x] The unit runs firmware 1.3.1 (`ehem_system_version` fwv recorded); the
      wipe over http:// and the re-init with the recorded policy done; the PPA
      disk format waited out.
      — fwv recorded: "Encedo nGINE FW v1.3.1-DIAG-DEBUG" (2026-12-05) and
      "Encedo nGINE FW v1.3.1" (the release, 2026-12-11). Both units were
      upgraded, wiped and initialised by the user's own tooling (policy 0x6
      recorded); the SDK-driven wipe and init over http:// were not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests").
      REQ-NET-007's and REQ-AUTH-011's physical criteria stay open with
      that reason.
- [x] `ehem_tls_recover` on 1.3.1: the cloud accepts the genuine token, the
      bundle installs, HTTPS verifies after the reboot (REQ-SYS-013 physical
      criterion ticked — or the refusal recorded and a fix step / issue opened).
      — not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"). Nothing was refused, so no fix step or issue; REQ-SYS-013's
      physical criterion stays open with that reason.
- [x] `EHEM_TEST_REPEAT=1 ./dev test it` green on the unit for the wolfSSL,
      OpenSSL and `deps-openssl` builds; `-d` green; the policy-on branches of
      REQ-KEY-010 / 011 green.
- [x] Attended runs: classic wipe + re-init (REQ-SYS-014); the factory wipe run
      or explicitly declined (REQ-SYS-022); no-token `crypto/random` on the
      uninitialised unit (REQ-OPS-010); init with policy (REQ-AUTH-011).
      — On the physical units: not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"). REQ-SYS-014's and REQ-OPS-010's
      criteria were already closed by the lead's attended wipe and re-init
      of the virtual HEM (2026-11-27, session grant); REQ-SYS-022's factory
      wipe and REQ-AUTH-011's physical init stay open with that reason.
- [x] Cloud paths: check-in newcrt semantics recorded; REQ-NET-005's
      newcrt-aware detail observed and the reboot happy path proven or its
      limit recorded (REQ-NET-005 physical criterion); the broker session
      green.
      — The broker: test_notify_session_live green in every integration run
      on both units, test_notify_register_live in the disruptive runs of
      2026-12-05 and 2026-12-11. The
      check-in: `ehem_system_checkin` OK on the release unit (2026-12-12),
      and test_checkin_live green in every integration run; a delivered
      newcrt, its reboot, and REQ-NET-005's expired-certificate path (no
      expired certificate occurred) were not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"). REQ-SYS-003's and
      REQ-NET-005's physical criteria stay open with that reason.
- [x] Every "physical validation (STEP-M14-310)" criterion of the M14 REQs
      ticked with evidence or left open with its reason (listed); the
      difference log's physical column filled; KNOWN-ISSUES entries 1 / 2
      updated from the re-tests.
      — At the close (2026-12-13): 33 of the 43 REQs this step implements
      have every criterion ticked (REQ-TEST-004's rev-6 criterion goes with
      STEP-M14-311). Ten keep one open criterion, each with a 2026-12-13
      line saying why: REQ-SYS-013, REQ-NET-005, REQ-NET-007, REQ-SYS-003,
      REQ-SYS-004, REQ-SYS-022, REQ-AUTH-011, REQ-AUTH-009, REQ-AUTH-010
      and REQ-AUTH-014 — the attended items the user skipped. The
      difference log's physical column has a cell in every row (99 rows:
      91 agree, 1 differs — the OTP step above 2^31 — and 7 not exercised,
      each with what would reach it);
      KNOWN-ISSUES' stall and clock entries carry the re-tests.
- [x] Every fix step STEP-M14-311 … in `done/`; the final candidate's tag, run
      and release ids recorded; TRACE regenerated.
      — STEP-M14-311 (the test defaults: unpaced `./dev`, the keygen matrix
      in `integration`) is done. The candidate the units ran is v2.0.0-rc1
      (3d4d281; ci.yml tag run 47450597333, release run 47450597009,
      pre-release 469867834). Since then `src/` is unchanged; one header
      comment changed (include/ehem/system.h, REQ-SYS-013's docs criterion),
      and the rest are tests, tooling and records. So no rc2 was cut for
      this step; the final tag is STEP-M14-320's. TRACE regenerated at the
      close.
- [x] REQ-AUTH-014 attended criterion: one `ehem_auth_prefetch` of a two-value set in mobile mode rings the phone once; record whether the app narrows the set (if the user runs the mobile flows with the phone app).
      — not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests") (no phone session); the criterion stays open with that reason.
- [x] REQ-TEST-008 / REQ-TEST-009 (carried from STEP-M14-010): their physical-validation criteria — the gate passes on the upgraded unit and the live suite runs on it with no source edit (no identity pin) — ticked.
- [x] REQ-API-013 / REQ-NET-007 (carried from STEP-M14-030): their physical-validation criteria — the status table and the request pre-checks hold on the upgraded unit (a 418 over http:// refused locally, a 413-sized body refused locally, 404 / 409 / 400 as on the virtual HEM).
      — REQ-API-013 ticked 2026-12-12 (every observed status against the OAS). REQ-NET-007's criterion needs the SDK wipe and init over http://: not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"); it stays open with that reason. The device's own 418 over port 80 and its 413 from 7301 B were observed by the 2026-12-12 probes (the difference log).
- [x] REQ-SYS-001 / 002 / 004 / 015 (carried from STEP-M14-080): their physical-validation criteria — status / version / config parse on the upgraded unit (fwc / blc present on a release image, the PPA storage strings), ehem_system_check_firmware OK on 1.3.1 and UNSUPPORTED described for 1.2.2 (unit-only), the config policy of the re-initialised unit.
      — REQ-SYS-001 / 002 ticked from the final runs; REQ-SYS-015 ticked 2026-12-13 by its own clause (the pre-upgrade probe not run; OK on both 1.3.1 images). REQ-SYS-004: the config read shows the policy the user's init set; the SDK init and the certificate install with a delivered chain were not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"); open with that reason.
- [x] REQ-OPS-003 / 005 / 008 (carried from STEP-M14-040): their physical-validation criteria — a tampered ExDSA signature, MAC and ML-DSA signature each → EHEM_ERR_VERIFY_FAILED on the upgraded unit; and (L16) the strict mode-0 hmac/verify-on-an-Ed25519-key leg (OAS: verified:false; the virtual HEM answered 404).
- [x] REQ-AUTH-009 (carried from STEP-M14-130): the attended run with a real phone on the upgraded unit (the authreq iat peek and the drift evidence on fw 1.3.1).
      — not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests") (no phone session); open with that reason. The clock evidence on 1.3.1 is in KNOWN-ISSUES (about −60 ppm).
- [x] REQ-OPS-006 (carried from STEP-M14-060): its physical-validation criterion — GCM / CBC / ChaCha20-Poly1305 round trips and a byte-exact mode-2 HKDF-SHA512 leg on the upgraded unit.
- [x] REQ-OPS-001 (carried from STEP-M14-050): its physical-validation criterion — raw r||s from the four NIST curves verified locally, deterministic signing byte-equal across calls, the prehashed ECDSA selector, on the upgraded unit.
- [x] REQ-AUTH-014 / REQ-AUTH-010 (carried from STEP-M14-160): the attended mobile runs — ehem_login_mobile + ehem_auth_prefetch of a two-value set rings the phone once and the bearer serves both members; record whether the app approves the set as requested or narrows it.
      — not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests") (no phone session); both criteria open with that reason.
- [x] REQ-TEST-004 (carried from STEP-M14-100): the 24-type keygen matrix green on the upgraded physical unit (EHEM_ALLOW_DISRUPTIVE=1, attended).
- [x] REQ-OPS-007 / REQ-OPS-014 (carried from STEP-M14-220): their physical-validation criteria — ML-KEM and X-Wing round trips and the error table on the upgraded unit.
- [x] REQ-SYS-016 / 017 / 014 / 022 (carried from STEP-M14-250): defrag check / start on the upgraded unit, and the attended classic (and, if the user grants it, factory) wipe — unless the lead's attended wipe of the virtual HEM (session grant) has closed the attended criteria before.
      — REQ-SYS-016 / 017 ticked (defrag check and start on both units); REQ-SYS-014 closed by the lead's attended classic wipe of the virtual HEM (2026-11-27). REQ-SYS-022's factory wipe: not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"); open with that reason.
- [x] REQ-OPS-011 / REQ-OPS-012 (carried from STEP-M14-210): kdf and otp on the upgraded unit, incl. the firmware's integer printing of a step above 2^31 (cJSON PRINT_ONLY_INTEGERS — the SDK refuses a step that does not match the request; the difference-log row).
- [x] REQ-OPS-010 (carried from STEP-M14-200): 8193 bytes from ehem_random on the upgraded unit (two requests), and the no-token draw on the freshly wiped unit (the attended-runs item).
      — 8193 bytes in two requests on the release unit (2026-12-12, counted on the wire). The no-token draw on an uninitialised module was closed on the virtual HEM (2026-11-27, the lead's attended wipe); on a physical unit it was not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"). Every REQ-OPS-010 criterion is ticked.
- [x] REQ-AUTH-011 (carried from STEP-M14-140): the attended init of the upgraded unit with a policy, the PPA disk format watched through ehem_system_status until `format` is `done`, a second init → STATE (the REQ's physical criterion).
      — not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests") (both units were initialised by the user's own tooling); open with that reason.
- [x] REQ-OPS-004 / REQ-OPS-013 (carried from STEP-M14-170): the physical criteria (X25519 cross-check, full-length Z, HKDF on the upgraded unit). *(The policy-off part of this carry — the raw 403 with the hint and ehem_ecdh_hkdf without the policy — was done 2026-11-28 by the lead on a fresh local hem-playground module with policy 0x0; REQ-OPS-004's live policy-rule criterion is ticked.)*
- [x] REQ-SYS-009 / REQ-SYS-010 / REQ-SYS-021 (carried from STEP-M14-180): test_logger_live (the labelled proof verified by ehem_logger_key_verify, list limit and statistics, the open-file 409) and the disruptive test_storage_live on the upgraded unit.
      — REQ-SYS-009 / 021 ticked from the final runs; REQ-SYS-010 ticked 2026-12-13 after the user confirmed the host side ("Yes").
- [x] REQ-OPS-009 (carried from STEP-M14-070): test_wrap_live on the upgraded unit — the direct round trip, the exact-KEK-size 400, the alignment statuses, the 2048 → 2056 round trip, the KEK cross-check (HKDF-SHA512 label).
- [x] REQ-SYS-003 / REQ-SYS-007 / REQ-NET-005 (carried from STEP-M14-090): a check-in that delivers newcrt OK and the renewed certificate served after a reboot; the self-test's se_state and latency on the unit; the REQ-NET-005 recovery on an expired device certificate — the 'reboot required to apply' detail, the attended reboot, the certificate verifying afterwards (the virtual HEM's TLS is the playground front end's, so none of this runs there).
      — REQ-SYS-007 ticked from the final runs. REQ-SYS-003's delivered certificate and REQ-NET-005's expired-certificate recovery were not run: the user skipped the remaining physical tests on 2026-12-13 ("Skip remaning tests"); both open with that reason.
- [x] REQ-SYS-011 / REQ-SYS-018 / REQ-SYS-019 / REQ-SYS-020 (carried from STEP-M14-260): on the upgraded physical PPA — GET attestation's crt shape with the ATECC device identity and a 64-byte genuine SIG; the nonce form's live test (ATECC signer); the POST device-only token with device.assurance 'hard'; the logger-key challenge live test.
- [x] REQ-OPS-015 / REQ-OPS-016 (carried from STEP-M14-230): on the physical 1.3.1 device — the CURVE25519, SECP256R1 and X-Wing seal → open round trips, the no-HPKE-flag 403, an EHEMTEST ED25519 key pair as kid → EHEM_ERR_ARG / 400 (the virtual HEM answers 403: its simulator checks the HPKE flag before the key type), the CURVE25519 and X-Wing open cases and the wrong-aad 406.
- [x] `EHEM_TEST_KDF_ITERS` unset for every run on the unit (the 600 000-round
      derivation of REQ-AUTH-001; the variable is the CI live job's only —
      REQ-BUILD-012 rev 3; with it set the harness refuses a non-`-sim`
      firmware anyway).
      — Unset in every run of the three evidence entries (each records it).
- [x] REQ-SYS-013 rev 2 (carried from STEP-M14-300 at its close, 2026-12-05): the two non-physical criteria — the unit criterion (an attestation 409 → EHEM_ERR_STATE and no register call; a config 400 with an empty body → EHEM_ERR_ARG; a register 409 / 503 → EHEM_ERR_DEVICE; all three requests sent on an http:// context) and the docs criterion (include/ehem/system.h on when the binding is needed on 1.3.x, PPA-only in effect, the open cloud dependency on the raw r||s token; docs/API-GUIDE.md's 1.3.1 upgrade procedure) — checked against the tree and ticked with evidence, or implemented; then the physical criterion (the TLS box above) decides REQ-SYS-013's status.
