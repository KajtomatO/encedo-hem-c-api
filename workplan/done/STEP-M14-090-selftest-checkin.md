---
id: STEP-M14-090
title: "Selftest 1.3.1 fields, check-in cert_updated = newcrt OK, REQ-NET-005 recovery detail that names what the check-in delivered (never an automatic reboot)"
milestone: M14
implements: ["REQ-SYS-003", "REQ-SYS-007", "REQ-NET-005"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080"]
evidence:
  commits: ["c264027", "1b5d24d"]   # start; the implementation (selftest / check-in / the REQ-NET-005 recovery detail; cherry-picked from m14/090); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), tests/unit/test_checkin.c 18/18 (`verifies: REQ-SYS-003, REQ-NET-005, REQ-SYS-006, REQ-API-013`, the header list updated for rev 2 / rev 6): CHECKIN_OK is now {status OK, newcrt OK, newfws \"\", an unknown member} (test_checkin_happy_flow: status / newcrt OK, cert_updated true, the three legs with their TLS postures, verbatim relay, Content-Type on legs 2 and 3); new test_checkin_cert_updated_from_newcrt (six rows: {OK, OK} → true; {OK, ERROR} → false, newcrt ERROR; {OK} → false, newcrt NULL; {???} passed through, false; {R, OK} → true; {L, \"\"} → false; 3 requests each, no reboot); new test_checkin_leg_errors (eight rows, each with rc, http_status, request count = the failed leg — the reply queued for a further leg never consumed —, *out NULL, tls_expired 0 and the WHOLE detail: leg 1 409 → STATE \"system/checkin leg 1 (device challenge): /api/system/checkin: HTTP 409 (device state: ...)\"; leg 3 409 → STATE; leg 3 400 → ARG (rejected input); leg 3 401 → AUTH_FAILED (authentication); leg 2 409 / 503 → DEVICE \"system/checkin leg 2 (cloud relay): https://api.encedo.com/checkin: HTTP 409\" / 503 with the cloud body kept in device_payload; leg 3 without a reply (the remote-wipe case) → NETWORK with the transport detail; an expired CLOUD certificate on leg 2 → NETWORK \"system/checkin leg 2 (cloud relay): https://api.encedo.com/checkin: certificate has expired\" with tls_expired 0 — fails when name_failed_leg keeps the leg-2 verdict, checked by reverting the fix); the recovery — test_device_still_serves_old_cert (newcrt OK), new test_still_expired_cert_refused (ERROR), new test_still_expired_no_cert_delivered (absent), all through run_still_expired: EHEM_ERR_NETWORK, tls_expired 1, http_status 0, ehem_cert_refreshed false, exactly five requests (a sixth reply queued and never consumed), the whole detail (\"/api/system/status: certificate has expired; check-in completed: the device accepted the renewed certificate; reboot required to apply (ehem_system_reboot)\" / \"...; check-in completed, but the device refused the delivered certificate\" / \"...; check-in completed, but the cloud delivered no certificate\"); assert_no_reboot() (no request path contains /api/system/reboot) added to test_auto_recovery, the three still-expired cases, test_recovery_failure_reports_original, test_recovery_checkin_409_state and test_recursion_guard — their other assertions unchanged."
    - "2026-11-27, unit, tests/unit/test_config.c 41/41 (`verifies: REQ-SYS-007` text updated): test_selftest_full_shape — the OAS 1.3.1 1761-1771 example (every member: timestamps, last_fls_state 0, kat_busy false (absent), se_state 0, cc_mode 0, fls_raw 0, has_selftests + four st_* true, repo 12 / 1 / 0 / 0 / 240; the GET without a body, with a bearer) and a second reply with cc_mode 2, fls_raw 2 (EHEM_FLS_TRNG), selftests.trng false, an unknown selftests member, kat_busy true, repo 128 / 5 / 0 / 2 / 867 (one login for both); test_selftest_minimal_and_missing — the minimal body (fls_state 3 passed through, kat_busy false, se_state / cc_mode / fls_raw -1, has_selftests false and every st_* false, all five repo_* -1), a selftests ARRAY and a string cc_mode read as absent, an object without temp / integrity and a non-boolean trng (has_selftests true, only st_kat true), no fls_state → PROTOCOL naming 'fls_state' with *out NULL; new test_selftest_409_and_403 — empty 409 → STATE, 409, no payload, the device-table detail, exactly 3 requests (login + ONE GET; a queued success never consumed: no retry); 403 → SCOPE_DENIED, 403, \"declared scope 'system:config'\"; new test_selftest_needs_initialised_device — no login → AUTH_EXPIRED naming scope 'system:config', 0 requests (a queued 200 never consumed); after ehem_login the challenge GET's empty 409 → STATE, 409, \"/api/auth/token: HTTP 409\", exactly 1 request (/api/auth/token) — the self-test GET is never sent."
    - "2026-11-27, verification matrix (scratchpad step-m14-090/final/ and, after a whitespace-only re-wrap of one call in name_failed_leg, again on the final tree step-m14-090/final2/): `./dev ci` — gcc 48/48, clang 48/48; `./dev ci --openssl` — gcc 48/48, clang 48/48; `./dev test asan` 48/48 (ASan / LSan clean); on every leg the seven gates export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; 0 compiler warnings in every log. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_system.c, src/proto_common.c (the library defines), tests/unit/test_checkin.c, tests/unit/test_config.c (cmocka.h from step010/mingw-inc) and tests/integration/test_config_live.c, test_checkin_live.c (final2/mingw.log). No new exported symbol (exports_baseline_2.0.txt unchanged, export_symbols green)."
    - "2026-11-27 22:33-22:36Z, verification matrix again after the review fixes (the leg-2 tls_expired rule in name_failed_leg, the leg-3 Content-Type assertion, the new leg-2 row and test_selftest_needs_initialised_device, the selftest access text; logs scratchpad step-m14-090/fix-*.log): `./dev ci` — gcc 48/48, clang 48/48; `./dev ci --openssl` — gcc 48/48, clang 48/48; `./dev test asan` 48/48 (ASan / LSan clean); the seven gates Passed on each ci leg; 0 compiler warnings in every log. MinGW -fsyntax-only (same flags) clean for src/proto_system.c, src/proto_common.c, tests/unit/test_checkin.c, tests/unit/test_config.c (fix-mingw-*.log); include/ehem/system.h alone clean. A comment-only re-wrap of one system.h line afterwards: gcc rebuild + `ctest -L unit` 48/48 (the gates included) and the system.h MinGW check again clean."
    - "2026-11-27, live on the virtual HEM (`Encedo nGINE FW v1.3.1-sim`, every run under the hem.lock, VIRTUAL_* mapped by scratchpad step-m14-090/run_virtual.sh; logs in step-m14-090/live/): test_config_live alone 3/3 (gcc / wolfSSL, 21:55:43-21:55:51Z) — selftest fls_state 0, last_fls_state 0, kat_busy 0, se_state 0, cc_mode 0, fls_raw 0, selftests kat / trng / temp / integrity 1, repo total 2 / deleted 1859 / invalid 0 / fragmented 0 / freeslots 510, latency about 4 s; test_checkin_live alone 1/1 (21:57:04-21:57:06Z) — status OK, newcrt absent, cert_updated 0 (asserted consistent), newuis echoed, no csn, no newcrt chain. `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc / wolfSSL, 21:57:34-22:10:55Z, 801.3 s): 26 pass, 0 fail — every binary green before this step (26/26 since STEP-M14-070) is green, test_ext_login_live included; the same self-test / check-in values (deleted 1897), test_defrag_live in the same run used 1007324 B / deleted_size 1006960 B. Concurrency probe (the final gcc build, step-m14-090/probe_concurrent_selftest.sh, 22:12:15-22:12:32Z): two test_config_live started together, both 3/3 — one self-test met the module's 409 → EHEM_ERR_STATE (\"/api/system/selftest: HTTP 409 (device state: ...)\"), paused (a fresh context paced at 2 s) and passed on its one retry (about 9 s for the retried call). OpenSSL 3.0.13 build alone (22:12:51-22:13:00Z): test_checkin_live 1/1, test_config_live 3/3, the same values. No disruptive test, no reboot, no wipe / init (L14; the DoD asks for none)."
    - "2026-11-27, live after the review fixes (gcc / wolfSSL build of the fixed tree, under the hem.lock, run_virtual.sh; logs scratchpad step-m14-090/fix-live-*.log): test_checkin_live 1/1 (22:35:57-22:35:58Z) — status OK, newcrt absent, cert_updated 0, no csn; test_config_live 3/3 (22:35:58-22:36:07Z) — selftest fls_state 0, kat_busy 0, se_state 0, cc_mode 0, fls_raw 0, selftests all 1, repo total 2 / deleted 2051 / invalid 0 / fragmented 0 / freeslots 510, about 3 s. The only code change of the fix (leg 2's tls_expired) is on a failing cloud leg no live run reaches, so the full `./dev test it --virtual` (26 / 26 above) was not repeated."
  notes: "Public API (D17, D18; no new exported function, no new symbol — exports_baseline_2.0.txt unchanged): include/ehem/system.h — ehem_selftest_info gains, APPENDED after repo_freeslots (library-allocated, REQ-API-012): int64_t cc_mode, int64_t fls_raw (-1 when absent), bool has_selftests, bool st_kat / st_trng / st_temp / st_integrity; the selftest section header, the struct comment and ehem_system_selftest follow OAS 1.3.1 1699-1797 / 10191-10246 (exact system:config on an initialised device, DEV-501; the token-less access on a device that is not initialised stays out of the binding's reach — it always acquires its bearer first: no login → AUTH_EXPIRED, the login's 409 → STATE, the self-test not sent (review fix of the 1st text, which said the SDK still sends its bearer there); the synchronous tests vs the background KAT and kat_busy; the key-storage lock; the busy and run-in-progress 409s → EHEM_ERR_STATE, not retried; 403 / 401 / 500; fragmented = percent of the deleted space, freeslots = free 32-byte chunks, broken ranges not counted; last_fls_state = FLS before this run). ehem_checkin_info: status values OK / L / W / R / B / U / ??? (W with trusted_backend on: no reply → EHEM_ERR_NETWORK), newcrt OK / ERROR with the OAS 10304-10314 causes and \"served after a reboot\", cert_updated = newcrt \"OK\" (the 1.x meaning noted), newcrt_chain (1.3.1 installs it itself; kept for inspection / a manual install — the 1.2.2 note replaced), current_serial (the 1.3.1 csn rule); ehem_system_checkin: the leg-3 order (action → certificate → reply → RTC), the RTC window 1631050000 < iat < 4102444800, no reboot, the leg-named failure detail, the device-table mapping of legs 1 / 3 and the generic table of leg 2. include/ehem/ehem.h: the no_auto_checkin comment names the three still-expired details and the no-reboot rule (doc only). Code: src/proto_system.c parse_checkin (`implements: REQ-SYS-003`): cert_updated = (newcrt != NULL && strcmp(newcrt, \"OK\") == 0); ehem_checkin_run is now a wrapper of the static checkin_legs(), which also reports the failed leg (1..3; 0 after leg 3 answered); ehem_system_checkin names that leg in front of the request path's record via name_failed_leg() (\"system/checkin leg N (device challenge | cloud relay | device apply): <record>\"), keeping rc, http_status, device_payload (copied first — ehem_ctx_fail frees the old one) and a device leg's tls_expired — leg 2's is stored as 0 (review fix: the request path flags an expired certificate on any connection, and on leg 2 it is the cloud's, while ehem_error.tls_expired means the device certificate; system.h ehem_system_checkin and the API-GUIDE module + Migrating rows say so); the internal recoveries (proto_common, proto_auth, proto_ext) call ehem_checkin_run unchanged, so their nested details (and their tests in test_auth / test_ext / test_status_map) are untouched; ehem_system_selftest (`implements: REQ-SYS-007`) parses cc_mode / fls_raw (-1 default) and the selftests object (has_selftests only for an object; a missing or non-boolean member false). src/proto_common.c (`implements: REQ-NET-005` at the recovery block and at recovery_outcome()): the recovery runs ehem_checkin_run(ctx, 1, &delivered) (was NULL) and frees the result on every path; a retry that still meets the expired certificate returns the original rc with \"<path>: <tls detail>; check-in completed\" + recovery_outcome(): newcrt OK (cert_updated) → \": the device accepted the renewed certificate; reboot required to apply (ehem_system_reboot)\", absent → \", but the cloud delivered no certificate\", any other value (the contract's ERROR) → \", but the device refused the delivered certificate\" (REQ-NET-005 rev 6 texts); the single retry, the recursion guard, the opt-out, the busy-409 exception and cert_refreshed are unchanged; nothing in the path sends /api/system/reboot (D18). Docs: docs/API-GUIDE.md — the system.h module rows of ehem_system_checkin and ehem_system_selftest rewritten, \"Automatic recoveries\" (the still-expired detail per newcrt, no automatic reboot — the caller's ehem_system_reboot decision), three \"Migrating from 1.x\" rows (the still-expired recovery detail; ehem_checkin_info.cert_updated and the leg-named detail; the ehem_selftest_info members and outcomes). Difference log: four rows (the selftest reply / background KAT / scope; the sim's repo_stats fragmented 0 and freeslots 510 against the OAS and the firmware formula; no csn in the sim's challenge; the check-in reply) and the run section. Not done here: TRACE.md (the lead regenerates it); the physical criteria of REQ-SYS-003 / SYS-007 / NET-005 (STEP-M14-310); no disruptive test, no wipe / init (lead decision L14 — this step's DoD asks for none). examples/status.c still prints its 1.x tls_expired hint (\"the device still serves the old certificate\"), which stays true for the still-expired case — left unchanged (outside this step's files)."
reopened: []
cancelled: null
---

**Goal:** `ehem_system_selftest` exposes the 1.3.1 reply (cc_mode, fls_raw,
the four self-test booleans; D17), `ehem_checkin_info.cert_updated` is true
only for `newcrt == "OK"` (today `"ERROR"` counts as updated), and the
REQ-NET-005 automatic recovery reports exactly what the internal check-in
delivered — accepted and waiting for a reboot, refused by the device, or no
certificate from the cloud — and never reboots the device itself (D18).

**Notes:**

*Selftest (REQ-SYS-007)* — `ehem_selftest_info` (`include/ehem/system.h`
:334-348) gains `int64_t cc_mode; int64_t fls_raw;` (-1 when absent) and
`bool has_selftests; bool st_kat, st_trng, st_temp, st_integrity;`
(SystemSelftestReply, OAS 10191-10246; example OAS 1761-1771);
`ehem_system_selftest` (`src/proto_system.c:810-868`) parses them tolerantly
(required set unchanged: fls_state). Doc (:350-361): the exact
`system:config` scope is enforced on an initialised device since 1.3.1 (the
SDK already requests it; the "any bearer" note becomes history); the KAT
runs in a background task (`kat_busy` = a run was already going); 409 =
busy or a run already in progress → STATE (one on-demand run at a time,
OAS 1728-1734); `freeslots` = free 32 B chunks, `fragmented` = percent of
deleted space. `implements: REQ-SYS-007` at the parser.

*Check-in (REQ-SYS-003)* — `parse_checkin` (`src/proto_system.c:371-390`):
`cert_updated = (newcrt != NULL && strcmp(newcrt, "OK") == 0)` (today
non-empty, :386). Doc (system.h :122-149): `status` values OK | L | W | R |
B | U | ??? (SystemCheckinReply, OAS 10291-10320); `newcrt` OK = the stored
certificate was replaced, or is already current, and is used after a reboot
(OAS 1935-1949, 10304-10314); W (wipe with trusted_backend) produces no HTTP
reply → NETWORK; both device legs answer 409 while busy (→ STATE); the RTC
is set only for 1631050000 < iat < 4102444800 (OAS 548-552, 1951-1960); the
`newcrt_chain` text ("firmware v1.2.2 acknowledges the claim but never
installs it") → 1.3.1 installs it itself, the harvested chain stays for
inspection and a manual install. `implements: REQ-SYS-003` at the parser.

*Recovery (REQ-NET-005, D18)* — `src/proto_common.c:163-198` runs the
internal check-in with a result (`ehem_checkin_run(ctx, 1, &info)` instead
of NULL, :173) and words the final detail from the leg-3 `newcrt`: "OK" →
"… the device accepted the renewed certificate; reboot required to apply
(ehem_system_reboot)" (REQ-NET-005's text, D18); "ERROR" → "… the device refused the
delivered certificate"; absent → "… the cloud delivered no certificate".
The single retry on a fresh connection, the recursion guard, the opt-out and
the `cert_refreshed` semantics (set only when the retry verified) are
unchanged; no automatic reboot (a reboot drops every bearer device-wide,
OAS 216-221). The live happy path (expired certificate → check-in → reboot →
verified) needs a device whose own certificate expired: physical,
STEP-M14-310.

*Unit tests* — `tests/unit/test_checkin.c` (`verifies: REQ-SYS-003,
REQ-NET-005`): CHECKIN_OK (:29-31) → `{"status":"OK","newcrt":"OK"}` →
cert_updated true; `{"status":"OK","newcrt":"ERROR"}` → false with newcrt
"ERROR"; `{"status":"OK"}` → false, newcrt NULL; status `???` passes
through; a 409 on leg 1 or leg 3 → STATE with no further leg, a device 400 /
401 on leg 3 → ARG / AUTH_FAILED, a cloud 409 or 503 on leg 2 → DEVICE
(generic table), the detail naming the leg; `test_device_still_serves_old_cert`
(:357-382) asserts the OK detail, plus ERROR and absent variants — each with
the original rc, `tls_expired` 1 and `ehem_cert_refreshed()` false; in every
recovery sequence (success, still-expired, failed check-in) no request goes
to `/api/system/reboot`; the other recovery tests unchanged.
`tests/unit/test_config.c` (`verifies: REQ-SYS-007`):
`test_selftest_full_shape` (:477-518) → the OAS example with cc_mode 0 /
fls_raw 0 / all four `st_*` true, and a fixture with `selftests.trng` false
and `cc_mode` 2; `test_selftest_minimal_and_missing` → -1 / false when
absent, missing `fls_state` → PROTOCOL; a 409 → STATE with one request (no
retry); 403 → SCOPE_DENIED; scope `system:config` declared.

*Live tests* — `tests/integration/test_config_live.c` `test_selftest_live`
(:65-) asserts `fls_state` 0 and `repo_total` ≥ 0, prints the new fields,
retries once after a pause on STATE (another run in progress on a shared
module) and records the latency; `tests/integration/test_checkin_live.c`
`test_checkin_roundtrip` asserts status "OK" and `cert_updated` consistent
with `newcrt`, and prints status / newcrt / cert_updated (`newcrt` is
cloud-gated — absent unless the stored certificate is stale — so its
semantics are unit-proven); whether the virtual HEM's challenge carries
`csn` goes into the difference log.

*Docs* — API-GUIDE system rows and "Automatic recoveries" (:225-243) for the
new detail. "Migrating from 1.x": `cert_updated` now means newcrt OK; the
selftest fields. No new exported function.

*Difference log* — the selftest reply as the virtual HEM sends it (KAT
asynchronous, timing about 4 s in the baseline), the check-in status /
newcrt seen there.

*Size:* S.

**Definition of done**
- [x] Selftest fields parsed; `cert_updated` from newcrt OK; the recovery
      detail per newcrt value with no reboot; `implements:` tags
      (REQ-SYS-007, REQ-SYS-003, REQ-NET-005 at proto_common.c).
      *(2026-11-27: `ehem_system_selftest` and `parse_checkin` /
      `name_failed_leg` in src/proto_system.c, the recovery block and
      `recovery_outcome()` in src/proto_common.c, each with its tag.)*
- [x] Unit cases listed above green (`verifies: REQ-SYS-003`,
      `REQ-SYS-007`, `REQ-NET-005`). *(2026-11-27: test_checkin 18/18,
      test_config 41/41 after the review fixes — evidence.tests.)*
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_system.c`
      and `src/proto_common.c`. *(2026-11-27: 48/48 on all five legs, the
      seven gates Passed on each, 0 warnings; MinGW clean for both sources
      and the four changed test files; all of it again on the tree with
      the review fixes.)*
- [x] `./dev test it --virtual`: `test_config_live` and `test_checkin_live`
      green; no integration test green before this step fails after it.
      *(2026-11-27: 26 / 26 in 801.3 s; both binaries also alone, on
      OpenSSL, and the concurrent-run retry; both again alone after the
      review fixes.)*
- [x] system.h docs, the API-GUIDE text and the "Migrating from 1.x" rows
      written. *(2026-11-27: system.h check-in / self-test sections, the
      ehem.h `no_auto_checkin` comment; API-GUIDE module rows, "Automatic
      recoveries", three Migrating rows.)*
- [x] REQ-SYS-003 / SYS-007 / NET-005 criteria this step meets ticked with
      evidence (the physical criteria of REQ-NET-005, REQ-SYS-003 and
      REQ-SYS-007 stay open for STEP-M14-310); difference-log rows added;
      TRACE regenerated. *(2026-11-27: criteria ticked — REQ-SYS-003 7 of 8,
      REQ-SYS-007 4 of 5, REQ-NET-005's two rev-6 unit criteria; the three
      physical ones open; four difference-log rows and the run section
      added. Left unticked: TRACE.md is regenerated by the lead with the
      status change, not in this run.)*
