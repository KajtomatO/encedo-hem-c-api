---
id: STEP-M14-090
title: "Selftest 1.3.1 fields, check-in cert_updated = newcrt OK, REQ-NET-005 recovery detail that names what the check-in delivered (never an automatic reboot)"
milestone: M14
implements: ["REQ-SYS-003", "REQ-SYS-007", "REQ-NET-005"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] Selftest fields parsed; `cert_updated` from newcrt OK; the recovery
      detail per newcrt value with no reboot; `implements:` tags
      (REQ-SYS-007, REQ-SYS-003, REQ-NET-005 at proto_common.c).
- [ ] Unit cases listed above green (`verifies: REQ-SYS-003`,
      `REQ-SYS-007`, `REQ-NET-005`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_system.c`
      and `src/proto_common.c`.
- [ ] `./dev test it --virtual`: `test_config_live` and `test_checkin_live`
      green; no integration test green before this step fails after it.
- [ ] system.h docs, the API-GUIDE text and the "Migrating from 1.x" rows
      written.
- [ ] REQ-SYS-003 / SYS-007 / NET-005 criteria this step meets ticked with
      evidence (the physical criteria of REQ-NET-005, REQ-SYS-003 and
      REQ-SYS-007 stay open for STEP-M14-310); difference-log rows added;
      TRACE regenerated.
