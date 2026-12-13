---
id: REQ-SYS-001
title: Binding for GET /api/system/status
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-080 done): needs-reverify → implemented — the unit and virtual-HEM criteria ticked (5008dc6); the physical criterion is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): criteria change — the struct gains the 1.3.x optional fields `cc_mode` (has_cc_mode), `logger`, `defrag` and `keystore` (decision D17) and the public EHEM_FLS_* bit constants; the field documentation follows OAS 1.3.1 (`storage` = "<sectors-1>:<rw|ro|->", "0:-" before the card is mapped; `temp` an integer; `inited` / `tts` present only as false, `fw_upgrade` only as true; `hostname` depends on the request Host header); the unit fixture becomes the OAS examples; the soft-brick 503 maps by REQ-API-013; the fw 1.2.2 live record moves to History; verified → needs-reverify until STEP-M14-080 is done. Normative statement unchanged
source: encedo-hem-api-doc system/status.md (fetched 2026-07-15); ARCHITECTURE.md §11 M1; rev 2 = STEP-M9-015 record (dead status-side repo_stats surface removed); rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D17 of the M14 decomposition (ehem_status_info gains has_cc_mode/cc_mode, logger, defrag, keystore — NULL when absent; EHEM_FLS_* bit constants 0x01 KAT … 0x80 SOFT_BRICK) and D2 (device status mapping, REQ-API-013); ARCHITECTURE.md §11 M14 phase 3 ("new `status` fields (`keystore`, …)"); OAS 1.3.1 157-166 (busy rule: status is served while software installs or disks format), 357 (503 soft brick), 544-547 (DEV-517: `storage` "0:-" before the card is mapped), 1545-1602 (`GET /api/system/status`: access 1554-1557, the 401 for an invalid sent token 1562, `hostname` by Host header 1566-1568, PPA / EPA 1570-1571, examples `ppa` / `epaFresh` 1581-1602), 10008-10135 (`SystemStatusReply`: required list 10011 incl. `cc_mode`, `storage` 10049-10062, `temp` integer 10070-10072, `fls_state` bits 10073-10093, `logger` 10094-10103, `cc_mode` 10104-10108, `defrag` 10113-10121, `keystore` 10122-10135) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:90 (`api_get_system_status`), :216-229 (`temp`, `fls_state`, `logger`, `cc_mode`, `defrag`, `keystore`) at tag 1.3.1; the M14 system study 2026-11-26 (items status-new-fields, busy-409-fls-503; design questions 2 and 17; SDK src/proto_system.c:63-138, include/ehem/system.h:35-65); baseline run 2026-11-26 on the virtual HEM (status 200 `{ctx, uptime, ts, time, storage ["8388607:-","22727677:-"], format "done", temp 32, fls_state 0, cc_mode 0}`, no `hostname`; test_system_live passes)
depends_on: ["REQ-API-001", "REQ-NET-001", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for GET /api/system/status

The SDK SHALL provide a binding for `GET /api/system/status` returning the
device status as a typed, caller-owned C struct, callable without prior
authentication.

**Fields (rev 3, firmware 1.3.x — OAS 10008-10135):**
- **Required by the SDK** (unchanged, the tolerant-parsing core of
  ARCHITECTURE §6): `ctx`, `fls_state`, `uptime`, `temp`. `temp` is an
  integer on 1.3.x (OAS 10070-10072); the `double` member holds it
  unchanged.
- **New optional members** (decision D17): `bool has_cc_mode; int64_t
  cc_mode;` (bit set = that runtime self-test is disabled — 0x01 KAT, 0x02
  TRNG, 0x04 temperature, 0x08 integrity; 0 = CC mode), `char *logger`
  (`open` / `write` / `rename` / `mqtt` / `queue`, present only while the
  audit log is not being written), `char *defrag` (`service`: a boot
  reclaim could not finish, the key storage is locked), `char *keystore`
  (`broken`: the boot found broken key-chain ranges; details in
  `ehem_system_defrag_check`, REQ-SYS-016). Each string is NULL when
  absent and released by `ehem_system_status_free`. The OAS lists
  `cc_mode` as required (OAS 10011); the SDK keeps it optional (design
  question 2 of the system study — the minimal required sets stay), so a
  reply without it parses with `has_cc_mode` false.
- **Corrected documentation** (header comments): `storage` is PPA-only,
  two entries `"<sectors-1>:rw"` / `":ro"` / `":-"` (mounted writable /
  read-only / not ready or locked), `"0:-"` before the card is mapped
  (OAS 10049-10062, 544-547 — the 1.x reading "<bytes>:<flag>" was wrong);
  `format` is PPA-only (`status1`..`status9`, `done`) — after
  `ehem_device_init` on a PPA the device is busy until it reads `done`
  (REQ-AUTH-011); `inited` and `tts` appear only with the value false,
  `fw_upgrade` only with true; `https` only on a plain-HTTP connection;
  `hostname` only when the request's Host header does not start with the
  configured name (OAS 1566-1568).
- **`fls_state` bits** as public constants in `include/ehem/system.h`
  (decision D17): `EHEM_FLS_KAT 0x01`, `EHEM_FLS_TRNG 0x02`,
  `EHEM_FLS_TEMP 0x04`, `EHEM_FLS_INTEGRITY 0x08`, `EHEM_FLS_MEMORY 0x10`,
  `EHEM_FLS_STACK 0x20`, `EHEM_FLS_REMOTE_LOCK 0x40`,
  `EHEM_FLS_SOFT_BRICK 0x80` (OAS 10073-10093), shared by
  `ehem_selftest_info` (REQ-SYS-007).
- **Statuses:** the endpoint has no busy and no FLS check (OAS
  1554-1557, 157-166); only the dispatcher answers non-2xx — 503 in the
  remote soft brick (FLS 0x80) → `EHEM_ERR_STATE`, 401 when an invalid
  token is sent (the binding sends none) — mapped by REQ-API-013.

**Rationale:** First live endpoint; doubles as the reachability check the
consumer needs for token-presence reporting (HEM-SDK-1). Per the API doc
(system/status.md) the endpoint requires no authentication (a token only
adds key-repository statistics); documented response fields include `ctx`,
`fls_state`, `uptime`, `ts`, `time`, `temp`, `storage`, plus optional
fields (`hostname`, `inited`, `https`, `fw_upgrade`, ...). *(Rev 2,
STEP-M9-015: the M1-era `repo_stats`-on-status surface was removed — the
current doc and fw v1.2.2 source agree `repo_stats` is emitted ONLY by
`GET /api/system/selftest` (REQ-SYS-007), and the status-side block used
key names that firmware never emits, so it could never populate; a
`repo_stats` object in a status body is now ignored like any unknown
field, unit-proven.)*

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** firmware 1.3.x adds
four status members that report states a caller cannot see otherwise —
the CC-mode self-test mask, an audit logger that stopped writing, a key
storage locked in reclaim service mode, and a broken key chain
(api_system.c:216-229; OAS 10094-10135) — and the user decided to surface
them (D17). The `storage` format was misread in 1.x: the number is the
disk's last sector, and 1.3.1 shows `"0:-"` before the card is mapped
(DEV-517). The 1.x unit fixture used the API doc's placeholders and an
`inited: true` that no firmware sends; the OAS examples replace it. The
baseline run on the virtual HEM (2026-11-26) returned `cc_mode` 0 and no
`hostname` (the request reached it through the playground host name).
`logger`, `defrag` and `keystore` appear only in fault states the virtual
HEM cannot produce on demand, so they are unit-proven only. The
normative statement is unchanged.

**Acceptance criteria:**
- [x] `ehem_system_status(ctx, &out)` populates a typed struct from the
      1.3.x reply fields, with optional fields carrying a present/absent
      indication; freed by its `ehem_*_free()` (unit test with canned JSON
      via fake transport) — rev 3: the fixtures are the OAS `ppa` and
      `epaFresh` examples (OAS 1581-1602) plus a variant with
      `logger:"queue"`, `defrag:"service"`, `keystore:"broken"`; the new
      members are asserted present, and absent (NULL / `has_cc_mode`
      false) on a reply without them. — 2026-11-27 (STEP-M14-080):
      tests/unit/test_system.c `test_status_oas_ppa` (the `ppa` example:
      storage `7811071:rw` / `7811071:-`, ts / time, `has_cc_mode` true /
      0, every conditional member absent), `test_status_oas_epa_fresh`
      (`inited` / `https` present false, `hostname`, no storage, integer
      `temp` 29), `test_status_fault_fields` (`logger` `queue`, `defrag`
      `service`, `keystore` `broken`, `format` `done`, `cc_mode` 3,
      `fls_state` = `EHEM_FLS_REMOTE_LOCK | EHEM_FLS_INTEGRITY`, storage
      `0:-`, `fw_upgrade` true, `tts` false), `test_status_minimal_optionals_absent`
      (the three strings NULL, `has_cc_mode` false); ASan / LSan clean
      (`./dev test asan`).
- [x] Unknown JSON fields are ignored (tolerant parsing, §6); a missing
      required field yields `EHEM_ERR_PROTOCOL` with detail. — 2026-11-27:
      `test_status_oas_ppa` (a `repo_stats` object and an unknown array
      ignored), `test_status_missing_required` (no `uptime` → PROTOCOL
      naming it, `*out` NULL), `test_status_malformed_json`.
- [x] Rev 3: a status 503 → `EHEM_ERR_STATE` with http_status 503 (unit,
      REQ-API-013 table); the request carries no Authorization header
      (unit, recorded request). — 2026-11-27: `test_status_503_soft_brick`
      (STATE, 503, no payload, "soft brick" in the detail, one GET without
      Authorization); the header absence also in `test_status_oas_ppa`.
- [x] Rev 3: `include/ehem/system.h` defines the eight `EHEM_FLS_*`
      constants with the OAS bit meanings and documents the corrected
      `storage` / `format` / `inited` / `tts` / `fw_upgrade` / `hostname`
      semantics; docs/API-GUIDE.md lists the new members and constants
      (docs_coverage gate). — 2026-11-27: the constants 0x01 … 0x80 with
      their meanings above `ehem_status_info` (values pinned by
      `test_fls_constants`), the member comments rewritten (storage
      `"<sectors-1>:<rw|ro|->"` PPA only and `"0:-"` early; `format` PPA
      only, busy until `done` after init; `inited` / `tts` only false,
      `fw_upgrade` only true, `https` only on plain HTTP; `hostname` by the
      Host header); the API-GUIDE system index and "Migrating from 1.x"
      rows; docs_coverage Passed on every matrix leg.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      `ehem_system_status` → `EHEM_OK`; `has_cc_mode` true; on a PPA-like
      module `storage` has two entries matching `^\d+:(rw|ro|-)$`;
      tests/integration/test_system_live.c prints `cc_mode`, `logger`,
      `defrag`, `keystore`; an OAS-vs-virtual-HEM difference (for example
      a missing `cc_mode`) is logged in docs/FW-1.3.1-DIFFERENCES.md. —
      2026-11-27 (STEP-M14-080, `v1.3.1-sim`, under the hem.lock):
      `test_system_live` green alone and in `./dev test it --virtual` —
      `has_cc_mode` asserted (0), `hwv` `PPA rev 2.2` so the two storage
      entries were checked against the pattern (both `<n>:-`), the line
      `fls_state=0 cc_mode=0 logger=(absent) defrag=(absent)
      keystore=(absent) format=done hostname=(absent)` printed; no
      difference — the status row of docs/FW-1.3.1-DIFFERENCES.md records
      the reply (`cc_mode` present, no fault strings, `format` `done`).
- [x] Physical validation (STEP-M14-310): the same live test passes on
      the physical device after its 1.3.1 upgrade.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): On the physical PPA on fw 1.3.1 (release image; the
      upgraded unit on the DIAG image passed too), test_system_live passed on
      wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9. Its asserts:
      has_cc_mode, and the PPA branch's two storage entries matching
      ^\d+:(rw|ro|-)$. Log: 'status: fls_state=0 cc_mode=4 logger=(absent)
      defrag=(absent) keystore=(absent) format=(absent) hostname=(absent)
      storage=[<n>:rw, <n>:-]'. Differences from the virtual HEM, to record in
      the status row: cc_mode 4 where the sim reported 0, and format absent
      where the sim reported 'done'.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Non-2xx HTTP responses map to `ehem_rc` per REQ-API-003 (the 1.x
      generic table; replaced by REQ-API-013 at rev 3).
- [x] RESOLVED (M1 gate, 2026-07-15): verified against the real dev-machine
      HEM (fw `v1.2.2-DIAG`). Live `GET /api/system/status` returned
      `{ctx, uptime, ts, time, storage, temp, fls_state}`. All four fields the
      binding treats as required (`ctx`, `fls_state`, `uptime`, `temp`) were
      present → OK. `ts`/`time` were present (RTC set), confirming it is safe to
      treat them OPTIONAL (the doc marks them "if RTC is set"). `storage` is an
      array of `"<bytes>:<flag>"` strings (e.g. `"8388607:ro"`, `"234364924:-"`),
      not the doc's `"disk0_status"` placeholder — parsed fine as strings.
      Optional `hostname`/`inited`/`https`/`fw_upgrade`/`format`/`tts`/`repo_stats`
      were absent on this DIAG firmware (`repo_stats` needs auth) and correctly
      reported absent. No struct or required-field change needed.
      *(Rev 3 note: the number is the disk's last sector, `<sectors-1>`, not a
      byte count — OAS 10056-10058.)*
