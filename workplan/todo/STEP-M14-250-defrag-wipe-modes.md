---
id: STEP-M14-250
title: "Defrag and wipe modes — ehem_system_defrag_check (typed reclaim report), ehem_system_defrag_start (202 → started + token cache dropped, 200 → not started, 409 with report → STATE), ehem_system_wipeout(ctx, mode) with EHEM_WIPE_CLASSIC or EHEM_WIPE_FACTORY with the 1.3.1 facts (400 refusal, FLS, http://, /tmp TLS kept)"
milestone: M14
implements: ["REQ-SYS-016", "REQ-SYS-017", "REQ-SYS-014", "REQ-SYS-022"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the key-storage reclaim and the wipe modes are bound (D17).
`ehem_system_defrag_check` returns the dry-run reclaim report as a typed,
caller-owned struct; `ehem_system_defrag_start` requests the reclaim and
reports whether it was started (202: the device reboots, the context's token
cache is dropped), not needed (200), or refused (409 with the report →
EHEM_ERR_STATE, the report JSON kept in `ehem_last_error()->device_payload`).
`ehem_system_wipeout(ctx, mode)` sends the
classic (`true`) or the factory (`"factory"`) wipe, refuses any other mode
client-side, maps the device's refusal (400) to EHEM_ERR_ARG, and documents
the 1.3.1 behaviour: works in an FLS state and over `http://`, a PPA classic
wipe keeps the `/tmp` TLS files, a factory wipe formats the internal disk.
The reclaim start is tested under the `disruptive` label; the wipes stay
attended-only (REQ-TEST-007).

**Notes:**

*Device facts* —
- `GET /api/system/defrag/check` (new in 1.3.0, DEV-437; OAS 3946-4014;
  SystemOpsDefragReport 11169-11216; firmware `api_system.c:3280-3336`): a dry
  run, nothing written; report {used, keys, deleted, deleted_size, invalid,
  duplicates, reclaimable, reclaimable_size, broken, broken_size (1.3.1,
  DEV-521), reserved idle | ours | erased | foreign}; check order 409 (install
  / disk format) → 409 (not initialised) → 401 → 403 (exactly `system:config`)
  → 409 (key storage not ready) / 503 (about 144 KB of RAM not free now — retry)
  / 500 → 200 (OAS 3969-3976, 4005-4014); all builds, plain HTTP allowed, no
  FLS check, not audited, holds the key-storage lock. Example OAS 3988-3998.
- `GET /api/system/defrag/start` (OAS 4016-4115; `api_system.c:3341-3396`):
  409 in any FLS state first, then the check's access; 409 with the report
  when `invalid` > 0; 200 + report when nothing is reclaimable; 500 when the
  REQUEST entry is not written; 202 + report (`Connection: close`) and a
  restart about 2 s later — the reclaim runs at boot, keys in broken ranges
  are lost, the others keep their KIDs (OAS 4021-4045, 4055-4063, responses
  4068-4115); a repeated call while pending → 202 again; no body when the
  report could not be allocated. A reboot invalidates every bearer
  device-wide (OAS 216-221).
- Wipe (`POST /api/system/config` `wipeout`, OAS 2318-2328, 10547-10558;
  `api_system.c:1613-1643`): `true` = configuration (with its RESERVED copy)
  and key flash erased, `/x509` and `/app` emptied, `/tmp` kept on PPA (the TLS
  files of the device domain — HTTPS starts again after the wipe; 1.3.1,
  DEV-519); `"factory"` = the same plus the internal-disk format on PPA (the
  web UI must be uploaded again; EPA same as `true`); 200 with an empty body,
  the wipe 2 s later, then a reboot; `false` or another string → 400 (was
  406); works in an FLS state (1.3.1) and over plain HTTP; exact
  `system:config`, role U / M. After a 1.3.1 upgrade the old key storage is
  unreadable, so the device is wiped over HTTP (OAS 452-463) — the path
  STEP-M14-310 takes.

*Public API (D17)* — `include/ehem/system.h`:
- `typedef struct ehem_defrag_report { int64_t used, keys, deleted,
  deleted_size, invalid, duplicates; bool reclaimable; int64_t
  reclaimable_size, broken, broken_size; char *reserved; }
  ehem_defrag_report;`
  `EHEM_API ehem_rc ehem_system_defrag_check(ehem_ctx *ctx, ehem_defrag_report
  **out);` `EHEM_API ehem_rc ehem_system_defrag_start(ehem_ctx *ctx, bool
  *started, ehem_defrag_report **out /* may be NULL */);` `EHEM_API void
  ehem_defrag_report_free(ehem_defrag_report *r);`
- `typedef enum ehem_wipe_mode { EHEM_WIPE_CLASSIC = 0, EHEM_WIPE_FACTORY }
  ehem_wipe_mode;` `EHEM_API ehem_rc ehem_system_wipeout(ehem_ctx *ctx,
  ehem_wipe_mode mode);`

*Code* — `src/proto_system.c`:
- `parse_defrag_report`: tolerant (ARCHITECTURE §6) — `keys`, `deleted`,
  `invalid`, `reclaimable` required (PROTOCOL otherwise); the other integers
  −1 when absent, `reserved` NULL when absent, an unknown `reserved` string
  passed through; a missing required member or a non-boolean `reclaimable`
  → PROTOCOL naming the member (REQ-SYS-016's set).
- `ehem_system_defrag_check`: NULL ctx / out → ARG, no I/O; GET, scope
  `system:config`; 409 → STATE, 503 → STATE with the detail "device has not
  enough free RAM for the reclaim check now (retry later), or it is remotely
  locked" (REQ-SYS-016's text; the D2 table maps 503 to STATE, L3), 403 →
  SCOPE_DENIED, 500 → DEVICE, a 200 without a JSON object → PROTOCOL.
  `implements: REQ-SYS-016`.
- `ehem_system_defrag_start`: NULL ctx / `started` → ARG, no I/O (`out` may
  be NULL); 202 → EHEM_OK, `*started = true`, the report parsed when a body
  came, `ehem_auth_invalidate(ctx, NULL)` (like `ehem_system_reboot`,
  :736-764); 200 → EHEM_OK, `*started = false`, report, cache kept; 409 with
  a report body → EHEM_ERR_STATE, http_status 409, the report JSON kept in
  `ehem_last_error()->device_payload`, detail "reclaim refused: <invalid>
  records fail the record check"; an empty 409 → STATE, 503 → STATE with the
  reclaim-RAM detail, 500 → DEVICE, 403 → SCOPE_DENIED. On every return
  other than EHEM_OK, `*started` is false and `*out` NULL (REQ-SYS-017).
  An empty 2xx is accepted through an internal variant of the request call
  that returns the status for an empty 2xx body (study item empty-2xx-helper;
  today an empty 2xx is PROTOCOL and bindings re-check `http_status == 200`,
  e.g. `src/proto_system.c:753, :792`). Header: DISRUPTIVE — reboots and
  rewrites the key storage; keys in broken ranges are lost. `implements:
  REQ-SYS-017`.
- `ehem_system_wipeout` (:770-804): body `{"wipeout":true}` for CLASSIC,
  `{"wipeout":"factory"}` for FACTORY, any other value → ARG with no I/O; the
  "406 sentinel" comment (:795) goes — the refusal is 400 → ARG through the
  table, session kept; success unchanged (session and credential dropped).
  Over `http://` it is sent (STEP-M14-030's pre-check covers only
  `/api/keymgmt/` and `/api/crypto/`). `implements: REQ-SYS-014` (classic /
  the binding), `REQ-SYS-022` (the factory mode).

*Header* — system.h :290-312 rewritten: the modes; afterwards the device is
uninitialised; on PPA the classic wipe keeps `/tmp` TLS (HTTPS answers
before re-init; after `ehem_device_init` + reboot HTTPS needs the keystore TLS
record → `ehem_tls_recover`), the factory wipe removes `/tmp` and the web UI
(HTTP only until re-provisioned); FLS and plain HTTP allowed; 400 → ARG for a
refused value. The defrag section with the report fields and the outcomes.

*Unit tests* — `tests/unit/test_config.c` (`verifies: REQ-SYS-014,
REQ-SYS-022`): `test_wipeout_200_drops_session` (:391-) → body exactly
`{"wipeout":true}`; new `test_wipeout_factory_body` (`{"wipeout":"factory"}`,
scope `system:config`, 200 → session and credential dropped; 400 / 403 /
409 → ARG / SCOPE_DENIED / STATE with the session intact);
`test_wipeout_406_session_intact` (:425-) → `test_wipeout_400_refused` (ARG,
http_status 400, session intact); new `test_wipeout_bad_mode` (mode 2 and −1
→ ARG, zero requests); `test_wipeout_403` (:450) kept; 409 → STATE; an
`http://` context's wipeout is sent. New `tests/unit/test_defrag.c`
(`verifies: REQ-SYS-016, REQ-SYS-017`): the OAS example report (OAS
3987-3998) parsed into every member; a report without broken / broken_size /
reserved → −1 / −1 / NULL; a missing required member or a non-boolean
`reclaimable` → PROTOCOL; scope `system:config`; check 403 / 409 / 503 (the
detail) / 500 mapping, NULL ctx / out → ARG with zero requests; start 202
with a report → started, cache dropped (the next authenticated call runs a
fresh auth/token exchange on the fake transport), 202 empty → OK, started,
`*out` NULL; 200 with a report → not started, cache kept; 200 empty → not
started, `*out` NULL; 409 with a report (`invalid` 2) → STATE, the report
JSON in device_payload, the detail naming 2 records, `started` false, `*out`
NULL; empty 409 / 503 → STATE, 500 → DEVICE, 403 → SCOPE_DENIED; NULL ctx /
`started` → ARG, `out` NULL accepted; the internal empty-2xx variant accepts
an empty 200 / 202 while the plain shared path still reports an empty 200
as PROTOCOL; free NULL-safe.

*Live tests (virtual HEM)* —
- new `tests/integration/test_defrag_live.c` (`ehem_add_integration_test`,
  read-only; `verifies: REQ-SYS-016`): EHEM_OK, keys ≥ 0, deleted ≥ 0,
  invalid 0, `reserved` one of the four values; the report printed and
  recorded in the difference log — the record of the module's append-only
  churn (baseline N8: 316 deleted records at selftest); a 404 (route not
  served by the sim) is logged and leaves the criterion open.
- new `tests/disruptive/test_defrag_start_live.c` (label `disruptive`,
  `ehem_require_disruptive()`; `verifies: REQ-SYS-017`): when the check says
  reclaimable → start → `started`, the device returns (the reboot-each wait
  bound — the test waits until `ehem_system_status` answers again), a later
  check shows fewer deleted records, an EHEMTEST key created before the call
  still lists with the same KID and label; otherwise start → 200, `started`
  false; cleanup per REQ-TEST-003. Run on
  the virtual HEM with `EHEM_ALLOW_DISRUPTIVE=1` (D20, D28) — never in an
  unattended shared run.
- Wipes: no live CTest (REQ-TEST-007, attended-only). Attended evidence: on
  the virtual HEM in a session where the user grants the wipe (D28 covered
  the decomposition session only; L14) — classic wipe, check-in, re-init with
  the same passphrase; the factory wipe only if hem-playground supports the
  disk format — or, without a grant, deferred to STEP-M14-310 as the open
  REQ-SYS-014 / REQ-SYS-022 criteria, recorded in `evidence.notes`. A factory
  wipe of the physical PPA removes its web UI; that run needs the user's
  go-ahead, and if none runs before the release gate the REQ-SYS-022
  criterion stays open with the reason.

*Docs* — API-GUIDE `<ehem/system.h>` rows: `ehem_system_defrag_check`,
`ehem_system_defrag_start`, `ehem_defrag_report`, `ehem_defrag_report_free`,
`ehem_wipe_mode` (`EHEM_WIPE_CLASSIC` / `EHEM_WIPE_FACTORY`); the
`ehem_system_wipeout` row (:338 "erases … TLS material") rewritten; the
1.3.1 upgrade procedure (wipe over `http://` against the unreadable key
storage, re-init, `ehem_tls_recover`; REQ-SYS-014). "Migrating from 1.x":
`ehem_system_wipeout` gains `mode` (pass `EHEM_WIPE_CLASSIC`); the refused
value 406 → 400 ARG. KNOWN-ISSUES' "A wipe
does not always remove the TLS material (fw v1.2.2)" is resolved in
STEP-M14-270 with the 1.3.1 explanation.

*Exports* — append `ehem_system_defrag_check`, `ehem_system_defrag_start`,
`ehem_defrag_report_free` to `exports_baseline_2.0.txt`.

*Difference log* — defrag routes and report values on `v1.3.1-sim`; whether
the sim restarts on 202 and runs the reclaim; the wipe modes on the sim if run
attended.

*Cross-repo* — encedo-hem-tool `c/src/wipe.c:166` calls
`ehem_system_wipeout(ctx)` → `(ctx, EHEM_WIPE_CLASSIC)`, with a factory option
for a change of owner; a `defrag` command is its own choice. Record.

*Size:* M.

**Definition of done**
- [ ] `ehem_system_defrag_check` / `ehem_system_defrag_start` /
      `ehem_defrag_report_free` and the report type; `test_defrag.c` green
      incl. 202 → cache dropped and the 409-with-report path (`verifies:
      REQ-SYS-016, REQ-SYS-017`).
- [ ] `ehem_system_wipeout(ctx, mode)`: the two bodies byte-exact, a bad mode
      → ARG with zero requests, 400 → ARG with the session intact
      (`verifies: REQ-SYS-014, REQ-SYS-022`).
- [ ] system.h texts rewritten (modes, `/tmp` TLS, factory disk format, FLS,
      http://, the reclaim outcomes); `implements: REQ-SYS-014 / 016 / 017 /
      022` tags.
- [ ] `exports_baseline_2.0.txt` gains the three defrag names; `./dev ci`
      (gcc + clang) and `./dev ci --openssl` green; `./dev test asan` green;
      gates green; MinGW `-fsyntax-only` clean for `src/proto_system.c` and
      `src/proto_common.c`.
- [ ] `./dev test it --virtual` (serialised): `test_defrag_live` green; the
      disruptive `test_defrag_start_live` run once on the virtual HEM with
      `EHEM_ALLOW_DISRUPTIVE=1` and green (outcome recorded: started or not).
- [ ] Attended wipe evidence recorded — on the virtual HEM in a session
      with the user's wipe grant, or the REQ-SYS-014 / REQ-SYS-022 attended
      criteria handed to STEP-M14-310 with the reason (L14).
- [ ] API-GUIDE rows for the new symbols, the wipeout row corrected, the
      "Migrating from 1.x" rows written.
- [ ] REQ-SYS-014 / 016 / 017 / 022 criteria ticked with evidence (the
      RC-gate grep criteria are STEP-M14-300's, the "Physical validation
      (STEP-M14-310)" ones stay open for it); difference-log rows added;
      TRACE regenerated.
