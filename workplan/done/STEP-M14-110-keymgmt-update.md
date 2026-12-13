---
id: STEP-M14-110
title: "ehem_key_update per field — label NULL keeps it, ehem_key_descr_op KEEP / SET / REMOVE, 404 NOT_FOUND, 409 STATE for read-only and pairing records"
milestone: M14
implements: ["REQ-KEY-007"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-100"]
evidence:
  commits: ["3132da4", "7a64398"]   # start; the implementation (ehem_key_update field by field; cherry-picked from m14/110); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), update (`verifies: REQ-KEY-007`, REQ-API-013, REQ-API-004 for the hygiene case): tests/unit/test_keymgmt.c 88/88 (was 81) on every build. test_update_label_only (body exactly {\"kid\",\"label\"}, empty 200 → OK, http_status 0, token scope keymgmt:upd), test_update_label_and_descr (label + SET → \"descr\":\"AQID\" after the label; a 200 with a body → OK), new test_update_descr_only (label NULL + SET → {\"kid\",\"descr\":\"AQID\"}, no label member), new test_update_descr_remove (REMOVE → {\"kid\",\"descr\":\"\"}; label + REMOVE → {\"kid\",\"label\":\"renamed\",\"descr\":\"\"}), new test_update_nothing_arg (label NULL + KEEP → ARG, http_status 0, 'nothing to change', zero requests), test_update_404_not_found_406_device (404 → NOT_FOUND / 404 'HTTP 404 (not found)', 406 → DEVICE / 406 with the payload; one request each), new test_update_409_state (a system-record rename, a pairing SET and a REMOVE → STATE / 409 'HTTP 409 (device state', no retry), new test_update_400_arg_403_scope (400 → ARG / 400 'rejected input', 403 → SCOPE_DENIED naming 'keymgmt:upd'), new test_update_success_is_route_2xx (an empty 2xx of the route's own reply is success, as the REQ-KEY-007 statement says: an empty 204 → OK, http_status 0, empty message, the update sent as request 2; a token-less login 200 → the login's PROTOCOL / 200, the update never sent — 2 requests, both the login's), test_update_arg_guards (NULL ctx; kid NULL / xyz / 33 chars; KEEP with a descr / a length / both; REMOVE with a descr / a length; SET NULL / 0, NULL / 3, descr / 0; ops 3, -1, 7; a 65-byte, an empty and a TAB label; a 129-byte, EXTAID-x and EXTAID SET → ARG, http_status 0, each its own keymgmt/update detail, 0 requests; a 64-byte label (KEEP) and a 64-byte label + 128-byte SET sent byte-exact), new test_update_arg_refusal_clears_detail (after a device 409 nine refusals each read http_status 0, no payload, 'keymgmt/update', never 'HTTP 409'; no update request sent). Mutation of src/proto_keymgmt.c (scratchpad step-m14-110/mut, mutate.py, mut.log): REMOVE without the member → descr_remove fails; the nothing-to-change check removed → nothing_arg + clears_detail fail; KEEP accepting a descr → arg_guards + clears_detail fail; a NULL label sent as \"\" → descr_only + descr_remove fail; SET without check_descr → arg_guards + clears_detail fail; dropping the ehem_ctx_clear_error call survives (an equivalent mutant: every ARG path also fails through ehem_ctx_fail, which replaces the whole detail); the restored source 88/88. Review round (scratchpad step-m14-110/fix/mut, mutate2.py, mut.log, on the fixed tree): only a 200 accepted (the reverted narrowing) → success_is_route_2xx fails at the 204 leg (test_keymgmt.c:1685); the 1.x reading of PROTOCOL / http_status 200 as success → success_is_route_2xx fails at the token-less leg (:1704); the restored source 88/88."
    - "2026-11-27, verification matrix on the pre-review tree (scratchpad step-m14-110/matrix/: ci.log, ci_openssl.log, asan.log, matrix.rc): `./dev ci` gcc 42/42 and clang 42/42, `./dev ci --openssl` gcc 42/42 and clang 42/42, `./dev test asan` 42/42; export_symbols (no exported name added or removed — ehem_key_update keeps its name; tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (ehem_key_descr_op indexed), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0, step-m14-110/mingw.log) for src/proto_keymgmt.c, tests/unit/test_keymgmt.c, tests/integration/test_update_import_live.c, tests/integration/test_ext_pair_live.c (cmocka.h from step010/mingw-inc) and include/ehem/keymgmt.h alone. Every in-tree caller of ehem_key_update compiles (tests/unit, tests/integration; examples/ has none)."
    - "2026-11-27, review round (fixer) on the final tree: (1) ehem_key_update success aligned with the approved REQ-KEY-007 rev 3 statement ('an empty-2xx response is success') — the first version accepted only the route's own 200 and read another 2xx as PROTOCOL, which contradicted the statement; now any 2xx of the route's own reply (ehem_proto_request_any_2xx; the device's empty 200, a body tolerated as in 1.x) is EHEM_OK, and the token-less-login fix stands (the bearer acquisition's PROTOCOL / 200 is returned, the update never sent); the REQ statement is unchanged (no §6 change), the header, the API-GUIDE binding row and the 'Migrating from 1.x' semantics row, the difference-log row and run section and the REQ criterion evidence follow it; unit case renamed test_update_success_is_route_2xx. (2) the live roundtrip's wait_clock_past sleeps in 100 ms steps through ehem_proto_sleep_ms (proto_common.h, already included; the static lib already linked) instead of busy-spinning. Re-run (scratchpad step-m14-110/fix/): test_keymgmt 88/88; `./dev ci` gcc 42/42 and clang 42/42, `./dev ci --openssl` gcc 42/42 and clang 42/42, `./dev test asan` 42/42 (matrix/ci.log, ci_openssl.log, asan.log, matrix.rc: ci=0 ci_openssl=0 asan=0), the seven gates Passed on every leg (export_symbols with no baseline change), 0 warning lines; MinGW -fsyntax-only failures=0 for src/proto_keymgmt.c, tests/unit/test_keymgmt.c, both integration files and include/ehem/keymgmt.h alone (fix/mingw.log); live as in the next entry."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock, single binaries via scratchpad step-m14-110/run_virtual.sh — VIRTUAL_* mapped to EHEM_TEST_*, pace 150 ms, host redacted; logs in step-m14-110/live/): test_update_import_live 5/5 on the final tree (14:42:51-14:43:59Z, update_import3.log) — test_update_roundtrip (created with the 12-byte descr: a label-only update keeps it in get and list, created unchanged, updated 6 s later, the list's deleted +1; a SET-only update keeps the label and replaces the descr, a prefix search finds the key by the new descr and not by the old; REMOVE → get descr NULL / 0, list descr_len 0), test_update_unknown_kid_probe (rename and REMOVE → NOT_FOUND / 404), test_update_label_required_probe (descr-only → OK, label kept; label NULL + KEEP → local ARG / 0; a raw {kid} body → the device's 400 → ARG / 400), both import functions green; test_ext_pair_live 1/1 (14:44:06-14:44:20Z, ext_pair2.log) — after the validate / get / dedup pins the pairing record's rename to EHEMTEST-extsim-renamed → OK, a descr SET, a REMOVE and a label + SET → STATE / 409, get: the new label, the 38-byte EXTAID + pid descr and the public key unchanged. An earlier round (14:25-14:26Z, update_import.log / ext_pair.log) passed the same; a first version of the roundtrip that PINNED the record's move to the end of the list failed on the virtual HEM (14:37:55Z, update_import2.log: ours 2 / later key 3 after the update) — confirmed by a probe with two EHEMTEST keys (14:40:04-14:40:15Z, tools/order_probe.c, live/order_probe.log: the order stays system, system, A, B through a label, a SET and a REMOVE update while deleted grows by one each), recorded as a difference row; the test now asserts the rewrite (deleted grows) and prints the position. Read-only residue lists (tools/residue.c) at 14:27Z, 14:44:20Z and 14:55Z: the two system records only, no EHEMTEST, no EXTAID record. After the review fixes (the binaries of the fixed tree, step-m14-110/fix/bin, same harness, alone under the hem.lock; fix/live/): test_update_import_live 5/5 (the lock acquired after another run's wait; the device-side roundtrip from 15:24:35Z, end 15:25:39Z, update_import_fix.log — label-only: descr kept 12 B, created unchanged, updated 6 s later, deleted 844 → 845, position printed 2 / 2; SET-only kept the label; REMOVE cleared; unknown kid → NOT_FOUND / 404; descr-only → OK; raw {kid} → ARG / 400; both import functions green); test_ext_pair_live 1/1 (15:26:21-15:26:37Z, ext_pair_fix.log — rename OK / 0, SET and REMOVE → STATE / 409); a read-only residue list at 15:26:49Z (residue_fix.log): the two system records only, no EHEMTEST, no EXTAID record (deleted 877). The full suite was not re-run after the fixes: only ehem_key_update and test_update_import_live changed, and the two binaries above are the tree's only ehem_key_update callers."
    - "2026-11-27, full integration runs under the hem.lock, `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6; scratchpad step-m14-110/base_suite.log, after_suite.log, final_suite.log): the start commit exported read-only with git archive (step-m14-110/base) 14:14:35-14:24:01Z — 19 pass / 4 fail (test_update_import_live :165/178/207, test_wrap_live :129/153/246, test_logger_live :52, test_ecdh_live :124/161/195); this step's tree (snapshot before the list-order change) 14:27:47-14:37:41Z — 20 pass / 3 fail; the final tree (snapshot step-m14-110/final) 14:44:55-14:54:48Z — 20 pass / 3 fail: test_update_import_live and test_ext_pair_live green, test_wrap_live :129/153/246, test_logger_live :52, test_ecdh_live :124/161/195 at exactly the start commit's lines (STEP-M14-070 / -180 / -170's). Every binary green at the start commit is green after. No disruptive run (the DoD asks for none); no wipe / init (lead decision L14). Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-110 …)' and three rows."
  notes: "Public API (include/ehem/keymgmt.h, D16): new `typedef enum ehem_key_descr_op { EHEM_KEY_DESCR_KEEP = 0, EHEM_KEY_DESCR_SET, EHEM_KEY_DESCR_REMOVE } ehem_key_descr_op;` and `ehem_key_update(ctx, kid, label /* NULL = keep */, descr_op, descr, descr_len)`; the doc block rewritten (per field, the body order, the ARG rules, the 2.0 status paragraph with both read-only 409 cases the SDK does not pre-check, the rewrite: the old copy uses space until a reclaim and the key can change its list position — firmware 1.3.1 lists it last, 'do not rely on the list order'; the 1.x 'omitted descr is CLEARED' warning and the 406 → NOT_FOUND text are gone). Code (src/proto_keymgmt.c): update_args_ok (kid; op range; KEEP / REMOVE with a descr; SET without one, then check_descr — 129 B, EXTAID; label NULL + KEEP → 'nothing to change'; a given label through check_label), called after the bare `ctx == NULL` return and ehem_ctx_clear_error, every refusal through ehem_ctx_fail; the body {kid[,label][,descr]} built per field — SET via add_b64_field, REMOVE via ehem_json_add_string(\"descr\", \"\"), KEEP no member; `implements: REQ-KEY-007` at the helper, the body and the status comment. One behaviour change beyond the step text: success is now read through the internal empty-2xx variant (ehem_proto_request_any_2xx, STEP-M14-250's) — an empty 2xx of the update route's own reply is EHEM_OK, as the REQ-KEY-007 statement says (a body is tolerated, as in 1.x; the review round dropped a first version's 200-only check, which contradicted the statement — evidence.tests 3); the 1.x reading of any PROTOCOL / http_status 200 as success also swallowed a token-less (or empty) 200 from the bearer acquisition and reported an update that was never sent (unit test_update_success_is_route_2xx). ehem_key_delete keeps that 1.x reading and has the same gap — this step leaves delete untouched; STEP-M14-190 (done, fec2cb9) did not change it either. Confirmed in the review round by a scratch probe (step-m14-110/fix/mut/probe_delete.log: challenge 200, token POST 200 {\"ok\":1} → ehem_key_delete EHEM_OK, http_status 0, 2 requests, both /api/auth/token, no DELETE sent); by code reading ehem_system_reboot, ehem_system_shutdown and proto_storage.c storage_call share the pattern (on development: proto_keymgmt.c:638, proto_system.c:1084 / :1721, proto_storage.c:40). For the lead to schedule (REQ-KEY-004 / REQ-SYS-007 / -008 and the storage REQs). Statuses from the 2.0 table, no remap (400 ARG, 404 NOT_FOUND, 406 DEVICE, 409 STATE). Tests: unit as in evidence.tests 1; tests/integration/test_update_import_live.c — the three update functions rewritten to the 1.3.1 semantics (names kept; the label-required probe now proves a descr-only update OK, the local refusal of 'neither field' and the device's 400 for the raw {kid} body), helpers get_rec / wait_clock_past (sleeps in 100 ms steps through the internal ehem_proto_sleep_ms until the wall clock is 2 s on) / list_scan / search_finds; tests/integration/test_ext_pair_live.c — the pairing-record leg (`verifies: REQ-KEY-007`). Placement deviation: the step text puts that leg after validate and before the get leg 'so it runs while that file's later pins wait for STEP-M14-150'; STEP-M14-150 is done and those pins pass, so the leg runs after the get / dedup pins instead — they keep checking the label and descr validate stored, which a rename before them would have changed. Docs: API-GUIDE — the keymgmt index row (ehem_key_update, ehem_key_descr_op and the three values), the binding-remap row split (ehem_key_update: an empty 2xx of the route's own reply), two Migrating-from-1.x rows (the signature; the semantics incl. an omitted descr now kept, REMOVE, the 409 cases, the list position, encedo-hem-tool `keys update` / REQ-TOOL-011 at its pin bump). Not changed here (STEP-M14-270's sweep): docs/COVERAGE.md 'update omitted-descr semantics' note and KNOWN-ISSUES.md M7 item 1, both now stale. Difference log: three rows (per field; the list position — the virtual HEM keeps it, OAS 4898-4900 and the firmware source say the end; the pairing-record 409 and the GENERIC_DER case not sent) and a run section. REQ-KEY-007: all six rev 3 criteria ticked with evidence. Not done here (the lead's): REQ status changes and the TRACE.md regeneration; commits."
reopened: []
cancelled: null
---

**Goal:** `ehem_key_update` changes each field on its own, as 1.3.1
`keymgmt/update` does (D16): a NULL label keeps the stored one, the descr is
kept, replaced or removed by an explicit operation, and a request that
changes nothing is refused before any I/O. On the virtual HEM a label-only
update keeps the descr and a descr-only update keeps the label (baseline
finding N2: today the SDK requires the label and documents that an omitted
descr is CLEARED, while 1.3.1 keeps it — a silent behaviour change for 1.x
callers).

**Notes:**

*Device facts* — each field on its own: an absent `label` / `descr` is
kept, a given label replaces it (a label cannot be removed), `descr: ""`
removes the description, a base64 descr replaces it; a non-string descr and
a request with neither field → 400 (OAS 478-483, 4889-4896,
KeymgmtUpdateRequest 11509-11538; firmware `api_keymgmt.c:1600-1678`). The
record is rewritten — appended, then the old copy wiped — so it moves to the
end of the list and uses storage space; no room → 409 (OAS 4898-4904,
4994-4995). Unknown kid → 404 (OAS 4977-4980); `GENERIC_DER` system records
are read-only and a pairing (`EXTAID`) record takes a new label but no descr
→ 409 (OAS 437-438, 4906-4915; DEV-506 / DEV-519); 406 = storage failure
(OAS 4981-4988). Success is an empty 200 (OAS 4959-4960).

*Public API (D16)* — `include/ehem/keymgmt.h`:
`typedef enum ehem_key_descr_op { EHEM_KEY_DESCR_KEEP = 0, EHEM_KEY_DESCR_SET,
EHEM_KEY_DESCR_REMOVE } ehem_key_descr_op;`
`EHEM_API ehem_rc ehem_key_update(ehem_ctx *ctx, const char *kid, const char
*label /* NULL = keep */, ehem_key_descr_op descr_op, const uint8_t *descr,
size_t descr_len);`
Rules (ARG, no I/O): label NULL with KEEP (nothing to change; the device
would 400); SET needs 1..`EHEM_KEY_DESCR_MAX` bytes not starting `EXTAID`
(the STEP-M14-100 helper); KEEP and REMOVE need descr NULL / 0; an unknown
op; a label outside 1..64 printable; kid not 32 hex.

*Code* — `src/proto_keymgmt.c` `ehem_key_update` (:545-612): the label is no
longer mandatory (:556, :570-573); the body is built per field; REMOVE sends
`"descr":""` through `ehem_json_add_string` (the base64 field helper is not
used for a zero length); statuses from the device table (STEP-M14-030): 404
→ NOT_FOUND, 409 → STATE, 406 → DEVICE. `implements: REQ-KEY-007`.

*Header* — keymgmt.h :260-290 rewritten (per-field semantics; the record
moves to the end of the list; the 409 cases; the "omitted descr is
CLEARED" promise, :268-279, inverted).

*Unit tests* — `tests/unit/test_keymgmt.c` (`verifies: REQ-KEY-007`):
`test_update_label_only` (body `{kid,label}`), `test_update_label_and_descr`,
new `test_update_descr_only` (no label member), new
`test_update_descr_remove` (body carries `"descr":""`, alone and with a
label), new `test_update_nothing_arg` (label NULL + KEEP → ARG, zero
requests), `test_update_404_not_found` (the case STEP-M14-030 flipped), new
`test_update_409_state` (system record / pairing descr), 400 → ARG, 403 →
SCOPE_DENIED, 406 → DEVICE, `test_update_arg_guards` (op / descr
combinations, 65-byte label, 129 B, EXTAID; 64-byte label and 128-byte SET
sent).

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_update_import_live.c`: `test_update_roundtrip`
(:105-152) → a label-only update keeps the 12-byte descr in get and list
(was "clears", :147-151), a SET-only update keeps the label and replaces the
descr (a search by the new descr prefix finds the key), REMOVE clears it
(get returns none), `updated` changes and `created` stays;
`test_update_unknown_kid_probe` (:156-165) → NOT_FOUND with `http_status`
404 (was 406, :164); `test_update_label_required_probe` (:170-195, a raw
descr-only body expected to be 400) → a descr-only update through the public
API returns OK. Pairing record: in `tests/integration/test_ext_pair_live.c`
`test_pair_validate_mac_cycle`, after the ext_sim validate leg and before the
get leg (so it runs while that file's later pins wait for STEP-M14-150): a
rename of the `EHEMTEST-extsim` record to another `EHEMTEST` label → OK, a
SET and a REMOVE of its descr → STATE / 409 each; the
test's cleanup deletes the record (`verifies: REQ-KEY-007` there). The
`GENERIC_DER` read-only case stays unit-only (REQ-TEST-003 forbids touching
the TLS records).

*Docs* — API-GUIDE entries for `ehem_key_descr_op` and the three
`EHEM_KEY_DESCR_*` values (the typedef is gated by docs_coverage); the
keymgmt row (:296 "replaces the WHOLE record" → per field). "Migrating from
1.x": the new `ehem_key_update` signature; an omitted descr is now kept.
Cross-repo: encedo-hem-tool `keys update` (its REQ-TOOL-011 re-sends the
descr — no longer needed) at its pin bump.

*Difference log* — the per-field semantics and the pairing-record 409 as the
virtual HEM shows them.

*Size:* S.

**Definition of done**
- [x] `ehem_key_descr_op` and the new `ehem_key_update` signature; per-field
      body; REMOVE sends `"descr":""`; the ARG rules; `implements:
      REQ-KEY-007`.
      — 2026-11-27: include/ehem/keymgmt.h (the enum + the signature),
      src/proto_keymgmt.c (update_args_ok + ehem_key_update, tagged at the
      helper, the body and the status comment); success = an empty 2xx of
      the route's own reply, the REQ statement (evidence.notes); evidence.tests 1.
- [x] Unit cases listed above green (`verifies: REQ-KEY-007`).
      — 2026-11-27: test_keymgmt 88/88 on gcc, clang, both OpenSSL legs and
      ASan (eleven update functions, seven of them new); mutation 6 of 7
      killed, the survivor an equivalent mutant; the review round's two
      success-rule mutants killed (evidence.tests 1, 3).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new enum);
      MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_keymgmt.c`.
      — 2026-11-27: 42/42 on each of the five legs, the seven gates Passed,
      0 warnings; MinGW failures=0 for the source, the three test files and
      the header alone (evidence.tests 2); the same again on the final tree
      after the review fixes (evidence.tests 3).
- [x] `./dev test it --virtual`: `test_update_import_live` green (all five
      functions); the pairing-record leg in `test_ext_pair_live` passes its
      assertions (rename OK, SET / REMOVE → STATE / 409; the file's later get and
      dedup pins are STEP-M14-150's); no integration test green before this
      step fails after it.
      — 2026-11-27: start commit 19 pass / 4 fail, final tree 20 pass / 3
      fail (test_update_import_live green, the three others at the start
      commit's lines); both binaries green alone; the pairing leg runs after
      the get / dedup pins (they pass since STEP-M14-150 — evidence.notes);
      no residue; after the review fixes both binaries green again alone and
      no residue (evidence.tests 4, 5).
- [x] keymgmt.h docs, the API-GUIDE entries and the "Migrating from 1.x"
      rows written.
      — 2026-11-27: the update section of include/ehem/keymgmt.h; the
      API-GUIDE keymgmt index row (`ehem_key_descr_op`, `EHEM_KEY_DESCR_KEEP`
      / `_SET` / `_REMOVE`), the binding-remap row, two migration rows
      (evidence.notes).
- [x] REQ-KEY-007 criteria ticked with evidence; difference-log rows added;
      TRACE regenerated.
      — 2026-11-27: the six rev 3 criteria ticked and three difference-log
      rows + a run section added; NOT ticked because TRACE regeneration is
      the lead's (not done in this run).
- [x] Error-detail hygiene (carried from STEP-M14-100 / 190): `ehem_key_update` clears the last error (or fails through `ehem_ctx_fail`) before every EHEM_ERR_ARG return, so `ehem_last_error()` describes this call (REQ-API-004); a unit case.
      — 2026-11-27: the bare EHEM_ERR_ARG only for `ctx == NULL`, then
      ehem_ctx_clear_error, then every refusal through ehem_ctx_fail;
      test_update_arg_refusal_clears_detail (nine refusals after a device
      409, each http_status 0 with its own detail) — evidence.tests 1.
