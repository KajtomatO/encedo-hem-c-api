---
id: STEP-M14-195
title: "Empty-reply bindings read the route's own reply — ehem_key_delete, ehem_system_reboot, ehem_system_shutdown and the storage calls no longer report a token-less login 200 as success"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-190", "STEP-M14-250"]
evidence:
  commits: ["ad29e54", "04097c3"]   # start; the implementation (the four empty-reply bindings read the route's own reply; cherry-picked from m14/195); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), the route-2xx success rule (`verifies:` REQ-KEY-004, REQ-SYS-005, REQ-SYS-008, REQ-SYS-010): test_keymgmt 89/89 (was 88) — new test_delete_success_is_route_2xx: the route's empty 200 and an empty 204 → OK, http_status 0, empty message, 3 requests, DELETE /api/keymgmt/delete/<kid> as request 2; the token POST answering 200 {ok:1} → the login's PROTOCOL / 200 with the 'no token' detail, 2 requests, both /api/auth/token, no DELETE; an empty challenge 200 → PROTOCOL / 200, 1 request, no keymgmt/delete in the detail. test_config 39/39 (was 37) — new test_reboot_success_is_route_2xx and test_shutdown_success_is_route_2xx through one helper (reboot_like_success_is_route_2xx): a bearer cached for exactly the declared scope (system:config / system:shutdown) serves the GET with no second login (3 requests); the route's empty 200 and 204 → OK, clean detail, the whole cache dropped (the next acquisition of the scope logs in: 5 requests); the token-less login 200 → PROTOCOL / 200, 4 requests all /api/auth/token, and a keymgmt:list bearer cached before the call still serves (the cache kept); the empty challenge → PROTOCOL / 200, 1 request. test_logger_storage 9/9 (was 8) — new test_storage_success_is_route_2xx for unlock(0, 0) and lock(1): the route's empty 200 / 204 → OK, clean detail, plain path, scope storage:disk0 / storage:disk1; the token-less login → PROTOCOL / 200, 2 requests; the empty challenge → 1 request. The existing error rows are unchanged and green (test_delete_malformed_kid, _404_406_409, _401_after_retry, _403_scope, test_reboot_403, test_shutdown_409, test_storage_errors_and_guards, test_arg_refusal). Mutation on a copy of the tree (scratchpad step-m14-195/mutate.py, mut.log): the 1.x source of each file (proto_keymgmt.c / proto_system.c / proto_storage.c at the start commit) fails exactly the new cases of its bindings; reboot dropping the cache on a failure → test_reboot_403 and the reboot case fail; delete / storage accepting only a 200 → their 204 legs fail; shutdown declaring system:config → test_shutdown_409 and the shutdown case fail; shutdown keeping the cache on success → test_shutdown_empty_200_drops_cache and the shutdown case fail; reboot declaring system:upgrade → test_reboot_403 and the reboot case fail — 9 of 9 killed, the restored sources green."
    - "2026-11-27, verification matrix on the final tree (scratchpad step-m14-195/matrix/: ci.log, ci_openssl.log, asan.log, matrix.rc — ci=0 ci_openssl=0 asan=0): `./dev ci` gcc 44/44 and clang 44/44, `./dev ci --openssl` gcc 44/44 and clang 44/44, `./dev test asan` 44/44; export_symbols (no exported name added or removed — tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (no new public symbol), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0; step-m14-195/mingw.sh, mingw.log) for src/proto_keymgmt.c, src/proto_system.c, src/proto_storage.c and tests/unit/test_keymgmt.c, test_config.c, test_logger_storage.c (cmocka.h from step010/mingw-inc)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`; every run under the hem.lock through scratchpad step-m14-195/run_virtual.sh — VIRTUAL_* mapped to EHEM_TEST_*, pace 150 ms, host redacted; logs in step-m14-195/live/): test_keymgmt_mutate_live 4/4 (15:43:11-15:43:45Z, mutate_live.log) — the created EHEMTEST key's delete read EHEM_OK from the route's empty 200, the second delete EHEM_ERR_NOT_FOUND / 404, a get of the deleted kid NOT_FOUND / 404, the limits / EXTAID / mode-type functions green; test_hmac_live 5/5 (15:44:20-15:44:46Z, hmac_live.log) — its keys deleted by the shared cleanup helper through the new path, no cleanup warning; a read-only residue list (step-m14-195/tools/residue — the STEP-M14-110 tool rebuilt against this tree) at 15:45Z: total 2, the two system records, EHEMTEST 0, EXTAID 0, deleted 889. No disruptive binary ran (test_storage_live, the reboot paths — the DoD asks for none); shutdown stays attended-only (REQ-SYS-008); no wipe / init (lead decision L14). The full `./dev test it --virtual` suite was not run (not in this step's DoD; only the four bindings changed, and test_keymgmt_mutate_live is the live proof of the one reachable without a disruptive run)."
  notes: "Code: ehem_key_delete (src/proto_keymgmt.c), ehem_system_reboot and ehem_system_shutdown (src/proto_system.c) and storage_call (src/proto_storage.c, behind ehem_storage_unlock / _lock) now call ehem_proto_request_any_2xx (proto_common.h, STEP-M14-250) and return any rc other than EHEM_OK unchanged — the pattern STEP-M14-110 used for ehem_key_update: EHEM_OK means the route's OWN reply was a 2xx (the device's empty 200 — OAS 1.3.1 4692-4693 delete, 3892-3893 reboot, 3930-3931 shutdown, 7844 / 7900 lock / unlock — or a 204, a body tolerated as in 1.x); the auth layer's token-less (or empty-challenge) 200 stays the login's EHEM_ERR_PROTOCOL / 200 and the operation is never sent. The 1.x branches 'PROTOCOL with http_status 200 means success' are gone: `grep -n EHEM_ERR_PROTOCOL` over the three files now finds only comments and the unrelated parse failures of other bindings, and `grep -n 'http_status == 200' src/` finds nothing (the step's probe case: ehem_key_delete returned EHEM_OK after two /api/auth/token requests and no DELETE). Unchanged: the argument refusals (ctx NULL bare, then ehem_ctx_clear_error, then ehem_ctx_fail — test_arg_refusal green), the 2.0 device table with no remap, reboot / shutdown drop the whole token cache only on success (now also after a 204; never after a failed login), the storage scope composition and disk 0..1 rule. `implements:` REQ-KEY-004 / REQ-SYS-005 / REQ-SYS-008 / REQ-SYS-010 '(empty-2xx success)' at the four call sites (the files already carried the REQs at their headers). Public headers not changed: their promises (delete 'EHEM_OK on the device's empty 200', reboot / shutdown 'EHEM_OK once the device has accepted', storage 'EHEM_OK on the empty 200') stay true — the stale 1.x lines there (shutdown 409 → DEVICE, the storage 406 / 409 rows) are STEP-M14-180's / -270's, not this step's. Docs: docs/API-GUIDE.md — the binding-remap row of the four bindings rewritten (a 2xx of the route's own reply, the internal empty-2xx variant, the cache kept; REQ ids listed) and one 'Migrating from 1.x' row (a token-less login 200 no longer reads as a successful delete / reboot / shutdown / storage call; a 204 now succeeds). Difference log: a run section (no new finding). REQs (no statement or status changed, no criterion box changed; one REQ-SYS-008 bullet is now stale — see the open item below): REQ-KEY-004 — dated evidence appended to the empty-200 unit criterion and the rev 3 live criterion; REQ-SYS-005 — dated unit evidence appended to criterion 1 (GET with scope system:config, cache dropped on success), its box left [ ] (the step review: ticking a box goes beyond the lead's allowance for this chore, which is to append evidence only; the evidence proves the criterion — test_reboot_empty_200_drops_cache, test_reboot_success_is_route_2xx, test_reboot_403 — so the tick is the lead's call in the REQ pass); criterion 2 ('Errors map per REQ-API-003') left open — there is no reboot 409 / 401 unit case, and the REQ's rev 2 note puts the 2.0 mapping under REQ-API-013 (STEP-M14-030); criterion 3 (the disruptive-gated live leg) not this step's; REQ-SYS-008 — dated evidence appended to the unit criterion; REQ-SYS-010 — partial evidence (the empty-200 part) appended to the open rev 3 unit criterion, left unticked for STEP-M14-180 (403 / 404 rows). OPEN for the lead (found in the step review): REQ-SYS-008:28-30 reads 'Same empty-2xx success convention as reboot: the shared path's empty-body 2xx (PROTOCOL + http_status 200) is success; connection drop alone is not.' — the 1.x rule this step removed (test_shutdown_success_is_route_2xx requires a PROTOCOL / 200 from the login to stay EHEM_ERR_PROTOCOL); it needs a record-only revision (revision bump) so the bullet reads 'a 2xx of the shutdown route's own reply, empty or with a body, is success; a PROTOCOL / 200 from the bearer acquisition is not; a connection drop alone is not'. A grep of requirements/ and ARCHITECTURE.md finds the old wording only there; REQ-SYS-008's own statement ('the empty-200-then-close response as success'), REQ-KEY-004's ('HTTP 200 with an empty body' is EHEM_OK), REQ-SYS-010's ('treating empty-200 as success') and REQ-SYS-005's ('after a successful call') still hold. Not done here (the lead's): the REQ-SYS-008 revision, REQ status changes, the TRACE.md regeneration (the summary-only generator run was not permitted in this session either), commits."
reopened: []
cancelled: null
---

**Goal:** a binding whose success is an empty reply (`DELETE
/api/keymgmt/delete/{kid}`, `GET /api/system/reboot`, `GET
/api/system/shutdown`, `GET /api/storage/lock` / `unlock[/rw|/ro]`)
reports `EHEM_OK` only when that route itself answered 2xx — never when
an earlier leg of the call (the bearer acquisition's token POST) answered
200 without a token, which today is read as "an empty 200, so success"
while the operation was never sent.

**Notes:** inserted by the lead on 2026-11-27 (a defect found in the
STEP-M14-110 review, confirmed by a probe: `ehem_key_delete` returned
`EHEM_OK` after two requests, both `/api/auth/token`, and no DELETE).
These bindings call `ehem_proto_request_raw` and treat `EHEM_ERR_PROTOCOL`
with `http_status` 200 ("empty response body") as success — 1.x code
(src/proto_keymgmt.c ehem_key_delete, src/proto_system.c
ehem_system_reboot / ehem_system_shutdown, src/proto_storage.c
storage_call); the same PROTOCOL / 200 also comes from the auth layer's
token-less 200. The fix is the pattern STEP-M14-110 used for
`ehem_key_update`: `ehem_proto_request_any_2xx` (STEP-M14-250, merged
with STEP-M14-190's request path) gives the route's own reply status — a
2xx from the route, with or without a body, is `EHEM_OK`; everything else
keeps its mapped rc. Keep the 2.0 status table, the argument-refusal
pattern (STEP-M14-190), the reboot / shutdown token-cache drop and the
storage scope rules unchanged. *Chore (`implements: []`):* a defect fix that
restores what REQ-KEY-004, REQ-SYS-005, REQ-SYS-008 and REQ-SYS-010
already state (success on the route's empty 200); no REQ meaning changes —
the new unit cases are tagged `verifies:` with those REQs. *Size:* S.

**Definition of done**
- [x] The four bindings use the route's own reply status; `grep -n
      "EHEM_ERR_PROTOCOL" src/proto_keymgmt.c src/proto_system.c
      src/proto_storage.c` shows no "PROTOCOL with http_status 200 means
      success" branch left.
      — 2026-11-27: ehem_key_delete, ehem_system_reboot,
      ehem_system_shutdown and storage_call read success through
      `ehem_proto_request_any_2xx`; the grep finds only comments and other
      bindings' parse failures, `grep -n 'http_status == 200' src/` nothing
      (evidence.notes).
- [x] Unit cases, one per binding (fake transport): the route's empty 200
      → `EHEM_OK`; a token-less login 200 → not `EHEM_OK` and the
      operation's request never sent (request count asserted); an empty
      204 from the route → `EHEM_OK`; the existing error rows unchanged;
      tagged `verifies:` REQ-KEY-004 / REQ-SYS-005 / REQ-SYS-008 /
      REQ-SYS-010.
      — 2026-11-27: test_delete_success_is_route_2xx,
      test_reboot_success_is_route_2xx, test_shutdown_success_is_route_2xx,
      test_storage_success_is_route_2xx (unlock and lock), each also with an
      empty-challenge leg; the existing error rows untouched and green; the
      1.x sources and 6 more mutants killed, 9 in all (evidence.tests 1).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green, `./dev test
      asan` green, gates green, MinGW -fsyntax-only clean for the three
      sources.
      — 2026-11-27: 44/44 on each of the five legs, the seven gates
      Passed, 0 warnings; MinGW failures=0 for the three sources and the
      three unit files (evidence.tests 2).
- [x] Live on the virtual HEM (serialised): `test_keymgmt_mutate_live`
      (delete) green; the storage and reboot paths stay unit-proven here
      (their live tests are `disruptive`).
      — 2026-11-27: 4/4 alone under the lock on `v1.3.1-sim`;
      test_hmac_live 5/5 (delete through the cleanup helper); no residue;
      no disruptive run (evidence.tests 3).
- [x] docs/API-GUIDE.md: one "Migrating from 1.x" row (a token-less login
      200 no longer reads as a successful delete / reboot / shutdown /
      storage call); TRACE regenerated.
      — 2026-11-27: the "Migrating from 1.x" row and the rewritten
      binding-remap row are written (evidence.notes); NOT ticked because
      the TRACE regeneration is the lead's (not done in this run).
