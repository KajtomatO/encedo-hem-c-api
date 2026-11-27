---
id: STEP-M14-195
title: "Empty-reply bindings read the route's own reply — ehem_key_delete, ehem_system_reboot, ehem_system_shutdown and the storage calls no longer report a token-less login 200 as success"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-190", "STEP-M14-250"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] The four bindings use the route's own reply status; `grep -n
      "EHEM_ERR_PROTOCOL" src/proto_keymgmt.c src/proto_system.c
      src/proto_storage.c` shows no "PROTOCOL with http_status 200 means
      success" branch left.
- [ ] Unit cases, one per binding (fake transport): the route's empty 200
      → `EHEM_OK`; a token-less login 200 → not `EHEM_OK` and the
      operation's request never sent (request count asserted); an empty
      204 from the route → `EHEM_OK`; the existing error rows unchanged;
      tagged `verifies:` REQ-KEY-004 / REQ-SYS-005 / REQ-SYS-008 /
      REQ-SYS-010.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green, `./dev test
      asan` green, gates green, MinGW -fsyntax-only clean for the three
      sources.
- [ ] Live on the virtual HEM (serialised): `test_keymgmt_mutate_live`
      (delete) green; the storage and reboot paths stay unit-proven here
      (their live tests are `disruptive`).
- [ ] docs/API-GUIDE.md: one "Migrating from 1.x" row (a token-less login
      200 no longer reads as a successful delete / reboot / shutdown /
      storage call); TRACE regenerated.
