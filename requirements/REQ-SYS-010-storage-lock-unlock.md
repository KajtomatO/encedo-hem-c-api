---
id: REQ-SYS-010
title: Bindings for /api/storage/unlock and /api/storage/lock — USB-MSC partition visibility
status: verified
priority: must
revision: 7   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 6: 2026-12-13 (record only, STEP-M14-310): the physical criterion ticked — the user confirmed the host side ("Yes": the unit's USB is on the development host, where lsblk read it). Rev 5: 2026-12-12 (record only, STEP-M14-310): the physical runs recorded under the physical criterion — test_storage_live restores disk 0's starting mode (045d06b, test-only); the host side read on the development host; the box waits for the user's confirmation. Rev 4: 2026-11-27 (STEP-M14-180 done): needs-reverify → implemented — every criterion but the physical one ticked (413dd6b: disks 0..1 only, 403 → SCOPE_DENIED / 409 → STATE / 404 → NOT_FOUND, the 406 case and the UB comments gone; test_storage_live once on the virtual HEM with EHEM_ALLOW_DISRUPTIVE=1); the physical criterion is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): criteria change — `disk` is limited to 0..1 client-side (2 → EHEM_ERR_ARG without I/O; decisions D8 / D17 — release firmware refuses a `storage:disk2` scope at login); the device's disk / mode / role refusals are 403 → EHEM_ERR_SCOPE_DENIED (was 406 → EHEM_ERR_DEVICE) and 409 → EHEM_ERR_STATE (REQ-API-013); lock works in an FLS state, unlock does not and is not lasting; the 1.2.2 uninitialised-`sub` firmware bug is fixed in 1.3.x (record → history); the disruptive label stays for the USB-exposure reason; the fw 1.2.2 criteria move to History; verified → needs-reverify until STEP-M14-180 is done
source: ARCHITECTURE.md §11 (M7: storage group); encedo-hem-api-doc storage/unlock.md, storage/lock.md, discrepancies/DISCREPANCIES-HEM-TEST.md §5; encedo_firmware api_storage.c (fw v1.2.2 — including the uninitialized `sub` read in both handlers' scope checks, api_storage.c:44-46/132-134); encedo-hem-python-api storage.py (OQ-24 no-op observation); approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D8 (storage disk 0..1 pre-validated) and D17 ("Storage: disk 0..1 (release firmware), refusals are 403") and D2 (device status mapping, REQ-API-013) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 287 (`storage:disk<N>[:ro|:rw]`: N = 0..1, 0..2 in a DEBUG build), 504-506 (DEV-519: lock works in FLS; FLS / USB reset lock disk 1), 7802-7864 (`GET /api/storage/lock`: check order — 409 not in FLS, then the scope prefix and role `M` refused — 7814-7820, disks 0 / 1 (2 DEBUG) 7821, a locked disk reports no medium also to raw READ(10) 7822-7826, automatic lock 7830-7834, 403 7851-7856, 409 7858), 7866-7918 (`GET /api/storage/unlock`: mode from the scope 7873-7876, check order incl. the FLS 409 7882-7885, not lasting 7889-7891, 403 7906-7909, 409 7911), 7919-7982 (`/rw`, `/ro` suffixes: 403 instead of 406) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_storage.c:19-131 (`api_get_storage_unlock`: FLS 409 at :29-31, `sub` set before use at :54 — DEV-463 E3, 403 for a bad digit at :131 — DEV-438, was 406), :135-203 (`api_get_storage_lock`: no FLS check — DEV-519 M17 at :144, 403 at :203), Firmware/src/api.c:111-125 (`isvalid_scope`: a disk digit 0..1, 0..2 only in DEBUG — the token request fails otherwise) at tag 1.3.1; the M14 system study 2026-11-26 (items storage-lock-unlock, storage-unlock-suffixes; design questions 13 and 20 — the user decided 0..1 over the study's "keep 0..2"; SDK src/proto_storage.c:47-79, include/ehem/storage.h) and the cross-cutting study (item logger-storage-409)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#9-testing-policy"]
---

# Bindings for /api/storage/unlock and /api/storage/lock — USB-MSC partition visibility

The SDK SHALL provide `ehem_storage_unlock(ctx, disk, writable)` and
`ehem_storage_lock(ctx, disk)` over `GET /api/storage/unlock` /
`GET /api/storage/lock`, composing the required scope from the
arguments, and treating empty-200 as success.

- **The scope string carries the arguments** — the firmware reads the
  disk index and mode from the JWT scope, not the URL: unlock requests
  scope `storage:disk<N>` (read-only) or `storage:disk<N>:rw`
  (writable); lock requests `storage:disk<N>`. The SDK uses the plain
  URL paths (no `/ro`/`/rw` suffix — the tester-proven form; the
  suffixes exist as a Manager-side narrowing override only). On 1.3.x the
  device takes the first scope value with the prefix `storage:disk`
  (the one prefix match of the scope rules) and refuses role `M` (OAS
  7814-7820).
- **`disk` ∈ {0 (plaintext partition), 1 (encrypted partition)}** (rev 3,
  decisions D8 / D17): any other value, 2 included, → `EHEM_ERR_ARG` with
  no network I/O. A release firmware accepts the scope digit 0..1 only
  and fails the token request itself for `storage:disk2` (api.c:111-125;
  OAS 287); disk 2 — the internal volume, DEBUG builds only, always
  read-only — is not reachable through the SDK.
- "Unlock" only flips USB-MSC visibility flags (`sd_card_map[n]`); it is
  not a crypto operation (doc note) — but it exposes the partition to
  whatever host the device's USB port is plugged into; the binding docs
  say so. **Not lasting** (1.3.1, DEV-519): an FLS state, a USB bus reset
  or a new USB configuration (re-plug, host change, wake-up) locks disk 1
  again and puts disk 0 back to its power-up mode (OAS 7830-7834,
  7889-7891). A locked disk now reports no medium to raw `READ(10)` too
  (OAS 7822-7826 — 1.2.2 still served decrypted sectors of a locked disk
  1).
- PPA-only (`USB_MSC_AVAILABLE`); on EPA the route is absent → 404 →
  `EHEM_ERR_NOT_FOUND`, tests skip with a note.
- **Errors** (rev 3, REQ-API-013): 403 → `EHEM_ERR_SCOPE_DENIED` — no
  `storage:disk` scope value, role `M`, or a disk digit this build does
  not have (DEV-438: was 406; OAS 7851-7856, 7906-7909); 409 →
  `EHEM_ERR_STATE` — lock: not initialised or busy (software install /
  disk format), **not** an FLS state (1.3.1 allows a lock in FLS, OAS
  7814-7816, 7858); unlock: an FLS state, not initialised or busy (OAS 7882-7883,
  7911); 401 →
  the auth path as usual.
- **Firmware bug (fw 1.2.2, history — fixed in 1.3.x):** both 1.2.2
  handlers evaluated `strcmp(sub, "M")` on an **uninitialized pointer**
  (`sub` was only assigned inside the audit-log branch,
  api_storage.c:44-46 and :132-134 of fw v1.2.2) — undefined behavior
  when the scope prefix matched. 1.3.x sets `sub` before the check
  (DEV-463 E3, api_storage.c:54 and :166 at tag 1.3.1).

**Rationale:** M7 milestone "storage group". Completes the last
non-deferred endpoint group; the scope-carries-arguments pattern is
unique on this device and worth pinning in SDK code + tests before a
consumer trips over it.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** the user limited
`disk` to 0..1 (D8, D17), departing from the study's recommendation to
keep 0..2: on a release image the disk-2 scope cannot even be obtained
(the login fails with 400, which REQ-API-013 maps to `EHEM_ERR_ARG`), so
an early local refusal says the same thing without a login. 1.3.1 turned
the disk / mode refusals from 406 into 403 (DEV-438) and lets a lock
through in an FLS state (DEV-519 M17: the device locks the disks itself
on FLS), while an unlock stays refused there. The 1.2.2 handler bug
behind the "attended and disruptive-gated first" rule is fixed; the live
test keeps the `disruptive` label for the second recorded reason — a
successful unlock exposes the card to whatever host holds the USB port
(on the virtual HEM there is no USB host, so the run proves the API path
only).

**Acceptance criteria:**
- [x] Rev 3 (unit, tests/unit/test_logger_storage.c): unlock(0,false)
      requests scope `storage:disk0`, unlock(1,true) → `storage:disk1:rw`,
      lock(1) → `storage:disk1` (scope asserted via the recorded
      challenge/eJWT or the auth seam); plain paths; empty-200 → OK;
      403 → `EHEM_ERR_SCOPE_DENIED`; 409 → `EHEM_ERR_STATE`; 404 →
      `EHEM_ERR_NOT_FOUND`; disk 2, 3 and −1 → `EHEM_ERR_ARG` with zero
      transport calls (unlock and lock). *Partial, 2026-11-27
      (STEP-M14-195; the criterion stays open for STEP-M14-180):* the
      "empty-200 → OK" part under the empty-2xx variant —
      `test_storage_success_is_route_2xx`: unlock(0, 0) and lock(1), the
      route's empty 200 and an empty 204 → `EHEM_OK` (plain paths, scopes
      `storage:disk0` / `storage:disk1`); a token-less login 200 or an
      empty challenge → the login's `EHEM_ERR_PROTOCOL` / 200, the route
      never sent. — 2026-11-27 (STEP-M14-180, the rest):
      `test_storage_scope_composition` (unchanged, green — the three
      scopes, plain paths, one token per scope);
      `test_storage_errors_and_guards` — disks 2, 3 and −1 through
      unlock (read-only and `:rw`) and lock → ARG / 0 "storage/unlock:
      disk must be 0..1" / "storage/lock: …", zero requests; then unlock
      403 → SCOPE_DENIED / 403 naming `storage:disk0`, 409 → STATE / 409,
      404 → NOT_FOUND / 404 on one token (5 requests; the 1.x 406 case
      removed); `test_storage_lock_statuses` — lock(1) 403 →
      SCOPE_DENIED, 409 → STATE, path `/api/storage/lock`, scope
      `storage:disk1`; test_arg_refusal `test_storage_refusals` (disk 2 /
      −1 for both calls). Mutation: disk 2 accepted → killed
      (step-m14-180/mut/mut.log).
- [x] Rev 3: include/ehem/storage.h documents disk 0..1, the 403
      refusals, the FLS rules (lock allowed, unlock refused), "not
      lasting" and the READ(10) fix; the uninitialised-`sub` caution and
      the "406" text are gone; tests/disruptive/test_storage_live.c
      comments follow. — 2026-11-27 (STEP-M14-180): storage.h — file
      comment (no medium for a locked disk, raw READ(10) included; the
      first `storage:disk` value, role M; disks 0 / 1, disk 2 DEBUG-only
      and refused before I/O), unlock (not lasting: FLS, USB reset, new
      configuration; 403 → SCOPE_DENIED for scope / role M / disk digit;
      409 → STATE incl. FLS), lock (allowed in FLS; 409 only not
      initialised / busy); no "406" left in storage.h (the 1.x → 2.0
      change is the API-GUIDE "Migrating from 1.x" storage-refusals row);
      src/proto_storage.c header — the uninitialised-`sub` caution
      replaced by the 1.3.1 refusal table; test_storage_live.c and
      tests/disruptive/CMakeLists.txt — the label kept for the USB
      exposure only, the 1.2.2 bug recorded as history.
- [x] Live (disruptive, on the virtual HEM — re-prove on fw 1.3.1,
      virtual HEM): unlock disk 0 read-only → `EHEM_OK`; status green
      mid-unlock; lock → `EHEM_OK`; on an EPA-like module both skip with
      the 404 noted. — 2026-11-27 (STEP-M14-180): two runs on the virtual
      HEM (`Encedo nGINE FW v1.3.1-sim`), each under the hem.lock,
      `EHEM_ALLOW_DISRUPTIVE=1 ctest -R '^test_storage_live$'` on the gcc /
      wolfSSL build with the VIRTUAL_* credentials mapped: 19:04:25-19:04:32Z
      on the final tree after the review fixes (scratchpad
      step-m14-180/live/final/storage_disruptive.log — the proof of the
      final tree), and 18:14:50-18:14:57Z before them
      (step-m14-180/live/storage_disruptive.log; the storage code was
      already final, only the unrelated Ed25519 shim object of that
      library predated its last edit). Both 2 / 2:
      `test_storage_unlock_lock_ro` unlock disk 0 read-only →
      `EHEM_OK` / 0, `ehem_system_status` OK mid-unlock, lock disk 0 →
      `EHEM_OK`; `test_storage_rw_scope_variant` unlock with
      `storage:disk0:rw` → `EHEM_OK`, re-lock → `EHEM_OK`. The routes are
      present (PPA-like), so the EPA skip did not apply; the sim has no USB
      host — the run proves the API path only (the attended USB check is
      STEP-M14-310's); docs/FW-1.3.1-DIFFERENCES.md row "storage/unlock,
      storage/lock on the sim".
- [x] ~~OPEN~~ **DECIDED (2026-07-18):** the live test STAYS
      `disruptive`-labeled, two reasons recorded: (1) the handler UB
      remains UB — clean runs today do not make it safe against firmware
      changes; (2) a successful unlock exposes the microSD to whatever
      host holds the device's USB — not appropriate as an unattended
      every-suite side effect. *(Rev 3: reason (1) is history — fixed in
      1.3.x; reason (2) keeps the label.)*
- [x] Physical validation (STEP-M14-310): the disruptive storage test on
      the physical device after its 1.3.1 upgrade (attended: the user
      confirms the disk appears to the USB host while unlocked and
      disappears after the lock).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, v2.0.0-rc1): test_storage_live
      2 / 2 in the disruptive label (5/5): unlock disk 0 ro → `EHEM_OK`,
      status served mid-unlock, lock → `EHEM_OK`; the `:rw` form → `EHEM_OK`,
      re-locked. Finding: the unit's disk 0 powers up unlocked rw, and the
      test left it locked until the next reboot.
      — 2026-12-12 (STEP-M14-310, the same unit; 045d06b): the test now
      reads disk 0's mode from the status `storage` array first and unlocks
      it again in that mode at the end (on the virtual HEM, 22:13Z, log
      step-m14-310/runs-1212/storage-virtual.txt: locked at the start, left
      locked; unlocked rw by hand first, restored rw; then locked again as
      found). On the
      unit, with the host side read by `lsblk` on the development host the
      unit's USB port is plugged into (`SD/MMC Card Slot`; disk 0 = 29360128
      sectors — status `29360127`, the last sector — = 14 GiB, lsblk's
      14G): status `29360127:rw` / host 14 GB writable → lock →
      `:-` / 0 B → unlock ro → `:ro` / 14 GB read-only → lock → `:-` / 0 B →
      unlock rw → `:rw` / 14 GB writable; then test_storage_live 2 / 2 —
      "disk0 at start: 29360127:rw", "restore disk0 rw: rc=EHEM_OK",
      "disk0 at end: 29360127:rw", the host's 14 GB disk back. Disk 1
      stayed `:-` / 0 B. Unticked until the user confirms the host side.
      — 2026-12-13: the user confirmed it ("Yes": the unit's USB is
      plugged into the development host, so the `lsblk` reads above are
      the USB host side); ticked.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): unlock(0,false) requests scope
      `storage:disk0`, unlock(1,true) → `storage:disk1:rw`, lock(1) →
      `storage:disk1` (scope asserted via the recorded challenge/eJWT or
      the auth seam); plain paths; empty-200 → OK; 403/406/409/404
      mapping; disk 3 → `EHEM_ERR_ARG`, no I/O.
- [x] Live (attended, disruptive-gated, user-authorized 2026-07-18, TWO
      clean runs): unlock disk 0 read-only → 200; status green
      MID-UNLOCK; lock → 200. The uninitialized-`sub` read did not
      fault or 403 in practice on this build (stack garbage happened
      benign — still an upstream-filing bug, since UB can shift with any
      firmware change). Python OQ-24's "no-op" impression explained: the
      call only flips USB-MSC visibility, invisible from the API side.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-18):** the rw scope variant
      (`storage:disk0:rw`) is granted and accepted end-to-end (this auth
      model self-selects scopes, so rw is available to any credential
      holder); PPA routing confirmed (route present — consistent with
      the REQ-SYS-007 se_state PPA determination).
- [x] Record of the 1.x bullets replaced at rev 3: "`disk` ∈ {0, 1}; 2 is
      DEBUG-build-only — the SDK accepts 0..2 and lets the device 406 what
      it doesn't support. Pre-validation: disk outside 0..2 →
      `EHEM_ERR_ARG`"; "Errors: 406 (bad disk digit / mode not allowed by
      scope) → `EHEM_ERR_DEVICE` with detail; 403 →
      `EHEM_ERR_SCOPE_DENIED`; 409 (fls_state, uninitialised, formatting)
      → `EHEM_ERR_DEVICE`"; and the 1.2.2 handler-bug consequence "the live
      probe is therefore attended and disruptive-gated first; the test is
      downgraded to the plain `integration` label only after the device
      proves stable. Upstream filing candidate."
