---
id: REQ-KEY-001
title: Binding for /api/keymgmt/list — paginated key inventory
status: verified
priority: must
revision: 5   # 2026-11-27 (STEP-M14-100 done): needs-reverify → verified — every criterion ticked (c20a285: the walk by the wire listed, slots / deleted / invalid, flags refused until STEP-M14-240 adds EHEM_KEY_LIST_PUBKEY, 400 / 409 / 500). Rev 4: 2026-11-26 (M14): meaning change — the full walk advances by the wire `listed` (page slots, unreadable records included) instead of the parsed entry count; ehem_key_page gains `slots`, `deleted`, `invalid`; ehem_key_list / ehem_key_list_all gain `unsigned flags` (the bits are REQ-KEY-010's); offset / limit above 999999999 refused client-side; the status table is 1.3.1's (409 → EHEM_ERR_STATE, 500 → EHEM_ERR_DEVICE, 400 → EHEM_ERR_ARG; REQ-API-013); the live criterion no longer pins the key inventory (REQ-TEST-009); the 1.2.2 records move to History; verified → needs-reverify until STEP-M14-100. Revs 1-3: see source and git history
source: ARCHITECTURE.md §6, §11 (M3); encedo-hem-api-doc keymgmt/list.md; encedo-hem-python-api keymgmt.py (OQ-17 pagination fact); HEM-SDK-4/6 (requirements/start_point/encedo-pkcs11/REQUIREMENTS-hem.md); approved 2026-07-16; rev 2 = M9 sweep record (2026-08-06); rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping), D8 (client pre-validation where the device rejects deterministically) and D16 (`flags`, `slots` / `deleted` / `invalid`, list_all advances by the wire `listed`) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2-4; OAS 1.3.1 4125-4169 (list: access, routing, check order, paging, broken chain, full storage), 4205-4232, 4259-4262, 4288-4290, 4308-4311, 4327 (status codes, limit cap 15, limit 0 = empty page), 11332-11367 (KeyListEnvelope) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:640-684 (path parse) and Firmware/src/repo.c:3676-3704 (an unreadable record takes its page slot; `deleted` / `invalid` / `total` / `listed`) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items list-walk-wire-listed, list-bare-and-offset, keymgmt-scopes-exact-tls; SDK src/proto_keymgmt.c:178-179, :212, :251-257, :322-345, include/ehem/keymgmt.h:59-60, :73-76); baseline run 2026-11-26 on the virtual HEM (test_keymgmt_live passes; the envelope carries `deleted` and `invalid`)
depends_on: ["REQ-AUTH-003", "REQ-API-003", "REQ-API-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/list — paginated key inventory

The SDK SHALL provide a key-inventory binding over
`GET /api/keymgmt/list[/{offset}[/{limit}[/pubkey]]]` (exact scope
`keymgmt:list`) in which `ehem_key_list(ctx, offset, limit, flags, &out)`
returns one page and `ehem_key_list_all(ctx, flags, &out)` walks the whole
key storage by the device's page slots — the next page starts at
`offset + listed` (the wire `listed`), and the walk ends on a page with no
slots or when `offset ≥ total`.

- **Page struct** (`ehem_key_page`, caller-owned, `ehem_key_page_free`):
  `offset` (echo), `total` (valid records in the whole storage, unreadable
  ones included), `listed` (number of `entries` — its 1.x meaning, so every
  caller's loop stays right), `slots` (`size_t`, the wire `listed`: entries
  plus unreadable records; the entry count when the field is absent),
  `deleted` (`int64_t`, holes in the whole storage) and `invalid`
  (`int64_t`, records on this page whose flash CRC fails — they take a slot
  and are absent from `list`), then `entries[]`. Absent `deleted` /
  `invalid` read as 0 (tolerant parsing, ARCHITECTURE §6).
- **Entries** (`ehem_key_entry`): `kid` (32 hex, wire form kept), `type`
  (the flag-set string verbatim, classified by REQ-KEY-006), `label`,
  optional `descr` (decoded bytes, up to 128), `created` / `updated` (unix
  seconds), and `pubkey` / `pubkey_len` — NULL / 0 unless REQ-KEY-010's
  flag asked for public keys and the device returned one. A missing `kid` or
  `type` is `EHEM_ERR_PROTOCOL`.
- **Paths:** `flags` 0 — limit 0 sends `/list` (offset 0) or `/list/{o}`
  (the device default of 15), limit > 0 sends `/list/{o}/{l}`; a set
  `EHEM_KEY_LIST_PUBKEY` (REQ-KEY-010) always sends
  `/list/{o}/{l}/pubkey`. The SDK never puts a limit of 0 in a path (the
  device answers it with an empty page, OAS 4288-4290).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx` / `out`;
  a `flags` bit that is not defined (today every bit but
  `EHEM_KEY_LIST_PUBKEY`); `offset` or `limit` above 999999999 (the device's
  path bound, OAS 4261, 4310).
- **Merged page of the walk:** `offset` 0, `total` and `deleted` from the
  latest page, `listed` = the number of entries gathered, `slots` and
  `invalid` summed over the pages. The walk page size stays 10 (the device
  caps a page at 15 server-side); the termination never uses "fewer than
  requested" — unreadable records, the PQC public-key cut of REQ-KEY-010 and
  the 15-cap all end a page early.
- **Status codes** (REQ-API-013): 409 (FLS, not initialised, busy) →
  `EHEM_ERR_STATE`; 500 (repository not ready, out of memory, a corrupted
  record length met by the walk, a storage full to its last chunk while the
  page did not fill) → `EHEM_ERR_DEVICE`; 400 (path — unreachable by
  construction) → `EHEM_ERR_ARG`; 401 / 403 per REQ-AUTH-003. The 1.x 406
  of this endpoint no longer exists.

**Rationale:** Key inventory is the M3 foundation: `hem-tool keys list` /
`keys rm` (goal.txt tool milestone) and the pkcs11 object table build on
it. Listing returns *every* key including the device's own TLS material
and paired-authenticator keys — filtering/protection is client-side
(REQ-TOOL-005). Noted gap for M4: HEM-SDK-4 expects an "allowed modes
(ExDSA/ECDH/both)" attribute per key, but neither the list nor the get
response carries it per the doc — how mode metadata is obtained must be
resolved at M4 decomposition (candidate: §12 risk 3 device experiments).
*(Resolved at M4: the flag-set `type` carries the usage flags —
REQ-KEY-006.)*

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** the 1.3.1 envelope is
`{offset, deleted, invalid, total, listed, list}` (OAS 11339) and its
`listed` counts page *slots*: a record whose flash CRC fails takes a slot,
is counted in `listed` and `invalid`, and is absent from `list` (OAS
4149-4152, 11347-11362; repo.c:3676-3687). The 1.x walk advanced by the
parsed entries, so on a storage with unreadable records it would list the
last entries of a page again, and a page whose slots are all unreadable
(0 entries) would end the walk early with the rest of the inventory
silently missing (study item list-walk-wire-listed). Advancing by the wire
`listed` is what the OAS prescribes ("read the next page from
`offset + listed` until `offset + listed >= total`"). `listed` keeps its
1.x meaning in the struct (the entry count) and the wire value becomes
`slots`, which keeps every existing caller loop correct (user decision
D16). The status codes follow the 1.3.1 clean-up (OAS 434-435): the 1.2.2
406 became 400 (path) and 500 (repository), and 409 names a device state
(REQ-API-013). `flags` is added now, with REQ-KEY-010 defining the only
bit, so the 2.0 signature is set once. Scopes are matched exactly on 1.3.x
(OAS 248-251); `keymgmt:list` is exactly the scope the SDK requests. The
storage itself is not migrated by 1.3.1 (OAS 452-463) — a physical device
is wiped and initialised again at STEP-M14-310.

**Acceptance criteria:**
- [x] Page call parses full and minimal fixtures (absent `descr` → NULL/0
      length); missing `kid`/`type` in an entry → `EHEM_ERR_PROTOCOL`;
      unknown fields ignored; `_free` NULL-safe; ASan/LSan clean
      (fake-transport unit tests). — tests/unit/test_keymgmt.c
- [x] Rev 4, unit (fake transport): the 1.3.1 envelope parses into
      `slots` / `deleted` / `invalid` with the values of the fixture; a page
      without `listed` gives `slots` = the entry count; absent `deleted` /
      `invalid` give 0.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keymgmt.c
      `test_list_envelope_counters` — the OAS-shaped page (`listed` 3 = 2
      entries + `invalid` 1, `deleted` 316, `total` 3, flag-set types) →
      `listed` 2, `slots` 3, `deleted` 316, `invalid` 1, every entry field;
      a page without the three counters → `slots` 2 (the entries),
      `deleted` / `invalid` 0; a malformed wire `listed` 1 below the 2
      entries → `slots` 2. Green on every `./dev ci` / `--openssl` leg and
      ASan.
- [x] Rev 4, unit: the walk advances by `slots` — a page with `listed` 10,
      9 entries and `invalid` 1 makes the next request start at offset 10
      and no kid appears twice; a page with 0 entries but `listed` 10 does
      not end the walk; a page with `listed` smaller than the requested
      limit mid-walk does not end it; `listed` 0 or `offset ≥ total` ends
      it; the merged page sums `slots` and `invalid` and takes `total` /
      `deleted` from the latest page.
      — 2026-11-27 (STEP-M14-100): test_keymgmt
      `test_list_all_invalid_slots` (pages `/list/0/10` then `/list/10/10`,
      15 distinct kids, `slots` 16, `invalid` 1), `test_list_all_all_invalid_page`
      (0 entries / `listed` 10 → a second request at `/list/10/10`, its 3
      entries kept), `test_list_all_multipage_walk` (listed 10 / 8 / 7 —
      the 8-slot page holding 7 entries + 1 unreadable — of `total` 25:
      paths 0/10, 10/10, 18/10, merged `listed` 24, `slots` 25, `invalid`
      1, `deleted` 7 = the latest page's, no duplicate kid),
      `test_list_all_zero_slots_ends` (`listed` 0 at offset 10 < `total` 30
      ends after two requests), `test_list_all_single_page` (`offset ≥
      total` after one). Mutation (scratchpad step-m14-100/mut, the 1.x
      advance by the entries): `test_list_all_multipage_walk`,
      `test_list_all_invalid_slots` and `test_list_all_all_invalid_page`
      fail.
- [x] Rev 4, unit: `flags` with an undefined bit, or `offset` / `limit`
      1000000000, → `EHEM_ERR_ARG` with zero transport calls; 999999999 is
      sent; `flags` 0 builds the three 1.x path forms.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_list_flags_and_bounds`
      — `flags` 1, 1u<<31, ~0u (`ehem_key_list`) and 1, 1u<<1
      (`ehem_key_list_all`), `offset` 1000000000, `limit` 1000000000 → ARG,
      http_status 0, the detail naming `flags` / 999999999, 0 requests (no
      login either); `ehem_key_list(ctx, 999999999, 999999999, 0, …)` sends
      `/api/keymgmt/list/999999999/999999999`, offset 5 limit 0 sends
      `/api/keymgmt/list/5`; `test_list_full_and_minimal_entry` the bare
      `/api/keymgmt/list`, `test_list_path_with_offset_and_limit`
      `/list/20/10`. Every in-tree caller passes `flags` 0 (examples/sign.c,
      tests/support/ehem_test_keys.h, the live tests, test_status_map).
- [x] Rev 4, unit: scope `keymgmt:list` declared; 401 re-acquire then
      success and 403 → `EHEM_ERR_SCOPE_DENIED` per REQ-AUTH-003; 409 →
      `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE` and 400 → `EHEM_ERR_ARG`,
      each with the device status in `ehem_last_error()->http_status`.
      — 2026-11-27 (STEP-M14-100): test_keymgmt
      `test_list_full_and_minimal_entry` (the token request's eJWT carries
      `"scope":"keymgmt:list"`), `test_list_401_reacquire_then_success` (6
      requests), `test_list_403_scope` (403), `test_list_409_state` (409,
      "device state"), new `test_list_400_device` (ARG / 400, "HTTP 400
      (rejected input)") and `test_list_500_device` (DEVICE / 500) — the
      1.x `test_list_406_device` is gone with the 406.
- [x] Rev 4, live on the virtual HEM: with at least 11 records present (the
      test creates `EHEMTEST` AES keys when the module holds fewer, so the
      walk spans more than one page of 10), `ehem_key_list_all` returns every
      created kid exactly once, its `listed` equals the number of distinct
      kids, every entry has `kid` and `type`, and `invalid` is 0 (recorded;
      no assumption about the module's other keys, REQ-TEST-009); cleanup
      per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, alone under the hem.lock
      (10:17Z) and in the full `./dev test it --virtual` run:
      test_keymgmt_live `test_list_all_population` — the module held 2
      records, the test created 9 `EHEMTEST` AES256 keys; the merged page
      `total` 11, `listed` 11 distinct kids, `slots` 11 (= `total`),
      `deleted` 1221, `invalid` 0 (asserted), each created kid exactly once,
      every entry with a 32-hex kid and a type; the 9 keys deleted in the
      teardown (residue check after the runs: no `EHEMTEST` record).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Full walk paginates using `offset ≥ total` / `listed == 0`; a fixture
      sequence where `listed < requested limit` mid-walk does NOT terminate
      the walk early (unit test). — test_list_all_multipage_walk (page 2
      returns listed 8 < limit 10, walk continues to offset ≥ total).
- [x] Declares scope `keymgmt:list`; 401/403 map per REQ-AUTH-003; 406/409
      → `EHEM_ERR_DEVICE` with device payload in `ehem_last_error`
      (unit tests). — test_list_401_reacquire_then_success,
      test_list_403_scope, test_list_406_device, test_list_409_device.
- [x] Live: full walk against the dev device returns its key population
      (≥ the protected TLS pair) with kid/type/label populated
      (integration test). — tests/integration/test_keymgmt_live.c: 6 keys
      including "TLS PrivateKey"/"TLS Certificate", kid/type populated.

**M9 conformance-sweep record (2026-08-06,
DISCREPANCIES-OFFICIAL-DOCS "POST keymgmt/list"):** Encedo Manager's
endpoint registry lists an aspirational `POST api/keymgmt/list`
("extended version", scope `keymgmt:list`); the firmware keymgmt router
implements GET only, and this binding is GET-only — consistent with
firmware truth. Treat the POST variant as unavailable; parked in
milestone MFW (firmware-pending) with the other unrouted surface —
re-swept on firmware upgrades. *(Re-checked 2026-11-26 against OAS 1.3.1:
the `list` routes are still GET only.)*
