---
id: REQ-KEY-002
title: Binding for /api/keymgmt/search — DESCR pattern search
status: verified
priority: must
revision: 4   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt and test_keymgmt_search_live; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 3: 2026-11-27 (STEP-M14-240 done): needs-reverify → implemented — the 2.0.0 ehem_key_search_params with the filters (6ec6723); every criterion ticked, live on the hosted and a local module. Rev 2: 2026-11-26 (M14): meaning change — the call takes `const ehem_key_search_params *` (pattern, pattern_len, match, plus REQ-KEY-011's filters); the decoded pattern is 1..128 bytes and offset / limit 0..65535, both checked client-side; no match is an empty 200 page and the 1.x 404 → empty remap is removed (a 404 is a route mismatch → EHEM_ERR_NOT_FOUND); 410 is gone (500 → EHEM_ERR_DEVICE), 400 → EHEM_ERR_ARG, 409 → EHEM_ERR_STATE; `total` is the storage's record count, not the match count; the 1.2.2 records move to History; verified → needs-reverify until STEP-M14-100
source: ARCHITECTURE.md §6; encedo-hem-api-doc keymgmt/search.md; encedo-hem-python-api keymgmt.py (404 = no-match behavior); HEM-SDK-4 (DESCR-prefix search); approved 2026-07-16; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping; the search 404 → empty remap removed), D3 (anonymous key search not in 2.0.0, BACKLOG), D8 (pre-validation) and D16 (`ehem_key_search_params`, EHEM_KEY_SEARCH_PATTERN_MAX 128) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2-3; OAS 1.3.1 4411-4544 (search: pattern, filters, access, check order, paging, statuses), 11332-11362 (KeyListEnvelope: `total`, `invalid`, `listed` for search), 11422-11452 (KeymgmtSearchRequest: descr 1..128 B, offset / limit 0..65535) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:346-366 (offset / limit), :489-498 (pattern bounds, was 406), :562 (500, was 410) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items search-errors-and-bounds, search-filters-pubkey, list-walk-wire-listed; SDK src/proto_keymgmt.c:838-902, :869-878, :972-975, include/ehem/keymgmt.h:188-192)
depends_on: ["REQ-KEY-001", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/search — DESCR pattern search

The SDK SHALL provide `ehem_key_search(ctx, params, offset, limit, &out)`
and the full walk `ehem_key_search_all(ctx, params, &out)` over
`POST /api/keymgmt/search` (exact scope `keymgmt:search`), where `params`
(`const ehem_key_search_params *`) carries the raw pattern bytes
(`pattern`, `pattern_len`, 1..128 bytes) and the `match` mode
(`ehem_key_search_mode`: PREFIX, SUFFIX, SUBSTRING), which the SDK turns
into the wire `descr` — base64 of the bytes with a leading `^`, a
trailing `$` or no marker — and where a search that matches nothing
returns `EHEM_OK` with an empty page.

- **Params struct:** `typedef struct ehem_key_search_params { const
  uint8_t *pattern; size_t pattern_len; ehem_key_search_mode match; const
  char *type; const char *mode; int with_pubkey; } ehem_key_search_params;`
  — `type`, `mode` and `with_pubkey` are the filters of REQ-KEY-011 (NULL /
  0 = no filter). Callers never handle base64.
- **Body:** `{descr, offset, limit}` in that order, then REQ-KEY-011's
  fields only when set.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`,
  `params` or `out`; `pattern` NULL; `pattern_len` 0 or above
  `EHEM_KEY_SEARCH_PATTERN_MAX` (128, a new public constant; the device
  answers 400 for both, OAS 4424, 4515-4517); a `match` outside the enum;
  `offset` or `limit` above 65535 (OAS 11437-11452).
- **Result page:** the REQ-KEY-001 page struct. For search `total` is
  every valid record in the storage, not the number of matches (OAS 4451,
  11357); `slots` equals the entry count (unreadable records take no slot
  in search, OAS 11361); `invalid` counts unreadable records met from the
  start of the storage, so every page repeats the value (OAS 4451-4453).
- **Walk (`ehem_key_search_all`):** offset advances by the entries of each
  page; the walk ends on a page with 0 entries (or `offset ≥ total`) and
  never on "fewer than requested" (the PQC cut of REQ-KEY-011 ends a page
  early). Merged page: `offset` 0, `total` / `deleted` / `invalid` from the
  latest page, `listed` and `slots` = the entries gathered.
- **Status codes** (REQ-API-013): 400 (body: pattern, offset, limit,
  `type`, `mode`) → `EHEM_ERR_ARG`; 404 (route mismatch) →
  `EHEM_ERR_NOT_FOUND`; 409 (FLS, not initialised, busy) →
  `EHEM_ERR_STATE`; 500 (repository not ready, out of memory, a corrupted
  record length) → `EHEM_ERR_DEVICE`; 401 / 403 per REQ-AUTH-003. The
  device checks the body before the token (OAS 4444-4448), but the SDK
  acquires its bearer before it sends, so only the pre-validation above
  saves the login and the round trip for a bad request.
- **Always authenticated:** the device also accepts `keymgmt:list` and
  `auth:ext:pair` (OAS 4440-4442); the SDK sends `keymgmt:search`. The
  anonymous prefix search (no token, `^` pattern of ≥ 6 bytes,
  `allow_keysearch` on) is not bound in 2.0.0 (BACKLOG.md, decision D3).

**Device no-match behavior (fw 1.2.2, history):** the python client observed HTTP **404 =
"no keys matched"** and treats it as an empty result; the doc does not
list 404 for this endpoint (it lists 410 "repo filter failure").
Precedence device > doc: the binding maps 404 to `EHEM_OK` with an empty
page. **Live-confirmed (2026-07-16, firmware v1.2.2-DIAG):** this firmware
returns **HTTP 200 with an empty `list`** for zero matches — NOT 404 (that
was the python client's older-firmware observation) — and reserves **410**
for an actual filter *failure* (confirmed in encedo_firmware
`api_keymgmt.c`: `ret>=0 → 200(list)`, `ret<0 → 410`). The 200-empty case is
handled by the ordinary page parse; the 404→empty mapping is retained
defensively for firmware that behaves as python observed. Both yield an
empty page.

**Rationale:** DESCR-prefix search is an explicit consumer requirement
(HEM-SDK-4; pkcs11 `hem_find_objects`). The doc's unauthenticated bypass
(prefix ≥ 6 decoded bytes + device `allow_keysearch`) is how the Manager
finds paired authenticators pre-login; the SDK does not use the bypass in
M3 — every search authenticates. Revisit at M8 (ext-auth flows need
pre-login `^EXTAID` discovery).

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** on 1.3.1 a filter that
fits nothing is a 200 with an empty `list`; a 404 means only that the
exact route did not match (a query string or a suffix, OAS 4529-4530), so
the defensive 404 → empty remap now would hide a real error and is removed
(user decision D2; 1.2.2 is no longer supported, D1). The filter failure
of 1.2.2 (410) is a 500 (api_keymgmt.c:562 "was 410"). The decoded pattern
has a lower bound — `^` or `$` alone would list every key — and an upper
bound of 128 bytes, the descr limit (api_keymgmt.c:489-498; OAS
4424, 4508-4517; 1.2.2 accepted an empty pattern and answered > 64 bytes
with 406); `offset` and `limit` are JSON numbers 0..65535 (api_keymgmt.c:
346-366). All of these are deterministic device rejections, so the SDK
refuses them before any I/O (decision D8) and exports the bound as
`EHEM_KEY_SEARCH_PATTERN_MAX`. The params struct (decision D16) makes room
for the 1.3.x filters (`type`, `mode`, `return_pubkey`) without a growing
argument list; their behaviour is the separate REQ-KEY-011 (atomic rule).
`total` was never the match count; the header said nothing about it and now
does. The anonymous search stays out: the SDK authenticates every call,
and 2.0.0 binds the token path only (BACKLOG).

**Acceptance criteria:**
- [x] Request body carries `{descr, offset, limit}` with the correct
      anchor/base64 shape for each of the three modes (fake-transport unit
      tests asserting exact body bytes). — test_search_prefix_body
      (`^RVhUQUlE`), _suffix_body (`RVhUQUlE$`), _substring_body (`RVhUQUlE`).
- [x] Declares scope `keymgmt:search`; Authorization header always sent
      (unit test). — test_search_prefix_body (eJWT decode → `keymgmt:search`,
      Authorization asserted).
- [x] Rev 2, unit (fake transport): a 200 with an empty `list` → `EHEM_OK`
      and an empty page (`listed` 0, `entries` NULL); a 404 →
      `EHEM_ERR_NOT_FOUND` with http_status 404 (no remap); 400 →
      `EHEM_ERR_ARG`, 409 → `EHEM_ERR_STATE`, 500 → `EHEM_ERR_DEVICE`, each
      with the device status in `http_status`.
      — 2026-11-27 (STEP-M14-100): tests/unit/test_keymgmt.c
      `test_search_200_empty` (the 1.3.1 empty page → OK, `listed` / `slots`
      0, `entries` NULL, `total` 7 = the storage, http_status 0),
      `test_search_404_not_found` (`ehem_key_search` and
      `ehem_key_search_all` → NOT_FOUND / 404, "HTTP 404", the page NULL),
      `test_search_400_arg` (ARG / 400, payload kept), `test_search_500_device`
      (500 → DEVICE / 500, 409 → STATE / 409 "device state"). The 404 remap
      is gone from src/proto_keymgmt.c `search_one_page`; mutation
      (scratchpad step-m14-100/mut, the 1.x remap restored):
      `test_search_404_not_found` fails.
- [x] Rev 2, unit: `pattern_len` 0 and 129, a NULL `pattern`, a NULL
      `params`, an out-of-range `match`, and `offset` or `limit` 65536 →
      `EHEM_ERR_ARG` with zero transport calls; a 128-byte pattern and
      `offset` / `limit` 65535 reach the device with the expected body.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_search_pattern_bounds`
      — each case on `ehem_key_search` (and the params cases on
      `ehem_key_search_all`) → ARG, http_status 0, details naming "1..128",
      "params", "65535"; 0 requests (no login either); then a 128-byte
      pattern with offset / limit 65535 → body exactly
      `{"descr":"^<base64 of the 128 bytes>","offset":65535,"limit":65535}`;
      `test_search_arg_guards` (NULL ctx / out). Mutation (the 1.x checks:
      a NULL pattern only, no offset / limit bound): the test fails.
- [x] Rev 2, unit: `ehem_key_search_all` walks pages by their entries
      until a page with 0 entries — a page of 3 entries with limit 10 does
      not end the walk — and the merged page takes `invalid` from the
      latest page (not a sum) and counts the gathered entries in `listed`.
      — 2026-11-27 (STEP-M14-100): test_keymgmt `test_search_all_walk` —
      pages of 10, 3 and 0 entries (`invalid` 1, 2, 2; `deleted` 9; `total`
      40): body offsets 0, 10, 13 (the first body byte-exact), merged
      `listed` = `slots` 13, `invalid` 2 (a sum would be 5), `deleted` 9,
      `total` 40, no duplicate kid; `test_search_all_no_match` (one empty
      200 page → an empty merged page after one request).
- [x] Rev 2, live on the virtual HEM: a prefix search for a created
      `EHEMTEST` key's descr returns exactly that key; a 128-byte descr is
      found by a 128-byte prefix pattern and by a 128-byte suffix pattern;
      a pattern that matches nothing returns `EHEM_OK` with an empty page;
      cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-100), `v1.3.1-sim`, alone under the hem.lock
      (10:18-10:19Z) and in the full run: test_keymgmt_search_live — the
      label-as-descr prefix search → `listed` 1, that kid, `slots` 1,
      `total` 4 (the storage, not the match); a 128-byte descr (`S128:` +
      a unique label + filler) found by its whole 128 bytes as a `^` prefix
      and as a `$` suffix pattern, the 128 bytes read back in the entry; a
      no-match prefix → `EHEM_OK`, `listed` 0, `entries` NULL (the device's
      200 with an empty list); both keys deleted in the teardown.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Result page parses like REQ-KEY-001; 404 → `EHEM_OK` + empty page;
      400/406/410 → mapped errors with device payload (unit tests). —
      test_search_404_empty, test_search_400_device, test_search_410_device;
      page parse shared with list (parse_key_page).
- [x] Live: prefix search for the `EHEMTEST`-labeled test key's descr
      returns it; a search matching nothing returns an empty result
      (integration test — also confirms the 404-as-no-match mapping;
      record the observed status code here). — test_keymgmt_search_live
      (prefix matched exactly the created key; no-match returned empty).
      OBSERVED no-match status: **200 with empty list** on firmware v1.2.2
      (see "Device no-match behavior" above), not 404.
