---
id: STEP-M14-110
title: "ehem_key_update per field — label NULL keeps it, ehem_key_descr_op KEEP / SET / REMOVE, 404 NOT_FOUND, 409 STATE for read-only and pairing records"
milestone: M14
implements: ["REQ-KEY-007"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-100"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] `ehem_key_descr_op` and the new `ehem_key_update` signature; per-field
      body; REMOVE sends `"descr":""`; the ARG rules; `implements:
      REQ-KEY-007`.
- [ ] Unit cases listed above green (`verifies: REQ-KEY-007`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new enum);
      MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_keymgmt.c`.
- [ ] `./dev test it --virtual`: `test_update_import_live` green (all five
      functions); the pairing-record leg in `test_ext_pair_live` passes its
      assertions (rename OK, SET / REMOVE → STATE / 409; the file's later get and
      dedup pins are STEP-M14-150's); no integration test green before this
      step fails after it.
- [ ] keymgmt.h docs, the API-GUIDE entries and the "Migrating from 1.x"
      rows written.
- [ ] REQ-KEY-007 criteria ticked with evidence; difference-log rows added;
      TRACE regenerated.
- [ ] Error-detail hygiene (carried from STEP-M14-100 / 190): `ehem_key_update` clears the last error (or fails through `ehem_ctx_fail`) before every EHEM_ERR_ARG return, so `ehem_last_error()` describes this call (REQ-API-004); a unit case.
