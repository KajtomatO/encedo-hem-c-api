---
id: REQ-KEY-007
title: Binding for /api/keymgmt/update — rewrite LABEL/DESCR by KID
status: needs-reverify
priority: must
revision: 3   # 2026-11-26 (M14): meaning change — 1.3.1 updates each field on its own, so the binding becomes ehem_key_update(ctx, kid, label /* NULL = keep */, ehem_key_descr_op {KEEP, SET, REMOVE}, descr, descr_len); label NULL with KEEP is refused client-side; REMOVE sends "descr":""; the limits are REQ-KEY-005's (64 / 128, EXTAID reserved); 404 → EHEM_ERR_NOT_FOUND, 406 → EHEM_ERR_DEVICE, 409 (system DER record read-only, a descr on a pairing record, storage full) → EHEM_ERR_STATE; scope matched exactly; the 1.2.2 whole-record records move to History; verified → needs-reverify until STEP-M14-110. Rev 2: see source and git history
source: ARCHITECTURE.md §11 (M7: keymgmt update — LABEL/DESCR); encedo-hem-api-doc keymgmt/update.md; encedo_firmware api_keymgmt.c:999 api_post_keymgmt_update (fw v1.2.2); approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping), D8 (pre-validation) and D16 (the new ehem_key_update signature with ehem_key_descr_op {EHEM_KEY_DESCR_KEEP = 0, _SET, _REMOVE}; label NULL + KEEP → ARG; "EXTAID" reserved) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3 ("`update` field by field"); OAS 1.3.1 437-438 (system DER records read-only), 478-483 (update field by field, EXTAID reserved, pairing record 409), 4883-5005 (update: semantics, rewrite, read-only records, pairing records, access, check order, audit, 400 / 404 / 406 / 409), 11509-11538 (KeymgmtUpdateRequest) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:1600-1648 (field-by-field parse, neither field → 400, non-string descr → 400, EXTAID → 400), :1650-1695 (record read first 404 / 409 / 406; GENERIC_DER or descr on an EXTAID record → 409; absent fields kept; write 404 / 409 / 406) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items update-field-by-field, update-readonly-records, keymgmt-scopes-exact-tls; SDK src/proto_keymgmt.c:548-612, include/ehem/keymgmt.h:264-290); baseline run 2026-11-26 on the virtual HEM (new finding N2: a label-only update kept the 12-byte descr; a descr-only body answered 200; an unknown KID 404)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-KEY-005", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#2-context--constraints", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/update — rewrite LABEL/DESCR by KID

The SDK SHALL provide `ehem_key_update(ctx, kid, label, descr_op, descr,
descr_len)` over `POST /api/keymgmt/update` (exact scope `keymgmt:upd`)
that changes each field on its own: a non-NULL `label` is sent as the new
label and a NULL `label` keeps the stored one, `descr_op`
`EHEM_KEY_DESCR_KEEP` (0) leaves `descr` out of the body (the stored
description is kept), `EHEM_KEY_DESCR_SET` sends the given bytes as the new
description and `EHEM_KEY_DESCR_REMOVE` sends `"descr":""` (the
description is removed), and an empty-2xx response is success.

- **Enum:** `typedef enum ehem_key_descr_op { EHEM_KEY_DESCR_KEEP = 0,
  EHEM_KEY_DESCR_SET, EHEM_KEY_DESCR_REMOVE } ehem_key_descr_op;`
- **Body:** `{kid[, label][, descr]}` in that order — label only when
  non-NULL; descr base64 for SET, `""` for REMOVE, absent for KEEP.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`; kid not
  32 hex; `label` non-NULL but not 1..64 printable ASCII (REQ-KEY-005);
  `label` NULL with `EHEM_KEY_DESCR_KEEP` (nothing to change — the device
  answers 400, OAS 4894); `descr_op` outside the enum; SET with a NULL
  `descr`, a `descr_len` of 0 or above 128, or bytes starting with `EXTAID`
  (REQ-KEY-005's descr policy); KEEP or REMOVE with a non-NULL `descr` or a
  nonzero `descr_len`.
- **What the device does** (OAS 4889-4904): `updated` is set to the device
  time, `created`, the KID, the type and the key material stay. The record
  is read first (404 / 406 / 409 → nothing written), then rewritten — the
  new record is appended and the old one wiped — so the record moves to
  the end of `list` and uses storage space until a reclaim.
- **Refused records** (OAS 4906-4915): a `GENERIC_DER` system record (TLS
  private key and certificate, EPA attestation key and certificate) is
  read-only — 409; a paired-authenticator record (stored descr starting
  `EXTAID`) takes a new label, but any `descr` in the request, `""`
  included, is 409 (unpairing is `ehem_key_delete`). The SDK does not
  pre-check either (that needs an extra get); it documents both.
- **Status codes** (REQ-API-013): 400 → `EHEM_ERR_ARG`; 404 (no record
  with this KID) → `EHEM_ERR_NOT_FOUND`; 406 (out of memory, a failed
  flash write or wipe — the old attributes kept — an unreadable record, or
  a failed cleanup of a leftover copy after the new attributes were
  written) → `EHEM_ERR_DEVICE`; 409 (FLS, busy, not initialised, a
  read-only record, a descr on a pairing record, repository not ready, no
  room for the rewritten record) → `EHEM_ERR_STATE`; 401 / 403 per
  REQ-AUTH-003. Sub != M.
- Audit side effect (documented, not asserted):
  `LOG_TYPE_KEY_ATTRIBUTES_CHANGED`.

**Label required, whole-record rewrite (fw 1.2.2, history):** the 1.2.2
firmware parse required `label` (`!label` → 400) even though a dead
fallback branch suggested label-or-descr, and it rewrote the whole
metadata record on every update, so an omitted `descr` cleared the stored
DESCR (live finding 2026-07-18, device > doc — the doc's "omitted fields
left untouched" note was wrong for 1.2.2). The 1.x binding
`ehem_key_update(ctx, kid, label, descr, descr_len)` mirrored that:
label mandatory, descr optional, keep-descr by read-then-resend.

**Rationale:** M7 milestone item "keymgmt import and update
(LABEL/DESCR)" — the consumer contract's mutable-DESCR use (HEM-SDK-4
DESCR-prefix search implies writable DESCR). The firmware updates
whichever fields are sent and leaves omitted ones untouched.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** DEV-519 made update
field-by-field (OAS 478-483, 4891-4896; api_keymgmt.c:1600-1678): an
absent `label` or `descr` keeps its stored value, `descr: ""` removes the
description, a request with neither field is 400. The baseline run of
2026-11-26 shows it live (finding N2): a label-only update kept the
12-byte descr, and a descr-only body answered 200. Under the 1.x
signature an omitted descr silently changed meaning (the header promised
clearing, 1.3.1 keeps it), a description could not be removed at all (the
SDK never sent `""`), and a descr-only update was impossible. An explicit
operation enum states the intent in C — a NULL / length-0 sentinel for
"remove" is easy to get wrong (study design question 2; user decision
D16). The 404 / 406 split replaces the 1.x remap of 406 to "not found"
(REQ-API-013), and the read-only refusals of 1.3.1 (DEV-506 system DER
records, DEV-519 pairing records) are 409 — a device-state refusal, hence
`EHEM_ERR_STATE`. Scopes are matched exactly on 1.3.x (OAS 248-251;
"prefix match device-side" was 1.2.2). The signature change breaks
encedo-hem-tool's `keys update` (its REQ-TOOL-011 re-sends the descr,
which is no longer needed); the 2.0 migration notes list it (REQ-API-012).

**Acceptance criteria:**
- [ ] Rev 3, unit (fake transport): byte-exact bodies — label only →
      `{"kid":…,"label":…}`; label + SET → `{"kid":…,"label":…,"descr":"AQID"}`;
      SET only → `{"kid":…,"descr":"AQID"}`; REMOVE only →
      `{"kid":…,"descr":""}`; label + REMOVE → `{"kid":…,"label":…,"descr":""}`;
      empty 200 → `EHEM_OK`; scope `keymgmt:upd` declared.
- [ ] Rev 3, unit: every pre-validation case above → `EHEM_ERR_ARG` with
      zero transport calls (label NULL + KEEP, a 65-byte label, SET with a
      NULL / empty / 129-byte / `EXTAID…` descr, REMOVE with a descr, an
      out-of-range `descr_op`, a bad kid); a 64-byte label and a 128-byte
      SET reach the device.
- [ ] Rev 3, unit: 400 → `EHEM_ERR_ARG`, 404 → `EHEM_ERR_NOT_FOUND`, 406 →
      `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE`, 403 →
      `EHEM_ERR_SCOPE_DENIED`, each with `http_status` set.
- [ ] Rev 3, live on the virtual HEM (`EHEMTEST` key, cleanup per
      REQ-TEST-003): create with a descr → a label-only update keeps the
      descr (get and list); a SET-only update keeps the label and replaces
      the descr (a search by the new descr prefix finds the key); REMOVE
      clears the descr (get returns none); `updated` changes and `created`
      stays; an unknown well-formed KID → `EHEM_ERR_NOT_FOUND` with
      http_status 404.
- [ ] Rev 3, live: on the simulated authenticator's pairing record
      (REQ-TEST-006, label `EHEMTEST-extsim…`) a rename to another
      `EHEMTEST` label → `EHEM_OK`, and a SET or REMOVE of its descr →
      `EHEM_ERR_STATE` with http_status 409; the record is deleted by the
      pairing test's cleanup. The `GENERIC_DER` 409 stays unit-only — no
      test touches the module's TLS records (REQ-TEST-003).
- [ ] Rev 3: the public header documents the three operations, the 409
      causes and the record move to the end of the list; docs/API-GUIDE.md
      "Migrating from 1.x" names the signature change.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): body carries exactly `{kid, label}` +
      `descr` only when given (base64, asserted bytes); empty-200 →
      `EHEM_OK`; 406→NOT_FOUND / 400→DEVICE / 403→SCOPE_DENIED mapping;
      `EHEM_ERR_ARG` pre-validation with zero transport calls.
- [x] Live (EHEMTEST key, 2026-07-18): create → update label+descr →
      list shows both, search by the new DESCR prefix finds it; a
      label-only update then CLEARS the descr (whole-record rewrite —
      pinned in test_update_import_live); delete clean.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18):** unknown-but-well-formed
      KID → HTTP 406 → `EHEM_ERR_NOT_FOUND` (doc confirmed).
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-18):** descr-only body (no
      label, internal request path) → HTTP 400 — the label-required
      firmware rule the SDK mirrors is confirmed.
