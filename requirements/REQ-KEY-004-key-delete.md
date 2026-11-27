---
id: REQ-KEY-004
title: Binding for /api/keymgmt/delete — remove a key by KID
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-030 done): needs-reverify → verified — the rev-3 unit (404 / 406 / 409 / 403 / 401 delete cases) and live (second delete → NOT_FOUND, http 404 on the virtual HEM) criteria ticked (04a84be). Rev 3: 2026-11-26 (M14): meaning change (small) — a KID the device does not hold is 404 → EHEM_ERR_NOT_FOUND, a device 406 is a storage failure → EHEM_ERR_DEVICE (map_406_not_found removed), 409 → EHEM_ERR_STATE (REQ-API-013); record — 1.3.1 deletes records of any type (no read-only protection) and keeps the first 16 B until a reclaim, the space is reused only after defrag/start; the live criterion is re-proved on the virtual HEM; verified → needs-reverify until STEP-M14-030. Rev 2 = 2026-10-28 (M13 decomposition): annotation only — hem-tool and the REQ-TOOL ids it cites live in encedo-hem-tool since the split (user decision 2026-10-27); no meaning change, status kept.
source: ARCHITECTURE.md §6, §11 (M3); encedo-hem-api-doc keymgmt/delete.md; HEM-SDK-6 (delete by KID); approved 2026-07-16; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D2 (404 → EHEM_ERR_NOT_FOUND, 406 → EHEM_ERR_DEVICE, 409 → EHEM_ERR_STATE; map_406_not_found removed) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 2 ("not found 404 … 406 = storage or operation failure"); OAS 1.3.1 4650-4728 (delete: any record type, every copy wiped, first 16 B kept until the reclaim, space reused after defrag/start, access, check order, audit, 404 / 406 / 409) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:268-274 (404 / 409 / 406) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (items status-404-not-found-406-storage, delete-semantics; SDK src/proto_keymgmt.c:504-542, :365-381, include/ehem/keymgmt.h:152-161); baseline run 2026-11-26 on the virtual HEM (delete of an unknown KID answered 404)
depends_on: ["REQ-KEY-001", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/keymgmt/delete — remove a key by KID

The SDK SHALL provide `ehem_key_delete(ctx, kid)` over
`DELETE /api/keymgmt/delete/{kid}` (exact scope `keymgmt:del`): `kid`
pre-validated client-side (exactly 32 hex chars, else `EHEM_ERR_ARG`
with no network I/O); success is HTTP 200 with an **empty body**, which
the binding treats as `EHEM_OK` — same empty-2xx handling the reboot
binding established over the shared request path; a device 404 (no
record with this KID) maps to `EHEM_ERR_NOT_FOUND`, a device 406 (a
storage failure) to `EHEM_ERR_DEVICE` and a device 409 to
`EHEM_ERR_STATE`.

- **What the device deletes** (OAS 4656-4668): a record of any type — user
  keys, imported public keys, the TLS private key and certificate, the EPA
  attestation key, and the `EXTAID` record of a paired authenticator app
  (which unpairs it); there is no read-only protection here. Every copy
  with the KID is wiped (also one left by an interrupted update). The
  record is overwritten from byte 16 on; its first 16 B stay until the
  next reclaim, and the space is not reused until
  `/api/system/defrag/start` (REQ-SYS-017).
- **Status codes** (REQ-API-013): 404 → `EHEM_ERR_NOT_FOUND`; 406 (out of
  memory, a failed flash wipe, a CRC failure, a corrupted walk; on a
  storage full to its last chunk also for a KID that does not exist; a
  failure while removing a second copy after the first is already wiped) →
  `EHEM_ERR_DEVICE`; 409 (FLS, not initialised, busy, repository not
  ready) → `EHEM_ERR_STATE`; 401 / 403 per REQ-AUTH-003.

Deletion is immediate and irreversible at the API level (the doc
documents no confirmation step; key material is zeroed in flash). The
SDK stays policy-free by design: every confirmation and protected-key
safeguard lives in hem-tool (encedo-hem-tool, its REQ-TOOL-005/006),
because ARCHITECTURE §8
defines protection as a client-side convention over labels.

**Rationale:** key removal is half of the goal.txt tool milestone and of
HEM-SDK-6 (pkcs11 `hem_destroy_object`). The `EHEMTEST` integration
policy (REQ-TEST-003) also needs it for cleanup.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.1 answers 404 for
a KID it does not hold (api_keymgmt.c:271 "DEV-438: 404 key not found";
OAS 4707-4710) and keeps 406 for storage failures (OAS 4711-4719); under
the 1.x remap (`map_406_not_found`) a failed flash wipe would have read as
"key not found", so the remap is removed and the shared table decides
(user decision D2, REQ-API-013). On a storage that is full to its last
chunk, or whose walk stops at a corrupted record length, a missing KID
answers 406 — the SDK reports `EHEM_ERR_DEVICE` there; it cannot tell
that case from a real failure (study item status-404-not-found-406-storage).
"Key material is zeroed in flash" still holds from byte 16 on (OAS
4665-4667, DEV-523). Because deleted space returns only through
defrag/start, a long-lived test module fills up over many runs (the
baseline counted 316 deleted records); that is a test-infrastructure
concern of ARCHITECTURE §11 M14 phase 6, not of this binding.

**Acceptance criteria:**
- [x] Sends method DELETE with the kid in the path and no body; empty-200
      → `EHEM_OK` (fake-transport unit tests). — test_delete_empty_200_ok
      (asserts DELETE + path + NULL body), test_delete_200_with_body_ok.
      2026-11-27 (STEP-M14-195, the empty-2xx variant): test_keymgmt
      `test_delete_success_is_route_2xx` — the route's empty 200 and an
      empty 204 → `EHEM_OK`, http_status 0, the DELETE sent as request 2; a
      token-less login 200 (the token POST's `{"ok":1}`) → the login's
      `EHEM_ERR_PROTOCOL` / 200, 2 requests, both `/api/auth/token`, no
      DELETE; an empty challenge 200 → the same, 1 request (the 1.x
      sources fail it).
- [x] Declares scope `keymgmt:del` (unit test). — test_delete_empty_200_ok
      decodes the token eJWT and asserts `"scope":"keymgmt:del"`.
- [x] Rev 3, unit (fake transport): malformed kid (short / 33 chars /
      non-hex / NULL) → `EHEM_ERR_ARG` with zero transport calls; 404 →
      `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE`, 409 →
      `EHEM_ERR_STATE`, 403 → `EHEM_ERR_SCOPE_DENIED`, each with
      `http_status` set; 401 per REQ-AUTH-003. — 2026-11-27
      (STEP-M14-030): test_keymgmt `test_delete_malformed_kid` (0
      requests), `test_delete_404_406_409` (rc, http_status and the
      message class of each; no retry), `test_delete_403_scope`
      (http_status 403, "declared scope 'keymgmt:del'"),
      `test_delete_401_after_retry` (one re-login, one DELETE retry on a
      fresh connection, then AUTH_FAILED / 401); `grep -n
      map_406_not_found src/` finds nothing.
- [x] Rev 3, live on the virtual HEM: a created `EHEMTEST` key is deleted;
      a follow-up get/list confirms it is gone; deleting the same kid again
      returns `EHEM_ERR_NOT_FOUND` with http_status 404 (integration test —
      tests/integration/test_keymgmt_mutate_live.c). — 2026-11-27
      (STEP-M14-030): `test_keymgmt_mutate_live` green on `v1.3.1-sim`, alone
      and in `EHEM_TEST_REPEAT=1 ./dev test it --virtual` ("second delete:
      rc=EHEM_ERR_NOT_FOUND http=404"; a get of the deleted kid →
      EHEM_ERR_NOT_FOUND / 404; the listing no longer holds it).
      2026-11-27 (STEP-M14-195): green again alone on `v1.3.1-sim` with
      delete read through the empty-2xx variant (4/4; the same three
      outcomes); a read-only list afterwards held no `EHEMTEST` key.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Malformed kid → `EHEM_ERR_ARG` without any transport call; 406 →
      `EHEM_ERR_NOT_FOUND`; 401/403 map per REQ-AUTH-003 (unit tests). —
      test_delete_malformed_kid (short/33-char/non-hex/NULL, 0 requests),
      test_delete_406_not_found, test_delete_403_scope.
- [x] Live: a created `EHEMTEST` key is deleted; a follow-up
      get/list confirms it is gone; deleting the same kid again returns
      `EHEM_ERR_NOT_FOUND` (integration test). — tests/integration/test_keymgmt_mutate_live.c.
