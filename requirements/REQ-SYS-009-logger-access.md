---
id: REQ-SYS-009
title: Bindings for /api/logger — audit-log signing key, file list, file download
status: needs-reverify
priority: must
revision: 3   # 2026-11-26 (M14): MEANING CHANGE — `nonce_signed` is Ed25519 over the label "encedo-logger-key:v1:" followed by the nonce (was the raw nonce; checked by ehem_logger_key_verify, REQ-SYS-021) and ehem_logger_key_info carries `nonce[EHEM_LOGGER_NONCE_MAX]` + `nonce_len`; ehem_logger_list gains `limit` (0 = device default) and ehem_logger_page gains `offset`, `listed`, `oldest` / `newest` / `current`; `total` counts downloadable files only; the file id is exactly 8 hex digits (EHEM_ERR_ARG without I/O); the open session file is 409 → EHEM_ERR_STATE (was 406); the audit-log format v2 replaces the 1.x pipe / HMAC-chain description (decision D17); the statement's get signature is written as the header has it (editorial); the fw 1.2.2 criteria move to History; verified → needs-reverify until STEP-M14-180 is done
source: ARCHITECTURE.md §11 (M7: logger group); encedo-hem-api-doc logger/key.md, logger/list.md, logger/get.md, logger/delete.md (DELETE not dispatched), discrepancies/DISCREPANCIES-HEM-TEST.md §"log chain verification"; encedo_firmware api_logger.c (fw v1.2.2 — api_get_logger_key outside the USB_MSC_AVAILABLE guard, list/get inside it); approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D17 (nonce_signed over "encedo-logger-key:v1:" ‖ nonce — EHEM_LOGGER_KEY_PROOF_LABEL; ehem_logger_key_info nonce becomes nonce[EHEM_LOGGER_NONCE_MAX=64] + nonce_len; ehem_logger_list(ctx, offset, limit /*0 = device default*/, out); ehem_logger_page gains offset, listed, oldest / newest / current; logger file id exactly 8 hex; open file 409 → STATE), D8 (logger file id exactly 8 hex pre-validated) and D2 (device status mapping, REQ-API-013) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3 ("`logger/key` `nonce_signed` over a labelled nonce; audit log format v2") and phase 4 ("the `logger/list` limit"); OAS 1.3.1 401-402 (new routes `logger/key/<nonce>`, `list/<offset>/<limit>`), 442-443 (audit log v2, list limit and statistics), 512-523 (DEV-519: the labelled proof; audit-log record changes), 7988-8046 (`GET /api/logger/key`: the device log key certifies the per-file keys, the device nonce is replayable 7994-7998, signed message 8000-8003, builds / EPA MQTT 8005-8009, access 8012-8014, key derivation 8015-8017), 8087-8148 (`GET /api/logger/list`: one file per power-up, 8-hex ids, `total` without `log.tmp` and the open file, `current` 8093-8103, auto-deletion and DELETE not routed 8105-8108, PPA only 8110, access 8113-8115, example 8130-8136, 404 / 409 8140-8141), 8150-8187 (`list/{offset}`: 400 on a bad offset), 8189-8227 (`list/{offset}/{limit}`: 0 → 400, > 128 capped), 8229-8336 (`GET /api/logger/{file}`: format v2 8239-8261, events 8263-8291, access 8297-8298, connection closed after the body 8302-8303, example 8321-8324, 400 not 8 hex 8325, 404 8328, 409 open file 8329), 9064-9085 (`LoggerOffset` / `LoggerLimit` ≤ 999999999, `LoggerFileId` exactly 8 hex digits), 12779-12807 (`LoggerKeyReply`), 12809-12844 (`LoggerListReply`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_logger.c:93 (`api_get_logger_file`: list paging DEV-483, the 400 for a bad offset, the 404), :333 (`LOGGER_KEY_PROOF_LABEL`), :335 (`api_get_logger_key`: 409 not initialised → 409 busy → 401 → 403 exact `logger:get`), :410 and Firmware/src/api_system.c:1282 (both export `Session.EIDkeySign` — the logger key is config `eid_sign`), Firmware/src/api_logger.c:441-443 (signs label ‖ nonce) at tag 1.3.1; the M14 system study 2026-11-26 (items logger-key-label, logger-key-challenge, logger-list-stats, logger-list-limit, logger-file-v2; design questions 9-12; SDK src/proto_logger.c:52-90, :101-165, :184-231, include/ehem/logger.h) and the cross-cutting study (item logger-storage-409); baseline run 2026-11-26 on the virtual HEM, finding N1 (the captured `logger/key` triple verifies over "encedo-logger-key:v1:" ‖ nonce and not over the raw nonce; test_logger_live.c:51 fails; logger list total 1, the file starts "# Encedo nGINE FW v1.3.2-sim")
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#2-context--constraints", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/logger — audit-log signing key, file list, file download

The SDK SHALL provide the logger read family: `ehem_logger_key(ctx,
&out)` over `GET /api/logger/key`, `ehem_logger_list(ctx, offset, limit,
&out)` over `GET /api/logger/list/{offset}[/{limit}]`, and
`ehem_logger_get(ctx, id, &data, &len)` over `GET /api/logger/{id}`
returning the raw log file body.

- **key** (PPA **and** EPA): `{key, nonce, nonce_signed}` base64-decoded
  into the caller-owned `ehem_logger_key_info` — `uint8_t
  key[EHEM_LOGGER_KEY_SIZE]` (Ed25519 public key, 32 B), `uint8_t
  nonce[EHEM_LOGGER_NONCE_MAX]` with `size_t nonce_len` (rev 3; the
  plain route's device nonce is `EHEM_LOGGER_NONCE_SIZE` = 32 bytes, a
  caller challenge of REQ-SYS-020 up to `EHEM_LOGGER_NONCE_MAX` = 64), and
  `uint8_t nonce_signed[EHEM_LOGGER_SIG_SIZE]` (64 B); a key that is not
  32 bytes, a nonce that is not 32 bytes or a signature that is not 64
  bytes → `EHEM_ERR_PROTOCOL`. `nonce_signed` is the Ed25519 signature by
  `key` over the 21-byte ASCII label `encedo-logger-key:v1:`
  (`EHEM_LOGGER_KEY_PROOF_LABEL`) followed by the nonce bytes (1.3.1,
  DEV-519; OAS 8000-8003) — checked by `ehem_logger_key_verify`
  (REQ-SYS-021). `key` is the device log key: derived from the device key
  (HKDF-SHA256, label `EncedoLogSignKey`), it certifies the per-file
  signing keys in the log headers, and it is the same key
  `ehem_config_info.eid_sign` reports (api_logger.c:410,
  api_system.c:1282); distinct from auth's X25519 `eid`. The device nonce
  is chosen by the device and therefore replayable (OAS 7994-7998); a
  proof of possession uses the challenge form (REQ-SYS-020).
- **list** (PPA only): `limit` 0 → `/api/logger/list/<offset>` (device
  default 128 ids); `limit` 1..999999999 →
  `/api/logger/list/<offset>/<limit>` (the device caps it at 128); an
  `offset` or `limit` above 999999999 → `EHEM_ERR_ARG` with no network
  I/O. The reply `{offset, total, listed, id[], oldest?, newest?,
  current?}` (OAS 12809-12844) fills `ehem_logger_page`: `total`, `count`
  and `ids` as in 1.x (`total` and `id` required), plus `int64_t offset`
  and `int64_t listed` (−1 when absent) and `char *oldest, *newest,
  *current` (8-hex ids, NULL when absent). `total` counts the
  downloadable `<8 hex>.log` files only — `log.tmp` and the file of the
  current session (open for writing; its id is `current`) are never listed
  (OAS 8093-8103). An offset past the end is an empty page; the caller
  advances `offset` by `count` until it reaches `total`. Device 400 (a
  bad offset or limit — the pre-check prevents it) → `EHEM_ERR_ARG`; 404
  (allocation failure while listing, or an EPA build) →
  `EHEM_ERR_NOT_FOUND`; 409 (not initialised / busy) → `EHEM_ERR_STATE`.
- **get** (PPA only): `id` is exactly 8 hex digits (either case) —
  anything else → `EHEM_ERR_ARG` with no network I/O (1.x accepted 1..31
  hex digits; the device answers 400, OAS 8325). The raw `text/plain`
  body (Content-Length known, device streams in 1 KiB chunks, connection
  closed after it) is returned as caller-owned bytes via the raw request
  path — NOT parsed as JSON. 404 (not found, open failure, EPA) →
  `EHEM_ERR_NOT_FOUND`; 409 → `EHEM_ERR_STATE` — the file of the current
  session is open for writing (DEV-438, was 406 FR_LOCKED; detail "log
  file in use by the current session") or the device is not initialised /
  busy. A short read vs the declared length (device I/O error
  mid-stream) maps to a failed request as before.
- **Format v2** (DEV-500; documented in `include/ehem/logger.h`, not
  parsed): a `# <firmware name>` line, then one
  `<seq>|<ts>|<type>|<result>|<subject>|<data>|<sig>` line per event,
  CRLF-terminated; `sig` is an Ed25519 signature by the **per-file** key
  over the line up to and including the last `|`; a header line (type 0,
  subject `v2`) carries the per-file public key and the device log key's
  signature over it; the per-file key is renewed at every power-up and UTC
  day change (`LOGGER_KEY_ROTATE` then a new header) (OAS 8239-8261). The
  1.x "HMAC chain link" description is gone. An offline verifier is not
  in 2.0.0 (BACKLOG.md, decision D3).
- Scope `logger:get` for all three — matched exactly on 1.3.x (any role,
  no FLS check, TLS not required); `logger:del` /
  `DELETE /api/logger/{id}` is NOT bound — the route is still not
  dispatched on 1.3.1 (404, OAS 8107-8108; was commented out in fw
  v1.2.2); recorded here; parked in milestone MFW (firmware-pending) —
  re-swept on firmware upgrades.
- On an EPA device list/get are unrouted (404): the binding maps it as
  NOT_FOUND and the integration tests skip with a note. (EPA publishes
  its log lines over MQTT instead, OAS 8005-8009.)

**Rationale:** M7 milestone "logger group". The signed-nonce triple lets
a consumer verify the device holds the log-signing key and audit the
chain offline (tester lib.php implements full chain verification —
future consumer work, not SDK scope; the SDK delivers the material).

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.1 signs the key
proof over a labelled message so that it cannot be confused with the log
header certificate, where the same key signs a raw 32-byte per-file key
(DEV-519 H6; api_logger.c:333, 441-443; OAS 512-513). A caller following
the 1.x header ("signature over the raw nonce bytes") now always fails —
the baseline run's test_logger_live did (finding N1) — so the label is a
public macro and the check a library call (REQ-SYS-021). The struct
widens to hold the 32..64-byte caller challenge of the new
`logger/key/{nonce}` route (REQ-SYS-020). The listing gained a `limit`
segment and statistics (DEV-483; OAS 401-402, 8189-8227, 12809-12844) and
now counts only downloadable files; the user chose to change the
signature in 2.0.0 rather than add a second function (D17, the study's
design question 11). The device answers 400 for a file id that is not 8
hex digits and 409 for the open session file (OAS 8325, 8329), so both
are checked or mapped here (D8, D2). The audit log itself moved to format
v2 with per-line signatures (DEV-500), which the header now describes.

**Acceptance criteria:**
- [ ] Rev 3 (unit, tests/unit/test_logger_storage.c): the key triple
      decodes with `nonce_len` 32 and the 32 / 32 / 64 length enforcement
      (`EHEM_ERR_PROTOCOL` on deviation); `EHEM_LOGGER_KEY_PROOF_LABEL`,
      `EHEM_LOGGER_NONCE_MAX` and the `nonce_len` member exist in the
      public header.
- [ ] Rev 3 (unit): `ehem_logger_list(ctx, 0, 0, …)` requests
      `/api/logger/list/0`, `(5, 10)` requests `/api/logger/list/5/10`;
      the OAS example (OAS 8130-8136) parses into `offset` 0, `total` 3,
      `listed` 3, `oldest` / `newest` / `current` and three ids; a reply
      without the optional members → −1 / NULL; an empty `id` page is OK;
      offset or limit 1000000000 → `EHEM_ERR_ARG` with zero transport
      calls.
- [ ] Rev 3 (unit): `ehem_logger_get` with "62324f10" and "62324F10"
      requests `/api/logger/<id>` and returns the OAS v2 sample (OAS
      8321-8324) verbatim with its length; ids of 7 and 9 hex digits, a
      non-hex character and NULL → `EHEM_ERR_ARG` with zero transport calls.
- [ ] Rev 3 (unit): get 409 → `EHEM_ERR_STATE` with the "in use" detail;
      list 409 → `EHEM_ERR_STATE`; list / get 404 → `EHEM_ERR_NOT_FOUND`;
      key 409 / 403 → `EHEM_ERR_STATE` / `EHEM_ERR_SCOPE_DENIED`.
- [ ] Rev 3: `include/ehem/logger.h` is rewritten for 1.3.x — the labelled
      proof, the device log key = `eid_sign`, the replayable device nonce,
      the `limit` argument and page members, `total` semantics, the 8-hex
      id, the 409, format v2 without the HMAC chain, exact `logger:get`;
      docs/API-GUIDE.md lists the changes in "Migrating from 1.x".
- [ ] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_logger_live.c — `ehem_logger_key` then
      `ehem_logger_key_verify` → `EHEM_OK` (the test's own raw-nonce check
      is replaced); `ehem_logger_list(ctx, 0, 1, …)` → `count` ≤ 1 and
      `listed`, `total`, `current` printed; on a PPA-like module the first
      listed id downloads to a non-empty body whose first line starts with
      "# Encedo nGINE FW"; an EPA-like module skips list / get with the
      404 noted; differences (for example the format of a file written by
      an older simulator build) are logged in docs/FW-1.3.1-DIFFERENCES.md.
- [ ] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade; the downloaded file's
      second line is a v2 header (type 0, subject `v2`).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport): key triple base64-decoded with length
      enforcement (32/32/64) and PROTOCOL on deviation; list page
      parsed (total + ids, empty page OK); get returns raw bytes
      verbatim (binary-safe, not JSON-parsed) with length; error
      mapping per endpoint.
- [x] Live: `ehem_logger_key` → nonce_signed verifies over nonce with
      the crypto shim's `ehem_ed25519_verify` against `key` (test-only
      shim use, static-lib link like test_auth_live).
- [x] Live (PPA path): list page 0 → total ≥ 1 (the suite's own audit
      events exist), fetch the first id → non-empty text body whose
      first line looks like a log record; on an EPA device both skip
      with the 404 recorded.
- [x] OPEN (live probe): dev-device PPA/EPA determination (list/get
      routed or 404) + observed page size and id format recorded here.
- [x] Record of the 1.x text replaced at rev 3: key "nonce (32 B)" fixed
      buffer and "This is `Session.EIDkeySign` — the key that signs every
      audit record"; list "`{total, id[]}` — one page … (page size is
      firmware-internal …). Invalid offset → 406 → `EHEM_ERR_DEVICE`";
      get "406 (FR_LOCKED — file busy) → `EHEM_ERR_DEVICE` with detail";
      scope "`logger:get` (prefix)"; the observed fw 1.2.2 file format
      "seq|ts|type|result|…|signature|chain" with an HMAC chain link.
