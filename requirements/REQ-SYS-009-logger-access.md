---
id: REQ-SYS-009
title: Bindings for /api/logger — audit-log signing key, file list, file download
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-180 done): needs-reverify → implemented — every criterion but the physical one ticked (413dd6b: the labelled proof, nonce[64] + nonce_len with the 32 / 32 / 64 size checks, ehem_logger_list limit and page statistics, 8-hex ids, the open-file 409 → STATE; test_logger_live on the virtual HEM, both backends); the physical criterion is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE — `nonce_signed` is Ed25519 over the label "encedo-logger-key:v1:" followed by the nonce (was the raw nonce; checked by ehem_logger_key_verify, REQ-SYS-021) and ehem_logger_key_info carries `nonce[EHEM_LOGGER_NONCE_MAX]` + `nonce_len`; ehem_logger_list gains `limit` (0 = device default) and ehem_logger_page gains `offset`, `listed`, `oldest` / `newest` / `current`; `total` counts downloadable files only; the file id is exactly 8 hex digits (EHEM_ERR_ARG without I/O); the open session file is 409 → EHEM_ERR_STATE (was 406); the audit-log format v2 replaces the 1.x pipe / HMAC-chain description (decision D17); the statement's get signature is written as the header has it (editorial); the fw 1.2.2 criteria move to History; verified → needs-reverify until STEP-M14-180 is done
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
- [x] Rev 3 (unit, tests/unit/test_logger_storage.c): the key triple
      decodes with `nonce_len` 32 and the 32 / 32 / 64 length enforcement
      (`EHEM_ERR_PROTOCOL` on deviation); `EHEM_LOGGER_KEY_PROOF_LABEL`,
      `EHEM_LOGGER_NONCE_MAX` and the `nonce_len` member exist in the
      public header. — 2026-11-27 (STEP-M14-180): `test_logger_key_ok` —
      key / nonce / signature bytes decoded, `nonce_len` 32,
      `sizeof nonce` == `EHEM_LOGGER_NONCE_MAX` == 64, request
      `/api/logger/key` with scope `logger:get`; `test_logger_key_bad_size`
      — a 3-byte key, a 64-, a 33- and a 16-byte nonce, no nonce, a 32-
      and a 63-byte `nonce_signed` → PROTOCOL / 200 "…32/32/64 bytes",
      `*out` NULL (set before the call), one request each (the size gap
      found in review, 2026-11-27: mutations that accept a 1..64-, a
      32..64- or a 16..32-byte nonce or a 32..64-byte signature are
      killed, scratchpad step-m14-180/mut/mut2.log); `test_logger_key_then_verify`
      — a 1.3.1 reply (RFC 8032 TEST 1 key, the OAS example nonce, the
      labelled proof) decodes and verifies; the label macro's 21 bytes in
      `test_logger_key_verify_label`.
- [x] Rev 3 (unit): `ehem_logger_list(ctx, 0, 0, …)` requests
      `/api/logger/list/0`, `(5, 10)` requests `/api/logger/list/5/10`;
      the OAS example (OAS 8130-8136) parses into `offset` 0, `total` 3,
      `listed` 3, `oldest` / `newest` / `current` and three ids; a reply
      without the optional members → −1 / NULL; an empty `id` page is OK;
      offset or limit 1000000000 → `EHEM_ERR_ARG` with zero transport
      calls. — 2026-11-27 (STEP-M14-180): `test_logger_list_page_and_empty`
      — the OAS example through `(0, 0)` → `/api/logger/list/0`, offset 0,
      total 3, listed 3, the three ids, oldest `62310b2b`, newest
      `62324f10`, current `6232a1d0`; `(5, 10)` → `/api/logger/list/5/10`
      on a reply without offset / listed / oldest / newest / current → −1,
      −1, NULL × 3; `(20, 200)` → `/api/logger/list/20/200` (sent as
      given), the empty page total 0, listed 0, ids NULL, current kept;
      `(999999999, 999999999)` sent; offset or limit 1000000000 → ARG,
      http_status 0, nothing sent (6 requests in all);
      `test_logger_list_bad_file_ids` — an `oldest` of 7 digits, a non-hex
      `newest`, a 9-digit and a numeric `current` → PROTOCOL / 200 naming
      the member, no page; test_arg_refusal `test_logger_refusals` (the
      guards replace a stale device 500).
- [x] Rev 3 (unit): `ehem_logger_get` with "62324f10" and "62324F10"
      requests `/api/logger/<id>` and returns the OAS v2 sample (OAS
      8321-8324) verbatim with its length; ids of 7 and 9 hex digits, a
      non-hex character and NULL → `EHEM_ERR_ARG` with zero transport calls.
      — 2026-11-27 (STEP-M14-180): `test_logger_get_raw_and_guards` — both
      ids sent as given, the CRLF v2 sample returned byte for byte with
      its length; `62324f1`, `62324f100`, `62324g10`, `62324f1 `, `list`,
      `../cfg`, `""` → ARG "logger/get: id must be exactly 8 hex digits",
      http_status 0, `*data` NULL, `*len` 0; NULL id / data / len → ARG;
      4 requests in all (2 login + 2 downloads).
- [x] Rev 3 (unit): get 409 → `EHEM_ERR_STATE` with the "in use" detail;
      list 409 → `EHEM_ERR_STATE`; list / get 404 → `EHEM_ERR_NOT_FOUND`;
      key 409 / 403 → `EHEM_ERR_STATE` / `EHEM_ERR_SCOPE_DENIED`. —
      2026-11-27 (STEP-M14-180): `test_logger_get_statuses` — the route's
      409 → STATE / 409 "/api/logger/6232a1d0: HTTP 409 (log file in use
      by the current session, or the device is not initialised / busy)",
      404 → NOT_FOUND / 404; a 409 of the login's challenge stays the
      login's STATE without "in use" (1 request); `test_logger_list_404` —
      404 → NOT_FOUND, 409 → STATE, 400 → ARG, each with its status;
      `test_logger_key_statuses` — 403 → SCOPE_DENIED / 403, 409 → STATE /
      409. Mutations on a copy of the tree (scratchpad
      step-m14-180/mut/mut.log): the 1.x id check, a list that ignores
      `limit`, no 999999999 guard, unchecked file ids, the 409 detail
      dropped or applied to the login's 409 — each killed.
- [x] Rev 3: `include/ehem/logger.h` is rewritten for 1.3.x — the labelled
      proof, the device log key = `eid_sign`, the replayable device nonce,
      the `limit` argument and page members, `total` semantics, the 8-hex
      id, the 409, format v2 without the HMAC chain, exact `logger:get`;
      docs/API-GUIDE.md lists the changes in "Migrating from 1.x". —
      2026-11-27 (STEP-M14-180): logger.h — file comment (format v2,
      per-file keys certified by the device log key = `eid_sign`, exact
      `logger:get`, 409 / 403, DELETE still unrouted), the proof label and
      `EHEM_LOGGER_NONCE_MAX`, the struct comment (label ‖ nonce, the
      replayable device nonce, the key derivation), `ehem_logger_list`
      (limit 0 / 1..999999999, the device cap, 400 / 404 / 409), the page
      (`total` = downloadable files, `current` never listed, −1 / NULL),
      `ehem_logger_get` (exactly 8 hex, the v2 line format, no HMAC chain,
      409 → STATE "in use"); the 1.x "signature over the raw nonce
      bytes", "pipe-delimited … chain" and "406" texts are gone. API-GUIDE:
      the `<ehem/logger.h>` section (heading: the key on all builds, list
      / get on PPA) and four "Migrating from 1.x" rows (list signature,
      page members and `total`, key info + proof, get ids / open file /
      format); docs_coverage green.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_logger_live.c — `ehem_logger_key` then
      `ehem_logger_key_verify` → `EHEM_OK` (the test's own raw-nonce check
      is replaced); `ehem_logger_list(ctx, 0, 1, …)` → `count` ≤ 1 and
      `listed`, `total`, `current` printed; on a PPA-like module the first
      listed id downloads to a non-empty body whose first line starts with
      "# Encedo nGINE FW"; an EPA-like module skips list / get with the
      404 noted; differences (for example the format of a file written by
      an older simulator build) are logged in docs/FW-1.3.1-DIFFERENCES.md.
      — 2026-11-27 (STEP-M14-180): `Encedo nGINE FW v1.3.1-sim`, under the
      hem.lock. The final tree (after the review fixes): alone on the
      wolfSSL 5.6.6 build (19:04:09Z) and the OpenSSL 3.0.13 build
      (19:04:17Z), and inside `EHEM_TEST_REPEAT=1 ./dev test it --virtual`
      (wolfSSL, 19:04:48-19:16:25Z). Before the fixes, kept as history:
      alone at 18:02Z and 18:14:35Z (wolfSSL — that library predated the
      last Ed25519 shim edit) and 18:14:42Z (OpenSSL), and inside both
      suites (18:15-18:38Z). 2 / 2 every time —
      the triple 32 / 32 / 64, `nonce_len` 32, `ehem_logger_key_verify` →
      `EHEM_OK`; `ehem_logger_list(ctx, 0, 1, …)` → `count` 1, `offset` 0,
      `listed` 1, `total` 4, `oldest` / `newest` / `current` printed; the
      first id downloads 575 B whose first line is "# Encedo nGINE FW
      v1.3.2-sim" (a file the earlier sim build wrote — already a v2 header
      on line 2); `list(4, 1)` empty; the full limit-0 listing (checked
      from the 18:14Z runs on) holds the 4 ids, never `current`;
      `ehem_logger_get(current)` → `EHEM_ERR_STATE` /
      409 "log file in use by the current session, …". The module is
      PPA-like, so the EPA skip did not apply. Difference-log rows: the
      labelled proof, the list statistics and limit, the open-file 409 and
      the older build's file format (the public API only — the test is
      declared with ehem_add_integration_test now).
- [x] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade; the downloaded file's
      second line is a v2 header (type 0, subject `v2`).
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): physical PPA on fw 1.3.1: test_logger_live passed, 3/3
      cases, on all three builds. list(0,1) returned offset 0, listed 1, total
      2. A 903-byte file was downloaded: first line '# Encedo nGINE FW
      v1.3.1', second line '0|<ts>|0|0|v2|…', i.e. type 0 and subject v2
      (printed, not asserted). The full limit-0 walk found 2 ids with the
      current id not among them. GET of the current file returned
      EHEM_ERR_STATE / 409.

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
