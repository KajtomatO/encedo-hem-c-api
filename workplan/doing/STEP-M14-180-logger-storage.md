---
id: STEP-M14-180
title: "Logger and storage 1.3.1 — the labelled logger-key proof and ehem_logger_key_verify (VERIFY_FAILED on mismatch), nonce[64] + nonce_len, ehem_logger_list with a limit and the page statistics, file id exactly 8 hex, open file 409 → STATE; storage disks 0..1, refusals 403"
milestone: M14
implements: ["REQ-SYS-009", "REQ-SYS-010", "REQ-SYS-021"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the logger and storage bindings follow firmware 1.3.1 (D17): the
logger-key proof is documented as an Ed25519 signature over
`encedo-logger-key:v1:` ‖ nonce and is checked by the new
`ehem_logger_key_verify` (EHEM_OK for a valid proof, EHEM_ERR_VERIFY_FAILED
otherwise, no I/O); `ehem_logger_key_info` holds a nonce of up to 64 bytes with
its length (the challenge form follows in STEP-M14-260);
`ehem_logger_list(ctx, offset, limit, out)` sends the 1.3.1 limit segment and
returns offset / listed / oldest / newest / current; `ehem_logger_get` takes
exactly 8 hex digits and reports the open session file (409) as
EHEM_ERR_STATE; the storage bindings accept disks 0..1 only and document the
1.3.1 refusals (403 → SCOPE_DENIED). Baseline: `test_logger_live` fails at
:51 because the proof is verified over the raw nonce (finding N1).

**Notes:**

*Device facts* —
- `GET /api/logger/key`: `nonce_signed` = Ed25519 by the device log key over
  the 21-byte ASCII label `encedo-logger-key:v1:` followed by the raw nonce
  (was the raw nonce; OAS 512-513, 7988-8046, LoggerKeyReply 12779-12807;
  firmware `api_logger.c:333, 441-443`, DEV-519 H6). The key certifies the
  per-file signing keys in the v2 log headers; it is the same key as config
  `eid_sign` (`api_system.c:1282` vs `api_logger.c:410`). Access: 409 (not
  initialised / busy) → 401 → 403 exact `logger:get`; all builds; TLS not
  required. The device nonce is replayable — the challenge form
  (`/key/{nonce}`, 32..64 B) is STEP-M14-260's.
- `GET /api/logger/list[/{offset}[/{limit}]]`: LoggerListReply {offset,
  total, listed, id[], oldest?, newest?, current?} (OAS 8087-8227,
  12809-12844; example 8130-8136); `total` counts downloadable `<8 hex>.log`
  files only (log.tmp and the open session file excluded); `limit` 1..999999999,
  0 → 400, > 128 capped at 128, extra segments → 400 (OAS 8195-8198, 8216);
  offset decimal ≤ 999999999; 404 = allocation failure or EPA; 409 = not
  initialised / busy (OAS 8216-8220).
- `GET /api/logger/{file}`: exactly 8 hex digits, else 400 (was 404); the
  current session file is open → 409 (was 406 FR_LOCKED); format v2: a
  `# <firmware name>` line, then
  `<seq>|<ts>|<type>|<result>|<subject>|<data>|<sig>`
  CRLF lines, each signed by the per-file key, the header line certified by
  the device log key, no HMAC chain (OAS 8229-8336; example 8322-8324).
- Storage: the disk comes from the token scope `storage:disk<N>[:ro|:rw]`;
  N = 0 or 1, 2 only on DEBUG builds; a scope, disk digit or role-M refusal
  is 403 (was 406); lock works in an FLS state, unlock does not (409); an FLS
  state or a USB reset locks disk 1 again, so an unlock is not lasting; a
  locked disk reports no medium (OAS 7802-7917; firmware
  `api_storage.c:54-131`).
  The 1.2.2 uninitialised-`sub` UB is fixed (`api_storage.c:54`, DEV-463).

*Public API (D17)* — `include/ehem/logger.h`:
- `#define EHEM_LOGGER_KEY_PROOF_LABEL "encedo-logger-key:v1:"`;
  `#define EHEM_LOGGER_NONCE_MAX 64`; `EHEM_LOGGER_NONCE_SIZE` (32) stays as
  the device-nonce size.
- `ehem_logger_key_info { uint8_t key[EHEM_LOGGER_KEY_SIZE]; uint8_t
  nonce[EHEM_LOGGER_NONCE_MAX]; size_t nonce_len; uint8_t
  nonce_signed[EHEM_LOGGER_SIG_SIZE]; }` — `ehem_logger_key` sets nonce_len 32.
- `EHEM_API ehem_rc ehem_logger_key_verify(ehem_ctx *ctx, const
  ehem_logger_key_info *info);` — message = label ‖ nonce[0..nonce_len),
  checked with the shim's `ehem_ed25519_verify` (`src/crypto_shim.h:189`)
  against `info->key`; valid → EHEM_OK; invalid → EHEM_ERR_VERIFY_FAILED,
  http_status 0, detail "logger key proof does not verify"; NULL ctx / info
  or nonce_len 0 or above 64 → ARG (a short nonce_len is checked, not
  refused: it fails as VERIFY_FAILED); a backend error → the shim's rc
  (never OK, never VERIFY_FAILED). No network I/O. The doc says what it
  proves: the party that signed
  holds the private half of `key` — not that `key` belongs to a genuine
  device (that is attestation, STEP-M14-260).
- `EHEM_API ehem_rc ehem_logger_list(ehem_ctx *ctx, size_t offset, size_t
  limit, ehem_logger_page **out);` — limit 0 → `/api/logger/list/<offset>`
  (device default, up to 128), otherwise `/api/logger/list/<offset>/<limit>`
  (values over 128 are sent; the device caps them); offset or limit over
  999999999 → ARG, no I/O.
- `ehem_logger_page` (library-allocated) keeps `total`, `count`, `ids` and
  gains `int64_t offset; int64_t listed; char *oldest; char *newest; char
  *current;` (REQ-SYS-009): `offset` / `listed` are the wire values, −1 when
  absent; `oldest` / `newest` / `current` are NUL-terminated 8-hex ids, NULL
  when absent, released by `ehem_logger_page_free`; `id` and `total` stay
  the required fields.

*Code* — `src/proto_logger.c`: `ehem_logger_key` (:52-90) fills nonce_len;
`ehem_logger_key_verify` (new; links the shim like the other client-side
checks); `ehem_logger_list` (:101-165) builds the path above and parses the new
fields (the oldest / newest / current strings must be 8 hex, else PROTOCOL);
`ehem_logger_get` (:184-231): the hex-only 1..31 check (:200-213) becomes
exactly 8 hex digits → ARG; statuses through the device table (409 → STATE,
404 → NOT_FOUND). `src/proto_storage.c` `ehem_storage_unlock` / `_lock`
(:47-79): disk outside 0..1 → ARG; the header comment (:10-14) about the
uninitialised `sub` goes. `implements: REQ-SYS-009` (logger bindings),
`REQ-SYS-021` (`ehem_logger_key_verify`), `REQ-SYS-010` (storage).

*Headers* — logger.h: the file comment (:5-15 "every record carries an
Ed25519 signature …", the fw v1.2.2 DELETE note), the proof (:36-47), the
listing (:60-83 — total =
downloadable files, the current file never listed, its id in `current`, bad
offset 400 → ARG), the file (:85-105 — format v2, per-file keys, header
certification, no HMAC chain; 409 → STATE for the open file; an offline v2
verifier is BACKLOG item 13). storage.h (:31-50): disks 0..1 (2 = DEBUG
builds, refused client-side), 403 → SCOPE_DENIED for disk / mode / role
refusals (no more 406), 409 → STATE, lock allowed in FLS, unlock refused in
FLS and not lasting, locked disk shows no medium (READ(10) fix).

*Unit tests* — `tests/unit/test_logger_storage.c` (`verifies: REQ-SYS-009,
REQ-SYS-010, REQ-SYS-021`):
- `test_logger_key_ok` (:126-): nonce_len 32; the label macro and
  `EHEM_LOGGER_NONCE_MAX` / `nonce_len` exist; 409 → STATE and 403 →
  SCOPE_DENIED for the key call.
- New `test_logger_key_verify_label` (REQ-SYS-021 criteria): fixed fixtures
  made offline with the RFC 8032 test-1 key (Ed25519 is deterministic; the
  recipe — e.g. `openssl pkeyutl -sign -rawin` on that key — in the test
  source as for the shim's probe vectors): label ‖ a 32-byte nonce and label
  ‖ a 64-byte challenge → OK; the same key's signature over the raw nonce →
  VERIFY_FAILED with the detail; one flipped bit in `key`, in `nonce` or in
  `nonce_signed` → VERIFY_FAILED; nonce_len 31 with a proof over 32 bytes →
  VERIFY_FAILED; NULL ctx, NULL info, nonce_len 0 and 65 → ARG;
  `EHEM_LOGGER_KEY_PROOF_LABEL` is exactly the 21 bytes; zero transport
  calls throughout.
- `test_logger_list_page_and_empty` (:181-215): the OAS example (OAS
  8130-8136) with offset / listed / oldest / newest / current; a reply
  without the optional members → −1 / NULL; an empty listing (total 0,
  listed 0, id [], current present); paths: limit 0 → `/api/logger/list/0`,
  offset 5 limit 10 → `/api/logger/list/5/10`, limit 200 sent; offset or
  limit 1000000000 → ARG with zero requests; a malformed `oldest` →
  PROTOCOL; 409 → STATE; 404 → NOT_FOUND (`test_logger_list_404`, :218-).
- `test_logger_get_raw_and_guards` (:241-274): "62324f10" and "62324F10"
  request `/api/logger/<id>` and return the v2 sample (OAS 8321-8324)
  verbatim; ids of 7 and 9 hex digits, a non-hex id and NULL → ARG with zero
  requests; 409 → STATE with the "in use" detail; 404 → NOT_FOUND.
- `test_storage_errors_and_guards` (:319-348): disk 2, 3 and −1 → ARG with
  zero requests (unlock and lock); 403 → SCOPE_DENIED; 409 → STATE; 404 →
  NOT_FOUND; the 406 case removed.
  `test_storage_scope_composition` (:281-) keeps disks 0 and 1.

*Live tests (virtual HEM)* — `tests/integration/test_logger_live.c`
(`verifies: REQ-SYS-009, REQ-SYS-021`): `test_logger_key_signature` (:29-) →
`ehem_logger_key_verify` OK; a copy with one nonce bit flipped →
VERIFY_FAILED (the shim call over the raw nonce goes);
`test_logger_list_and_get`
(:59-) → `ehem_logger_list(ctx, 0, 1, …)` gives count ≤ 1; offset / listed /
total / oldest / newest / current printed; when total > 0 the first listed
id is fetched and its first line starts `# Encedo nGINE FW`; when `current` is
present its download → STATE / 409
(replacing the 406 FR_LOCKED fallback, :93-101); the "dev device is PPA"
comments (:9-10, :72-74) updated. `tests/disruptive/test_storage_live.c`: the UB
comments (:9-15, :52-53) updated, logic unchanged; run once on the virtual HEM
with `EHEM_ALLOW_DISRUPTIVE=1 ctest -R test_storage_live` in the `--virtual`
environment (D20, D28; the USB exposure means nothing on a sim).

*Docs* — API-GUIDE `<ehem/logger.h>` rows: `ehem_logger_key_verify`,
`EHEM_LOGGER_KEY_PROOF_LABEL`, `EHEM_LOGGER_NONCE_MAX`;
the section heading "(PPA builds)" → logger/key on all builds, list / get on
PPA; the get row ("pipe-delimited records") → format v2; the storage rows.
"Migrating from 1.x": `ehem_logger_list` gains `limit` (pass 0);
`ehem_logger_key_info.nonce` is 64 bytes with `nonce_len`; the proof covers
the label; `ehem_logger_get` ids are exactly 8 hex; the open file 406 → 409
STATE; storage disk 2 refused client-side; storage refusals 406 → 403
SCOPE_DENIED. KNOWN-ISSUES "M7 firmware/doc divergences" items 5 (storage UB)
and 6 (logger format) move to history in STEP-M14-270.

*Exports* — append `ehem_logger_key_verify` to `exports_baseline_2.0.txt`.

*Difference log* — the labelled proof confirmed on `v1.3.1-sim` (the
`v1.3.2-sim` raw-nonce row from STEP-M14-010 stays as history); whether the sim
returns the list statistics and honours the limit; the open-file 409; the
storage routes on the sim (PPA-like, no USB host).

*Cross-repo* — encedo-hem-tool `c/src/logs.c:73` calls
`ehem_logger_list(ctx, offset, &page)` (gains `limit`); its `logs` command can
offer the proof check. Record for its pin bump.

*Size:* M.

**Definition of done**
- [ ] `ehem_logger_key_verify` with `EHEM_LOGGER_KEY_PROOF_LABEL`; nonce[64] +
      nonce_len in `ehem_logger_key_info`; `test_logger_key_verify_label` green
      — RFC 8032 test-1 fixtures: label proofs (32- and 64-byte nonce) OK,
      raw-nonce proof and flipped key / nonce / signature VERIFY_FAILED,
      NULL / length guards ARG, zero transport calls (`verifies: REQ-SYS-021`).
- [ ] `ehem_logger_list(ctx, offset, limit, out)`: paths for limit 0 / 10 /
      200, the 999999999 guards, the page statistics parsed (−1 / NULL when
      absent); `ehem_logger_get` exactly 8 hex, 409 → STATE; key / list / get
      status mapping (`verifies: REQ-SYS-009`).
- [ ] Storage: disk 2 → ARG with zero requests, 403 → SCOPE_DENIED, 409 →
      STATE (`verifies: REQ-SYS-010`); the UB comments gone from
      `src/proto_storage.c` and `test_storage_live.c`.
- [ ] logger.h and storage.h rewritten to 1.3.1 (proof label, format v2,
      list statistics, refusals); `implements: REQ-SYS-009 / REQ-SYS-010 /
      REQ-SYS-021` tags.
- [ ] `exports_baseline_2.0.txt` lists `ehem_logger_key_verify`;
      `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_logger.c` and `src/proto_storage.c`.
- [ ] `./dev test it --virtual` (serialised): `test_logger_live` green on both
      backends (proof verifies with the label, flipped copy VERIFY_FAILED,
      limit 1, current-file 409 when present); `test_storage_live` green once
      on the virtual HEM with `EHEM_ALLOW_DISRUPTIVE=1`.
- [ ] API-GUIDE rows for the new symbols, the logger / storage rows corrected,
      the "Migrating from 1.x" rows written.
- [ ] REQ-SYS-009 / REQ-SYS-010 / REQ-SYS-021 criteria ticked with evidence
      (their "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
