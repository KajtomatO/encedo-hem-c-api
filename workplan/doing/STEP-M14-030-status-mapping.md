---
id: STEP-M14-030
title: "Device status mapping 2.0 — EHEM_ERR_STATE and EHEM_ERR_VERIFY_FAILED appended, one table for device requests (400/413/418 ARG, 409/503 STATE) beside the 1.x table for cloud legs, the 7300 B body and http:// pre-checks, map_406_not_found removed, the auth RTC-403 rule (403 on the four RTC endpoints = EHEM_ERR_DEVICE device RTC not set)"
milestone: M14
implements: ["REQ-API-013", "REQ-API-003", "REQ-NET-007", "REQ-KEY-004", "REQ-AUTH-003"]
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport"]
depends_on: ["STEP-M14-020"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** every device request (path starting with `/`) maps a non-2xx
status through one 2.0 table — 400 / 413 / 418 → `EHEM_ERR_ARG`
(`last_error.http_status` 400 / 413 / 418 tells it from local validation,
where it is 0), 401 → `EHEM_ERR_AUTH_FAILED` after the single re-acquire,
403 → `EHEM_ERR_SCOPE_DENIED` except on the four RTC endpoints (`GET` /
`POST /api/auth/token`, `GET` / `POST /api/auth/init`,
`POST /api/auth/ext/request`, `POST /api/auth/ext/token`), where it is
`EHEM_ERR_DEVICE` "device RTC not set" after the login's one check-in
recovery (D2, L1), 404 → `EHEM_ERR_NOT_FOUND`, 409 / 503 → the
new `EHEM_ERR_STATE`, 406 / 405 / 411 / 412 / 414 / 5xx / 501 →
`EHEM_ERR_DEVICE` — while the cloud legs keep the 1.x table (D2);
`EHEM_ERR_STATE` and `EHEM_ERR_VERIFY_FAILED` are appended to `ehem_rc`; a
JSON body over 7300 B and a `/api/keymgmt/` or `/api/crypto/` request on an
`http://` context are refused with `EHEM_ERR_ARG` before any token
acquisition or network I/O (D8); `map_406_not_found` is gone (delete: 404 →
NOT_FOUND, 406 → DEVICE).

**Notes:**

*Error enum (REQ-API-003)* — `include/ehem/ehem.h:77-96`: append
`EHEM_ERR_STATE` then `EHEM_ERR_VERIFY_FAILED` after
`EHEM_ERR_BACKEND_MISMATCH` (D2; never renumber). Comments: STATE = the
device state forbids the operation now (HTTP 409 / 503: not initialised,
already initialised, busy — software install or the PPA post-init disk
format — self-test failure (FLS), object already exists, read-only record,
repository not ready or full, ML-DSA lock, remote soft brick); VERIFY_FAILED
= a verification ran and the result is "not valid" (`verified:false`, OTP
mismatch, logger proof mismatch) — produced from STEP-M14-040 on.
`src/context.c:24-45` `ehem_rc_str` names both.

*The table (REQ-API-013)* — `src/proto_common.c:39-51` / `proto_common.h`:
split into `ehem_proto_map_device_status(const char *path, long status)`
(the 2.0 table; OAS 334-358, the clean-up OAS 434-435) and the unchanged
generic `ehem_proto_map_http_status(long status)` (1.x: 401 / 403 / 404 +
DEVICE) for absolute URLs: the check-in leg 2 (`src/proto_system.c:419`), the
tls-recover register call (:994) and the broker (`src/proto_notify.c:126-130`
calls the generic one directly — a broker 503 must not read as device
state). `ehem_proto_request_raw` (:245-251) chooses by `path[0] == '/'` (the
test `join_url` uses, `src/transport_curl.c:158-159`). Message classes are
REQ-API-013's table, row by row (400 "HTTP 400 (rejected input)", 409
"HTTP 409 (device state: not initialised / already initialised / busy /
self-test failure / exists / read-only / repository not ready or full)",
413 "HTTP 413 (request body too large)", 418 "TLS required: use an
https:// URL", 503 "device remotely locked (soft brick); only check-in is
served", the rest "HTTP <n>"). Format strings use `%ld` / `%lu` with casts
only (no `%zu` / `%lld` in `ehem_ctx_fail` — the MinGW printf-attribute
gotcha). The automatic recoveries (check-in on login, cert recovery, RTC /
drift recovery) surface a 409 as STATE once and do not loop. `implements:
REQ-API-013` at the table.

*Auth rows (REQ-API-013, REQ-AUTH-003; L1)* — the device table carries the
RTC exception itself: a 403 on `/api/auth/token`, `/api/auth/init`,
`/api/auth/ext/request` or `/api/auth/ext/token` (exact paths; OAS 345,
643-646, 716, 863, 934, 1312, 1417) → `EHEM_ERR_DEVICE` "device RTC not
set"; a 403 on `/api/auth/ext/init`, `ext/validate` and `ext/mac` (no RTC
check; scope / role, OAS 1068-1075, 1144-1147, 1243-1247) stays
`EHEM_ERR_SCOPE_DENIED` like every other scope 403, whose detail now names
the declared scope (1.3.1 error bodies are empty, OAS 327).
`fetch_challenge` (`src/proto_auth.c:286-318`) keeps its single check-in +
retry and, when the recovery is off (`no_auto_checkin`), spent, or met by a
second 403, returns that DEVICE (was SCOPE_DENIED; the failed-check-in
branch at :303-312 keeps the rc the table gave); `ext_login_post`
(`src/proto_ext.c:341-369`, the ext/request and ext/token legs) likewise;
`init_explain` already reports DEVICE (:844) — its wording aligns with "device RTC
not set". A login-challenge 409 → STATE with the detail "device not
initialised, or busy (software install / disk format after init)" and no
check-in leg (OAS 643-646, 692-693). The scope-set half of REQ-AUTH-003
(set requests, the 401 retry per set) is STEP-M14-160's; REQ-AUTH-003
stays needs-reverify until both steps are done. `implements: REQ-AUTH-003`
at the auth rows and at `fetch_challenge`.

*Pre-checks (REQ-NET-007, D8)* — in `ehem_proto_request_raw` before the
token acquisition (:141): a device path with `strlen(json_body) > 7300`
(internal `EHEM_DEVICE_JSON_BODY_MAX 7300` = `MAX_POST_JSON_BODY`, firmware
`Firmware/src/api.h:78`, OAS 104, 352) → ARG "request body N B exceeds the
device limit of 7300 B"; a context URL (`ctx->url`, `src/context.h:29`)
starting `http://` with a path under `/api/keymgmt/` or `/api/crypto/` (OAS
289-296) → ARG naming https:// — nothing sent, no bearer fetched over
cleartext. `/api/auth/*` and `/api/system/*` stay allowed over http:// (the
phase-8 wipe-over-HTTP path, OAS 452-463). `POST
/api/system/config/attestation` with `kid` (also 418, OAS 292-294) is
checked by its binding (STEP-M14-260). `implements: REQ-NET-007`.

*Keymgmt (REQ-KEY-004)* — `src/proto_keymgmt.c:365-381` `map_406_not_found`
and its call sites delete (:541), update (:612) and get (:1049) are deleted:
the table gives 404 → NOT_FOUND (OAS 4627, 4707, 4977), 406 → DEVICE
(storage failure, OAS 4631, 4711, 4981), 409 → STATE. The
`ehem_key_delete` doc (`include/ehem/keymgmt.h:152-161`) is rewritten here
(`implements: REQ-KEY-004`); the get / update header texts follow in
STEP-M14-100 / 110, but their unit tests change here. The search 404 →
empty-page remap (:869-878) stays until STEP-M14-100 (REQ-KEY-002).

*Unit tests* — new `tests/unit/test_status_map.c` (`ehem_add_unit_test` in
`tests/unit/CMakeLists.txt`; `verifies: REQ-API-013, REQ-NET-007`): one
device GET per status in {400, 401 twice, 403, 404, 405, 406, 409, 411, 412,
413, 414, 418, 500, 501, 502, 503} asserting rc, `http_status` and the
message class; the absolute-URL variant keeps 400 / 409 / 413 / 418 / 503 →
DEVICE; a 403 on each of the four RTC paths → DEVICE "device RTC not set",
on `ext/init` / `ext/validate` / `ext/mac` → SCOPE_DENIED; a 7301-byte body
→ ARG (detail with both numbers, `http_status` 0) with
`fake_transport_request_count() == 0` and no login; 7300 bytes are sent; an
`ehem_mldsa_verify` with an ML-DSA-87-sized signature and a 2048-byte
message on a context with no cached token → ARG, zero requests; an
absolute-URL request over 7300 B is not refused; an `http://` context +
`ehem_key_list` and + `ehem_sign` → ARG with the TLS detail, zero requests;
the same context still sends `ehem_system_status`, auth/token and
`ehem_system_wipeout`'s `POST /api/system/config`; a 409 under
`checkin_on_login` → STATE once. Auth rows (`verifies: REQ-AUTH-003`,
`tests/unit/test_auth.c`, `test_ext.c`, `test_init.c`):
`test_rtc_unset_optout` (:327-) and the spent-recovery case (:470-490) →
DEVICE "device RTC not set", `http_status` 403; a token-POST 403 → DEVICE;
`test_ext.c` `test_request_rtc_403_recovery` (second 403, :430) and
`test_request_403_no_auto_checkin` (:455) → DEVICE, plus an ext/token 403
after its recovery → DEVICE; both init legs 403 → DEVICE (`test_init.c`);
`test_init_missing_field_and_403` (ext/init) and new validate / mac 403
cases stay SCOPE_DENIED; `test_scoped_403_scope_denied` (:967) also asserts
the declared scope in the detail; a login-challenge 409 → STATE with the
"not initialised, or busy" detail and zero check-in legs. Status-keyed
assertions updated: `test_context.c` `test_rc_str_covers_every_value`
iterates to `EHEM_ERR_VERIFY_FAILED`, the value after it gets the
out-of-range string, and a new case pins every enumerator's number
(`EHEM_OK` 0 … `EHEM_ERR_BACKEND_MISMATCH` 14, `EHEM_ERR_STATE` 15,
`EHEM_ERR_VERIFY_FAILED` 16) (`verifies: REQ-API-003`); `test_keymgmt.c`
`test_delete_406_not_found` / `test_update_406_not_found` /
`test_get_406_not_found` → 404 → NOT_FOUND plus 406 → DEVICE cases, and a
delete 409 → STATE (`verifies: REQ-KEY-004` on the delete ones),
`test_list_409_device` →
STATE, `test_create_400_device` / `test_search_400_device` → ARG;
`test_sign.c` `test_sign_device_errors`, `test_verify.c`
`test_verify_device_errors`, `test_hmac.c` `test_hmac_device_errors`,
`test_cipher.c` `test_cipher_device_errors`, `test_ecdh.c` (device errors),
`test_pqc.c` `test_pqc_device_errors` (400 → ARG, 409 → STATE);
`test_config.c` (install-cert 400 → ARG, `test_install_cert_409_in_progress`
and `test_shutdown_409` → STATE); `test_ext.c` (409 → STATE);
`test_mobile.c` (device 503 → STATE); `test_logger_storage.c` (409 →
STATE); `test_init.c` `test_init_device_errors` (409 → STATE, 400 → ARG).
`test_confirm.c` and `test_notify.c` stay unchanged (broker = generic table).

*Live tests* — `test_keymgmt_mutate_live.c:129` (second delete) also
asserts `http_status == 404` (`verifies: REQ-KEY-004`), and a get of the
deleted kid → NOT_FOUND / 404 (`verifies: REQ-API-013`);
`test_derive_live.c:210` accepts the dedup 409 as `EHEM_ERR_STATE` (was
DEVICE; the derive redesign is STEP-M14-120); `test_pqc_live.c` gains the
REQ-NET-007 leg — `ehem_mldsa_verify` with an ML-DSA-87 `EHEMTEST` key, its
valid signature and a 2048-byte message → ARG with `http_status` 0
(`verifies: REQ-NET-007`). REQ-API-013's other two live legs — the
duplicate import → STATE / 409 and a cross-family ECDH peer → ARG / 400 —
are the rewritten pins of STEP-M14-100 (`test_update_import_live.c:287`)
and STEP-M14-170 (`test_ecdh_live.c:174`); that criterion is ticked when
both have run green. The other 406-era live pins
stay with the step that owns their REQ: `test_verify_live.c:97/:104`,
`test_hmac_live.c:108`, `test_pqc_live.c:114-118` (040);
`test_cipher_live.c:218` (060); `test_wrap_live.c` alignment probes (070);
`test_update_import_live.c:164/:194` (110), `:287/:335` (100);
`test_ext_pair_live.c:198` (150); `test_ecdh_live.c:174` (170);
`test_logger_live.c:94` (180).

*Docs* — `docs/API-GUIDE.md` "Error model" (:97-127): the two new rc rows
and the HTTP-mapping paragraph (:119-126) rewritten to the 2.0 table (the
docs_coverage gate does not check enum values — a checklist item), with the
auth RTC-403 row and the binding remaps that stay; "Automatic recoveries"
(:225-243): the RTC-403 recovery ends in DEVICE "device RTC not set"; the
7300 B and https-only rules. `include/ehem/auth.h` RTC-403 / 409 texts of
the login, device-init and ext-login blocks (:207-210, :321-324). "Migrating
from 1.x" rows: device 400 → ARG (was DEVICE), 409 / 503 → STATE (was
DEVICE), 413 / 418 → ARG, delete / get / update 406 → DEVICE (was
NOT_FOUND), a 403 from the four RTC endpoints → DEVICE (was SCOPE_DENIED on
the login and ext-login paths), the two pre-checks. The other per-binding
header error paragraphs are rewritten by the step that owns each binding.

*Difference log* — what the virtual HEM answers for the classes this step
can observe: the unknown-kid delete (404, empty body, baseline N6); whether
it serves plain HTTP at all (a 418 probe with a raw HTTP client such as
`curl`, not through the SDK, whose pre-check now refuses it — or "port 80
closed"); whether it enforces 413 (same raw probe; not a CTest); the 403 /
409 the auth endpoints answer, if a probe can provoke them.

*Cross-repo* — encedo-hem-tool maps `EHEM_ERR_ARG` to its usage exit code
(`c/src/keys.c:104` and others): device 400s would exit as usage errors there
until its pin bump refines by `http_status` (record for its decomposition).

*Size:* M.

**Definition of done**
- [ ] `EHEM_ERR_STATE` and `EHEM_ERR_VERIFY_FAILED` appended in that order;
      `ehem_rc_str` names them; `test_rc_str_covers_every_value` iterates to
      the new last value and the numeric values are pinned
      (`verifies: REQ-API-003`).
- [ ] Device table and generic table split; `test_status_map.c` green over
      every listed status for a device path and an absolute URL
      (`verifies: REQ-API-013`).
- [ ] Auth rows: 403 on the four RTC endpoints → DEVICE "device RTC not set"
      (the login's and ext-login's single check-in recovery kept, also with
      `no_auto_checkin`), 403 on ext/init / validate / mac → SCOPE_DENIED
      with the scope named, login-challenge 409 → STATE with no check-in
      leg; unit cases green (`verifies: REQ-AUTH-003`, `REQ-API-013`).
- [ ] Pre-checks: a 7301-byte body, the ML-DSA-87 verify body and an
      http:// keymgmt / crypto request → ARG with zero transport calls and
      no login; auth / system requests over http:// and an oversized cloud
      leg still sent (`verifies: REQ-NET-007`).
- [ ] `map_406_not_found` and its three call sites removed; delete 404 →
      NOT_FOUND, 406 → DEVICE and 409 → STATE unit cases (`verifies:
      REQ-KEY-004`); the `ehem_key_delete` doc rewritten.
- [ ] Every status-keyed unit assertion in the listed files updated;
      `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer).
- [ ] MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_common.c`, `src/context.c`, `src/proto_keymgmt.c`,
      `src/proto_auth.c` and `src/proto_ext.c`.
- [ ] `./dev test it --virtual`: `test_keymgmt_mutate_live` green with the
      404 asserts; `test_derive_live` still green; the new `test_pqc_live`
      ML-DSA-87 2048-byte leg → ARG / 0 passes (that binary's other
      failures are STEP-M14-040's pins); no integration test that passed in
      the STEP-M14-010 record fails.
- [ ] API-GUIDE "Error model" rows, the mapping paragraph, "Automatic
      recoveries", the auth.h RTC texts and the "Migrating from 1.x" rows
      written.
- [ ] `implements:` tags (REQ-API-013 table, REQ-NET-007 pre-checks,
      REQ-API-003 enum, REQ-KEY-004 delete, REQ-AUTH-003 auth rows); REQ
      criteria this step meets ticked with evidence (REQ-API-013's live
      criterion after the STEP-M14-100 / -170 legs, its physical one at
      STEP-M14-310; REQ-AUTH-003's scope-set criteria by STEP-M14-160;
      REQ-NET-007's physical one at STEP-M14-310); difference-log rows
      added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): the REQ-AUTH-003 criteria other than the two-value scope-set one are ticked here — Bearer header, the single 401 re-login and retry on a fresh connection, ordinary 403 → SCOPE_DENIED, RTC 403 → DEVICE "device RTC not set", the ext/init / validate / mac 403 → SCOPE_DENIED, the challenge 409 → STATE, the non-idempotent-retry note; the set criterion closes in STEP-M14-160.
