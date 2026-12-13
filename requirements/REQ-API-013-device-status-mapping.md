---
id: REQ-API-013
title: Device HTTP status mapping for firmware 1.3.x
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-12 (record only, STEP-M14-310): the physical criterion ticked from the final runs' logs — every live status assertion compared with the OAS; the one difference (the OTP step above 2^31) is in the difference log. Rev 2: 2026-11-27 (STEP-M14-030 done): approved → implemented — the device / cloud tables and the unit criteria (04a84be); the search-404 and duplicate-import legs are carried by STEP-M14-100, the ECDH 400 leg by STEP-M14-170, the header-notes sweep by STEP-M14-270, the physical criterion by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D2 — EHEM_ERR_STATE and EHEM_ERR_VERIFY_FAILED appended, the device-request table, the 403-on-/api/auth/* rule, the cloud legs keep the 1.x table, map_406_not_found and the search 404→empty remap removed); ARCHITECTURE.md §11 M14 phase 2 ("status mapping: not found 404, bad input 400, device state / busy 409, 406 = storage or operation failure"); OAS 1.3.1 334-358 (status table), 327 (error bodies empty), 157-166 and 507-511 (busy 409 on every /api/ endpoint but status / version), 289-296 (418), 434-435 (status clean-up), 643-645, 685-687, 716, 833-835, 863, 903-905, 934, 1029-1031, 1312, 1385-1387, 1417, 1509-1511 (403 = RTC not set on auth/token, auth/init, ext/request, ext/token), 1074, 1114-1116, 1148, 1211-1213, 1247, 1279-1281 (403 = scope / role on ext/init, ext/validate, ext/mac) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:209-235 (FLS / not initialised / busy → 409, then 401, then 418) and Firmware/src/api.c:1757-1760 (the soft-brick 503 for every path but check-in), Firmware/src/api_system.c:3319-3323, :3358-3362 (the defrag check / start 503) at tag 1.3.1; the M14 cross-cutting study 2026-11-26 (items status-map-device-2-0, status-map-cloud-split, keymgmt-406-not-found-removal, search-404-empty-page, auth-403-remaps-unchanged; SDK src/proto_common.c:39-51, :245-251, src/proto_keymgmt.c:365-381, :870, src/proto_notify.c:126-130); baseline run 2026-11-26 on the virtual HEM (404 for an unknown KID on get / delete / update, 409 for a duplicate import, 400 for an ECDH family mismatch)
depends_on: ["REQ-API-003", "REQ-API-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Device HTTP status mapping for firmware 1.3.x

The SDK SHALL map every non-2xx HTTP status of a device request (a request
whose path starts with `/`, resolved against the context's base URL)
through the one table below, overridden only by a binding remap that the
binding's REQ and its public-header notes document.

**Device requests:**

| Device status (OAS 334-358) | `ehem_rc` | Message class (in `ehem_last_error()->message`) |
|---|---|---|
| 400 bad input | `EHEM_ERR_ARG` | "HTTP 400 (rejected input)" |
| 401 token missing / invalid / expired; invalid auth request JWT | `EHEM_ERR_AUTH_FAILED` — on an authenticated request only after the single drop-cache, re-acquire, retry of REQ-AUTH-003 | "HTTP 401 (authentication)" |
| 403 scope or role check, policy-gated feature | `EHEM_ERR_SCOPE_DENIED` | "HTTP 403 (scope, role or device policy)" |
| 403 on `GET`/`POST /api/auth/token`, `GET`/`POST /api/auth/init`, `POST /api/auth/ext/request`, `POST /api/auth/ext/token` (RTC not set) | `EHEM_ERR_DEVICE` | "device RTC not set" — after the one check-in recovery the login (REQ-AUTH-001) and the external-authenticator login (REQ-AUTH-007) already run |
| 404 path or object not found | `EHEM_ERR_NOT_FOUND` | "HTTP 404 (not found)" |
| 406 operation failed | `EHEM_ERR_DEVICE` | "HTTP 406 (operation failed)" |
| 409 state conflict | `EHEM_ERR_STATE` | "HTTP 409 (device state: not initialised / already initialised / busy / self-test failure / exists / read-only / repository not ready or full)" |
| 413 JSON body > 7300 B | `EHEM_ERR_ARG` | "HTTP 413 (request body too large)" |
| 418 TLS required | `EHEM_ERR_ARG` | "TLS required: use an https:// URL" |
| 503 remote soft brick (FLS 0x80) | `EHEM_ERR_STATE` | "device remotely locked (soft brick); only check-in is served" |
| 405, 411, 412, 414, 500, 501, any other status ≥ 400 | `EHEM_ERR_DEVICE` | "HTTP <n>" |
| 1xx / 3xx (not expected from this API) | `EHEM_ERR_PROTOCOL` | unchanged from 1.x |

- `ehem_last_error()->http_status` carries the device status, so a device
  rejection (`EHEM_ERR_ARG`, http_status 400 / 413 / 418) is told apart
  from the SDK's own pre-validation (`EHEM_ERR_ARG`, http_status 0).
  `device_payload` is mostly NULL on 1.3.x — error bodies are empty with a
  few listed exceptions (OAS 327).
- The 403 row for the four RTC endpoints is the rule of decision D2 as it
  applies to the device: on `/api/auth/ext/init`, `ext/validate` and
  `ext/mac` — the token-authenticated `auth:ext:pair` endpoints — a 403
  is a scope / role failure (OAS 1114-1116, 1211-1213, 1279-1281) and
  maps to `EHEM_ERR_SCOPE_DENIED` like every other scope 403.
- **Cloud legs keep the generic 1.x table** (401 → `EHEM_ERR_AUTH_FAILED`,
  403 → `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, any other
  status ≥ 400 → `EHEM_ERR_DEVICE`, 1xx / 3xx → `EHEM_ERR_PROTOCOL`): the
  check-in leg 2 to the cloud check-in URL, the tls-recover register call
  (both requests with an absolute `http(s)://` URL) and the notification
  broker (`src/proto_notify.c`). A broker 503 or a cloud 409 says nothing
  about the device's state.
- **Removed 1.x remaps:** `map_406_not_found` (key get / delete / update
  turned a device 406 into `EHEM_ERR_NOT_FOUND`; on 1.3.1 "no such KID"
  is 404 and 406 is a storage failure, OAS 4627-4636, 4707-4716,
  4977-4986) and the search 404 → empty page remap (a filter that matches
  nothing is an empty 200 page; a 404 is a route mismatch, OAS 4431,
  4529-4530). Binding remaps that stay are listed in docs/API-GUIDE.md
  "HTTP mapping" with their REQ (for example the `ext/token` 406 →
  `EHEM_ERR_AUTH_FAILED` of REQ-AUTH-007); a binding can add detail text
  (the raw-ECDH 403 hint of REQ-OPS-004, the `auth/init` 409 cause probe of
  REQ-AUTH-011, the `defrag/check` / `start` 503 — reclaim buffers not
  allocatable, OAS 357 — of REQ-SYS-016 / REQ-SYS-017) without changing
  the row's `ehem_rc`.
- The SDK's automatic recoveries (REQ-AUTH-001 / REQ-AUTH-007 RTC-403
  recovery, REQ-AUTH-004 drift recovery, REQ-AUTH-005 check-in on login,
  REQ-NET-005 certificate recovery) run at
  most once as today; a 409 (busy) during one of them surfaces as
  `EHEM_ERR_STATE` and nothing loops.

**Rationale:** firmware 1.3.1 cleaned up its status codes — "not found →
404, device state → 409, wrong JSON type of a known field → 400" (OAS
434-435) — and made each class mean one thing (OAS 334-358). Under the 1.x
table every one of 400 / 406 / 409 / 413 / 418 / 503 read as
`EHEM_ERR_DEVICE`, and `map_406_not_found` would report a flash failure as
"key not found". A caller (encedo-pkcs11's error table, encedo-hem-tool's
exit codes) needs "fix your input" (400 / 413 / 418), "the device cannot
do it right now" (409 / 503: not initialised, busy installing or
formatting — every `/api/` endpoint but status / version, OAS 157-166 —,
FLS, full) and "the operation failed" (406, 5xx) apart; the new values
are appended (REQ-API-003). Cloud services speak their own status
language, so the split keeps the 1.x meaning for them (study item
status-map-cloud-split). 418 maps to `EHEM_ERR_ARG` because the caller
chose the URL; REQ-NET-007 refuses it locally before a token goes out
over cleartext.

**Acceptance criteria:**
- [x] Unit (new `tests/unit/test_status_map.c`, fake transport): one device
      GET per status in {400, 401 twice, 403, 404, 405, 406, 409, 411, 412,
      413, 414, 418, 500, 501, 502, 503} gives the table's `ehem_rc`,
      `http_status` equal to the status and a message of the row's class.
      — 2026-11-27 (STEP-M14-030): test_status_map
      `test_device_table_every_status` (the whole message asserted per
      row; 401 twice → one re-login + a fresh-connection retry →
      AUTH_FAILED; 302 → PROTOCOL; a 409 body kept as the payload),
      `test_device_table_function` (both tables for every status, the
      exact-path RTC rule).
- [x] Unit: the same statuses on an absolute-URL request give the generic
      table (400 / 409 / 413 / 418 / 503 → `EHEM_ERR_DEVICE`); the broker
      tests (`tests/unit/test_confirm.c`, `tests/unit/test_notify.c`) stay
      green unchanged. — 2026-11-27: test_status_map
      `test_cloud_leg_generic_table` (message "<url>: HTTP <n>", payload
      kept); test_confirm / test_notify untouched (`git diff` empty) and
      green in `./dev ci` / `./dev ci --openssl` / `./dev test asan`.
- [x] Unit: a 403 on each of the four RTC endpoints → `EHEM_ERR_DEVICE`
      with "device RTC not set" (the login still runs its one check-in
      recovery first, REQ-AUTH-001); a 403 on `ext/init`, `ext/validate`
      and `ext/mac` → `EHEM_ERR_SCOPE_DENIED`. — 2026-11-27:
      test_status_map `test_auth_403_rows` (GET / POST auth/token, GET /
      POST auth/init, ext/request, ext/token → DEVICE; the trio →
      SCOPE_DENIED); with the recoveries: test_auth
      `test_rtc_unset_recovery` (the check-in still runs first),
      `test_rtc_unset_recovery_still_403`, `test_token_post_403_rtc`;
      test_ext `test_request_rtc_403_recovery`, `test_token_rtc_403_and_409`,
      `test_pairing_403_scope_denied`, `test_init_missing_field_and_403`;
      test_init `test_init_device_errors`. The statement's recovery bullet
      (a busy 409 met by a recovery's own check-in → `EHEM_ERR_STATE`,
      nothing loops; no criterion of its own): test_auth
      `test_rtc_unset_checkin_409_state`, `test_drift_checkin_409_state`;
      test_ext `test_ext_login_checkin_409_state`; test_checkin
      `test_recovery_checkin_409_state` (each STATE / 409, the original
      cause in the detail, no retry); test_status_map
      `test_checkin_on_login_409_state_once`.
- [x] Unit: key get / delete / update 404 → `EHEM_ERR_NOT_FOUND` and 406 →
      `EHEM_ERR_DEVICE`; a search 404 → `EHEM_ERR_NOT_FOUND`; `grep -n
      map_406_not_found src/` finds nothing. — 2026-11-27 (STEP-M14-030),
      partly: get / delete / update done — test_keymgmt
      `test_get_404_not_found_406_device`, `test_delete_404_406_409`,
      `test_update_404_not_found_406_device`; the grep finds nothing. Open:
      the search 404 → NOT_FOUND half (the empty-page remap stays until
      STEP-M14-100, REQ-KEY-002).
      — 2026-11-27 (STEP-M14-100): the search half — the remap is removed
      from src/proto_keymgmt.c `search_one_page`; test_keymgmt
      `test_search_404_not_found` (`ehem_key_search` and
      `ehem_key_search_all` → NOT_FOUND, http_status 404, "HTTP 404"); the
      no-match case is the 200-empty page (`test_search_200_empty`);
      `grep -n map_406_not_found src/` still finds nothing. The API-GUIDE
      "Binding remaps that stay" table drops the search row.
- [x] Unit: existing tests that pinned 1.x outcomes are moved to the table
      (test_config 400 → ARG and 409 → STATE, test_ext 409 → STATE,
      test_mobile device 503 → STATE, test_logger_storage 409 → STATE,
      test_init), each with the device status asserted. — 2026-11-27:
      test_config `test_install_cert_400_validator` (ARG / 400),
      `test_install_cert_409_in_progress` and `test_shutdown_409` (STATE /
      409); test_ext `test_mac_happy_and_missing` (STATE / 409);
      test_mobile `test_mode_switching_and_logout` (device 503 → STATE /
      503, "soft brick"); test_logger_storage
      `test_storage_errors_and_guards` (STATE / 409); test_init
      `test_init_device_errors` (409 → STATE, 400 → ARG, each status
      asserted); also test_keymgmt (list 409 → STATE, create / search 400
      → ARG) and the device-error cases of test_sign, test_verify,
      test_ecdh, test_hmac, test_cipher, test_pqc (400 → ARG, 409 →
      STATE).
- [x] docs/API-GUIDE.md "HTTP mapping" states the table, the cloud rule and
      every remaining binding remap; no public header note still says a
      device 406 means "not found" or that 400 / 409 are
      `EHEM_ERR_DEVICE` (grep recorded). — 2026-11-27 (STEP-M14-030),
      partly: the API-GUIDE half is done (the table, the cloud rule, the
      remaining binding remaps; "Error model"). Open — the header half,
      by design of the decomposition (each binding's step rewrites its
      paragraph): a grep of include/ehem/*.h for "406 → EHEM_ERR_NOT_FOUND"
      and "400 / 409 … EHEM_ERR_DEVICE" still finds keymgmt.h (list :74,
      search :203, get :262, update :294-295, import :355, derive :408),
      crypto.h (verify :113, cipher :317 and the other crypto notes),
      storage.h :39-40, system.h (install-cert :268, selftest :393-394,
      shutdown :462) and auth.h (ext/init :277-278); fixed here:
      `ehem_key_delete` and the auth.h login / init / ext-login blocks.
      *(2026-11-27, STEP-M14-100: the keymgmt.h list, search, get, create and
      import paragraphs rewritten to the 2.0 table — 400 → ARG, 404 →
      NOT_FOUND, 409 → STATE, 406 / 500 → DEVICE, no search remap; the
      update and derive paragraphs stay for STEP-M14-110 / STEP-M14-120.)*
      *(2026-11-27, STEP-M14-170: the crypto.h `ehem_ecdh` paragraph
      rewritten — 400 → ARG, 403 → SCOPE_DENIED (+ the raw-secret hint),
      404 → NOT_FOUND, 406 / 500 → DEVICE, 409 → STATE; the 1.x "400 and
      406 … indistinguishable → EHEM_ERR_DEVICE" text is gone; the new
      `ehem_ecdh_hkdf` block states the same table. The raw hint is detail
      text with the row's rc, already named in the API-GUIDE "A binding
      may add detail text" paragraph — no remap row.)*
      — 2026-11-28 (STEP-M14-270, every binding step done — the header half):
      the sweep script (scratchpad step-m14-270/header_status_notes.py: a
      device 400 / 409 / 413 / 418 / 503 → `EHEM_ERR_DEVICE` or a 406 →
      `NOT_FOUND` in include/ehem/*.h, comment lines joined three at a time)
      found one leftover — system.h `ehem_system_shutdown`, "409 (install in
      progress) → EHEM_ERR_DEVICE" — rewritten to the table (409 →
      `EHEM_ERR_STATE`, 403 → `EHEM_ERR_SCOPE_DENIED`; the code already
      mapped it so — test_config `test_shutdown_409`); the re-run lists 3
      candidate lines, none a 1.x device mapping: auth.h:540 (a 500 →
      DEVICE), crypto.h:747 (the wrap 406 → DEVICE) and system.h:346 (the
      check-in CLOUD leg's generic table, where a 409 / 503 → DEVICE is the
      rule). Every paragraph named above (keymgmt list / search / get /
      update / import / derive, crypto verify / cipher, storage, system
      install-cert / selftest, auth ext/init) states the 2.0 table; the
      API-GUIDE half unchanged since STEP-M14-030 (re-read; the ML-DSA lock,
      the any-token and detail paragraphs added by the later steps).
- [x] Live on the virtual HEM: `ehem_key_get` of an unknown KID →
      `EHEM_ERR_NOT_FOUND`, http_status 404; importing the same
      `EHEMTEST` public key twice → the second call `EHEM_ERR_STATE`,
      http_status 409; a device-side input rejection the SDK cannot
      pre-validate (for example `ehem_ecdh` against a peer key of another
      curve family) → `EHEM_ERR_ARG`, http_status 400; cleanup per
      REQ-TEST-003. — 2026-11-27 (STEP-M14-030), partly: the get leg
      passes — `test_keymgmt_mutate_live` (a get of the just-deleted
      `EHEMTEST` kid → NOT_FOUND / 404). Open: the duplicate import (the
      rewritten pin of STEP-M14-100, `test_update_import_live.c:287`) and
      the cross-family ECDH (STEP-M14-170, `test_ecdh_live.c:174`).
      *(2026-11-27, STEP-M14-100 — the import leg passes: on `v1.3.1-sim`
      test_update_import_live `test_import_x25519_ecdh_crosscheck` imports
      the same `EHEMTEST` X25519 public key a second time → EHEM_ERR_STATE,
      http_status 409 (empty payload), alone under the hem.lock 10:19-10:20Z
      and in the full run; the key removed in the teardown. Open: the
      cross-family ECDH leg (STEP-M14-170).)*
      — 2026-11-27 (STEP-M14-170 — the ECDH leg, so all three legs now
      pass): on `v1.3.1-sim` test_ecdh_live
      `test_nist_ext_kid_symmetry_and_mismatch` — `ehem_ecdh` of an
      `EHEMTEST` SECP256R1 key against a CURVE25519 `ext_kid` (raw and
      `SHA2-256`) → `EHEM_ERR_ARG`, http_status 400 (1.2.2: 406 →
      DEVICE), alone under the hem.lock (17:43Z) and in both full legs
      (`EHEM_TEST_REPEAT=1 ./dev test it --virtual`, wolfSSL
      17:50-18:02Z, and `… --openssl`, OpenSSL 3.0.13 18:02-18:14Z: 24 /
      26 binaries each, the two failures test_wrap_live / test_logger_live
      of STEP-M14-070 / -180); alone again on OpenSSL at 18:15Z; the keys removed in the teardown. Also observed there: an
      all-zero X25519 pubkey → ARG / 400 and an unknown `ext_kid` →
      NOT_FOUND / 404 (`ehem_ecdh` and `ehem_ecdh_hkdf`).
- [x] Physical validation (STEP-M14-310): the live suite's status
      assertions hold on the physical 1.3.1 device; any status the device
      answers differently from the OAS is recorded in
      docs/FW-1.3.1-DIFFERENCES.md.
      — 2026-12-12 (STEP-M14-310; from the logs of the final runs of
      2026-12-11 on a physical PPA rev 2.2 with the official 1.3.1 release
      image — integration 29/29 under `ctest -V` on the static OpenSSL
      3.5.9 build, the disruptive label 5/5 — no new device run): every
      status assertion of the 34 live binaries compared with the OAS
      operation of its endpoint by six reviewers over the test sources and
      the logs, each of their 164 non-local rows re-checked by a second,
      adversarial reviewer (none refuted; two OAS line citations and one
      log line corrected; the reviewer added two OK rows of its own — the
      7297-B ML-DSA-87 verify, the P-256 prehash verify — both as the OAS).
      Of the device-status rows: 144 strict assertions equal the status
      the OAS documents for that endpoint and condition; 18 lenient ones
      (two outcomes accepted, or a skip) where the log shows the unit's
      answer, the OAS's in each — among them `hpke/seal` to an Ed25519 / secp256k1 key pair → 400 (the
      virtual HEM's 403 not taken), mode-0 `hmac/verify` on an Ed25519 key
      → 200 `verified: false` → `EHEM_ERR_VERIFY_FAILED`, the raw-ECDH 403
      under policy 0x6, the open log file → 409, the `storage:disk2` login
      → 400; 2 differ from the OAS in the reply body, not the status — the
      OTP `step` above 2^31 (both answer 200 as the OAS documents; generate
      names another step, its value not logged; verify answers `step`
      2147483647; the SDK fails closed with `EHEM_ERR_PROTOCOL`), the
      "differs" row of docs/FW-1.3.1-DIFFERENCES.md already. Not device
      statuses: 9 local SDK refusals (`http_status` 0, nothing sent), the broker's 202
      "pending" (cloud), and the restart-window probes of
      `test_reboot_live` (connection failures in the down gap; the test
      counts them without printing their rc). No other status of the unit
      differs from the OAS.
