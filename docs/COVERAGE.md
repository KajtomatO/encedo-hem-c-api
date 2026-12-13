# HEM REST API coverage record (firmware 1.3.x, SDK 2.0.0)

Maps every path and method of the HEM REST API of firmware 1.3.1 — the
vendored OpenAPI file
[`requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml`](../requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml),
cited as `OAS <line>` — to the SDK binding that calls it, or records why it
is not bound. Rebuilt for 2.0.0 by STEP-M14-270 (2026-11-28) from the
`paths:` block (OAS 626-8948): **89 paths, 94 operations** in seven tags.
The 1.x record (the encedo-hem-api-doc pages of the firmware 1.2.2 era) is
summarised under [History](#history-sdk--121-firmware-122) at the end.
Re-checked against the final code at the RC gate (STEP-M14-300,
2026-12-02, for `v2.0.0-rc1`): each of the 94 operations has its row, each
row's `OAS` line is its path or method line, each device request in
`src/proto_*.c` (its method and `/api/…` path) belongs to a BOUND row whose
named symbol sends it (the UNBOUND-DELIBERATE forms — the bare
`crypto/random` and `logger/list`, the storage `/rw` / `/ro` suffixes —
are sent by no call), and every symbol and macro named here exists in
`include/ehem/` or `src/` — no row changed. For `v2.0.0` at the release
gate (STEP-M14-320, 2026-12-13): `src/` unchanged since `v2.0.0-rc1`
(`include/` one comment), so no row changed; the physical findings of
STEP-M14-310 are in docs/FW-1.3.1-DIFFERENCES.md, and the init / wipe
rows say what did not run on a physical device.

**Precedence** (REQUIREMENTS-MANAGEMENT.md §8): the OpenAPI file is the
contract this record is built against; where it and the firmware source at
tag `1.3.1` disagree, the source wins; the real device settles everything.
`docs/HEM_API_reference_1.3.x.md` of the firmware repository is secondary
(its companion `openapi_1.3.1_vs_HEM_API_reference_1.3.x.md` lists where it
is wrong). The virtual HEM the 2.0.0 development ran on is a test vehicle,
not the contract: every place where it, the OpenAPI file or (from
STEP-M14-310) the physical device disagree is a row of
[FW-1.3.1-DIFFERENCES.md](FW-1.3.1-DIFFERENCES.md), and this file only
points at those rows. Live-proven behaviour is recorded in the owning REQ.

**Dispositions:**

| Disposition | Meaning |
|---|---|
| `BOUND` | an SDK call sends this request; the symbols and the REQ are named |
| `UNBOUND-DELIBERATE` | a form of a bound route the SDK never sends, with the reason (the same handler is reached another way) |
| `DEFERRED-BACKLOG` | parked in [BACKLOG.md](../BACKLOG.md) (no milestone, no promise) — the item number is named |
| `DEFERRED-MFW` | documented or shipped dormant but not routed by the firmware — milestone MFW (ARCHITECTURE.md §11), re-swept on every firmware upgrade |
| `ABSENT-IN-FW` | documented but not present in the firmware (none in the OAS 1.3.1; kept for the MFW rows) |

**Build** column (OAS 26-36): `All` = both release builds (PPA, EPA); `PPA`
= the USB-mass-storage build only (EPA answers 404); `DIAG` = R&D builds
with `DIAG_MODE_ON` only (release images answer 404).

**Totals:** 56 paths `BOUND` (61 of the 94 operations — the five paths
with two methods, `auth/token`, `auth/init`, `system/checkin`,
`system/config` and `system/config/attestation`, are bound with both), 4
paths `UNBOUND-DELIBERATE`, 29 paths `DEFERRED-BACKLOG` (12 system: the 11
`system/upgrade/*` paths and provisioning; the 17 `diag/*` paths). 1.2.1
bound 43 of these paths; 2.0.0 adds 13 — `crypto/random/{n}`,
`crypto/kdf`, `hmac/otp`, the two X-Wing routes, `hpke/seal` and
`hpke/open`, `defrag/check` and `defrag/start`, `attestation/{nonce}`,
`keymgmt/list/{offset}/{limit}/pubkey`, `logger/key/{nonce}`,
`logger/list/{offset}/{limit}` — and the POST of the attestation path. The
bare `GET /api/crypto/random` (the same handler as `random/{n}`) is
reached by no SDK call: like the bare `logger/list` it is a deliberately
unsent form, not a gap.

| Tag | Paths | Operations | BOUND paths | Other |
|---|---|---|---|---|
| auth | 7 | 9 | 7 | — |
| system | 23 | 26 | 11 | 12 `DEFERRED-BACKLOG` |
| keymgmt | 11 | 11 | 11 | — |
| crypto | 21 | 21 | 20 | 1 `UNBOUND-DELIBERATE` |
| storage | 4 | 4 | 2 | 2 `UNBOUND-DELIBERATE` |
| logger | 6 | 6 | 5 | 1 `UNBOUND-DELIBERATE` |
| diag | 17 | 17 | — | 17 `DEFERRED-BACKLOG` |
| **total** | **89** | **94** | **56** | **33** |

The per-call contract (fields, limits, statuses) is in the public headers;
the error model and the device status table are docs/API-GUIDE.md
"Conventions"; what changed since 1.x is its "Migrating from 1.x".

## auth — 7 paths / 9 operations, all bound

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| GET | `/api/auth/token` | 633 | All | BOUND | the passphrase login: `ehem_login` (lazy — the first authenticated call or `ehem_auth_prefetch` runs the exchange), the drift / RTC recoveries | REQ-AUTH-001, REQ-AUTH-003, REQ-AUTH-004, REQ-AUTH-005 |
| POST | `/api/auth/token` | 702 | All | BOUND | the same exchange (the signed eJWT → the bearer); `ehem_auth_prefetch` for a scope set | REQ-AUTH-001, REQ-AUTH-002, REQ-AUTH-013, REQ-AUTH-014 |
| GET | `/api/auth/init` | 853 | All | BOUND | `ehem_device_init` (the challenge) | REQ-AUTH-011 |
| POST | `/api/auth/init` | 920 | All | BOUND | `ehem_device_init`, `ehem_init_params_init`, `ehem_init_info_free`; the master secret from `ehem_mnemonic_generate` / `ehem_master_secret_from_mnemonic`; verified attended on the hosted virtual HEM and by disposable-class tests on a module the run created (REQ-TEST-007 rev 3); not run on a physical 1.3.x device (KNOWN-ISSUES.md, "SDK 2.0.0") | REQ-AUTH-011, REQ-AUTH-012 |
| POST | `/api/auth/ext/init` | 1059 | All | BOUND | `ehem_ext_init` | REQ-AUTH-006 |
| POST | `/api/auth/ext/validate` | 1134 | All | BOUND | `ehem_ext_validate` | REQ-AUTH-006 |
| POST | `/api/auth/ext/mac` | 1234 | All | BOUND | `ehem_ext_mac` | REQ-AUTH-006 |
| POST | `/api/auth/ext/request` | 1299 | All | BOUND | `ehem_ext_request`; the mobile mode (`ehem_login_mobile`, `ehem_ext_confirm_begin` / `_poll` / `_wait` / `_cancel`) | REQ-AUTH-007, REQ-AUTH-009, REQ-AUTH-010 |
| POST | `/api/auth/ext/token` | 1405 | All | BOUND | `ehem_ext_token`; the mobile mode | REQ-AUTH-007, REQ-AUTH-010 |

Not a device route but part of the mobile flow: the cloud notification
broker (`api.encedo.com/notify/*`), bound by `src/proto_notify.c` and
specified by REQ-AUTH-008 only (no OAS coverage — it is not the device's
API).

What firmware 1.3.1 changed on these routes and how the SDK follows:

- **Scopes** — exact match (was a prefix match), a `scope` array of up to 8
  values, requested scopes validated by the device (400), x509 scopes
  rejected (OAS 409-410, 263-287). The SDK checks the grammar before any
  I/O (REQ-AUTH-013), keeps one cache entry per acquired scope set and
  exposes `ehem_auth_prefetch` (REQ-AUTH-014, REQ-AUTH-002).
- **Token lifetime** — the device's default is 5 min and its cap 12 h,
  counted from the clock before the login (OAS 484-489, 231). The SDK still
  requests `exp` = now + 3600 and caches each bearer until its own `exp`
  (read from the payload of any size); a seeded bearer whose `exp` cannot
  be read gets 300 s (REQ-AUTH-002). A token-lifetime option is BACKLOG
  item 13.
- **The RTC 403** — `GET` / `POST /api/auth/token`, `GET` / `POST
  /api/auth/init`, `ext/request` and `ext/token` answer 403 when the
  `trusted_ts` policy is on and the RTC is not set → `EHEM_ERR_DEVICE`
  "device RTC not set" (REQ-API-013, REQ-AUTH-003); the login challenge
  `GET`, `ext/request` and `ext/token` first run one check-in and retry,
  the token `POST` and `ehem_device_init()` (`auth/init`) report it at
  once; a 403 on `ext/init` / `validate` / `mac` is a scope / role
  refusal. A login challenge 409 (not initialised / busy) →
  `EHEM_ERR_STATE`.
- **`auth/init`** — the device policy array set once at personalisation
  (OAS 380-384; `ehem_init_params.policy`, `EHEM_POLICY_*`), `cfg.cc_mode`
  deliberately not sent, the 409 cause probe, the 406 / 200-without-token
  outcomes, client-side field lengths (REQ-AUTH-011; lead decision L17 for
  the per-leg error texts).
- **ExtAuth** — strict base64 for `epk` / `pid` (OAS 362-372; REQ-AUTH-006);
  a re-pair of the same authenticator key is 409 → `EHEM_ERR_STATE`;
  `ext/request` binds its `ctx` into the `jti` MAC, so an authreply with
  another `ctx` is 401 at `ext/token` (OAS 413-414; REQ-AUTH-007); the
  approved scope must pass the `auth/token` scope rules (406 →
  `EHEM_ERR_AUTH_FAILED`, the documented binding remap); the
  anti-bruteforce delay of `ext/token` is live — every reply after the
  JSON parse (401 / 406 / 500 / 200) ≥ 500 ms, ≥ 1500 ms after more than
  three failures; 400 / 403 / 409 are neither delayed nor counted (OAS
  1440-1444).
- **Deliberate non-use** — the optional login-eJWT `ctx` claim is never
  sent; the challenge `lbl` is parsed for diagnostics only; `ext/init`'s
  alternate scope `system:config` is never requested (the SDK uses
  `auth:ext:pair`).

## system — 23 paths / 26 operations: 11 bound, 12 in BACKLOG

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| GET | `/api/system/status` | 1545 | All | BOUND | `ehem_system_status` (also the `ehem_device_init` 409 probe) | REQ-SYS-001 |
| GET | `/api/system/version` | 1623 | All | BOUND | `ehem_system_version`, `ehem_system_check_firmware` | REQ-SYS-002, REQ-SYS-015 |
| GET | `/api/system/selftest` | 1700 | All | BOUND | `ehem_system_selftest` | REQ-SYS-007 |
| GET | `/api/system/checkin` | 1801 | All | BOUND | `ehem_system_checkin` (leg 1 of the relay); the automatic recoveries | REQ-SYS-003, REQ-SYS-006, REQ-NET-005, REQ-AUTH-004, REQ-AUTH-005 |
| POST | `/api/system/checkin` | 1872 | All | BOUND | `ehem_system_checkin` (leg 3) | REQ-SYS-003, REQ-SYS-006, REQ-NET-005 |
| GET | `/api/system/config` | 2039 | All | BOUND | `ehem_system_config` | REQ-SYS-004 |
| POST | `/api/system/config` | 2155 | All | BOUND — the `tls` and `wipeout` writes (note below) | `ehem_system_config_install_cert`, `ehem_tls_recover`, `ehem_system_wipeout` | REQ-SYS-004, REQ-SYS-013, REQ-SYS-014, REQ-SYS-022 |
| GET | `/api/system/config/attestation` | 2562 | All | BOUND | `ehem_system_attestation` | REQ-SYS-011 |
| POST | `/api/system/config/attestation` | 2690 | All | BOUND (2.0.0) | `ehem_system_attest`, `ehem_attest_params_init`, `ehem_attest_token_free` | REQ-SYS-019 |
| GET | `/api/system/config/attestation/{nonce}` | 2892 | All | BOUND (2.0.0) | `ehem_system_attestation_nonce` | REQ-SYS-018 |
| POST | `/api/system/config/provisioning` | 2969 | PPA | DEFERRED-BACKLOG | — BACKLOG item 3 (factory secure-element certificate write) | — |
| GET | `/api/system/upgrade/usbmode` | 3083 | All | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| GET | `/api/system/upgrade/check_fw` | 3140 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| GET | `/api/system/upgrade/install_fw` | 3219 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| GET | `/api/system/upgrade/check_ui` | 3266 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| GET | `/api/system/upgrade/install_ui` | 3351 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| GET | `/api/system/upgrade/install_bl` | 3404 | DIAG (PPA) | DEFERRED-BACKLOG | — BACKLOG item 1; DIAG builds only, so item 4's constraint applies | — |
| POST | `/api/system/upgrade/upload_fw` | 3472 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| POST | `/api/system/upgrade/upload_ui` | 3588 | PPA | DEFERRED-BACKLOG | — BACKLOG item 1 | — |
| POST | `/api/system/upgrade/upload_bootldr` | 3670 | DIAG (PPA) | DEFERRED-BACKLOG | — BACKLOG item 1; DIAG only (item 4's constraint) | — |
| GET | `/api/system/upgrade/erase_cut/{us}` | 3768 | DIAG | DEFERRED-BACKLOG | — BACKLOG item 1; DIAG only (item 4's constraint) | — |
| GET | `/api/system/upgrade/res_stat` | 3813 | DIAG | DEFERRED-BACKLOG | — BACKLOG item 1; DIAG only (item 4's constraint) | — |
| GET | `/api/system/reboot` | 3859 | All | BOUND | `ehem_system_reboot` | REQ-SYS-005 |
| GET | `/api/system/shutdown` | 3909 | All | BOUND | `ehem_system_shutdown` | REQ-SYS-008 |
| GET | `/api/system/defrag/check` | 3947 | All | BOUND (2.0.0) | `ehem_system_defrag_check`, `ehem_defrag_report_free` | REQ-SYS-016 |
| GET | `/api/system/defrag/start` | 4017 | All | BOUND (2.0.0) | `ehem_system_defrag_start` | REQ-SYS-017 |

What firmware 1.3.1 changed on the bound routes:

- **`POST /api/system/config`** — the SDK sends exactly two writes: the
  `tls` sub-object (`ehem_system_config_install_cert`, the chain
  canonicalised — CR / LF / space removed, then strict base64 —, and the
  install step of `ehem_tls_recover`) and `wipeout`
  (`ehem_system_wipeout(ctx, mode)`: `{"wipeout":true}` classic, or
  `{"wipeout":"factory"}`, REQ-SYS-022). A 1.3.1 wipe also runs in an FLS
  state and over `http://` (the upgrade path, OAS 452-463); a PPA classic
  wipe keeps the `/tmp` TLS files (OAS 46, 540-543); verified attended on
  the hosted virtual HEM and by disposable-class tests on a module the run
  created (REQ-TEST-007 rev 3); not run on a physical 1.3.x device
  (KNOWN-ISSUES.md, "SDK 2.0.0"). The other writes — `user`, `email`,
  `origin`, the option booleans, `storage_*`, `userkey*`, `gen_csr` — stay
  unbound: no consumer requirement needs device administration; the passphrase change
  (`userkey` with the 1.3.1 proof of the current password, OAS 490-496) is
  BACKLOG item 13, the rest BACKLOG candidates. The POST reply's `csr` /
  `genuine` are not parsed (tolerant policy).
- **status** — new `keystore`, `logger`, `defrag` fault strings and the
  CC-mode mask; `storage` is `"<sectors-1>:<rw|ro|->"` (REQ-SYS-001). The
  soft brick answers 503 on every route but check-in (→ `EHEM_ERR_STATE`).
- **version** — `fwc` / `blc` added; `fw_major` / `fw_minor` / `fw_patch`
  parsed from `fwv`; `ehem_system_check_firmware` refuses below 1.3.0
  (REQ-SYS-002, REQ-SYS-015). The bootloader group stays conditional.
- **config GET** — `devid` removed in 1.3.0 (OAS 2062, 437; gone from
  `ehem_config_info`); new `policy`, `eid_sign`, `http_option_dosprot_mode`
  exposed; required core = `hostname` + `user` (REQ-SYS-004). Still not
  parsed: `spk`, `nonce` (single-use, minted per call).
- **selftest** — exact `system:config` enforced; the 1.3.1 `cc_mode`,
  `fls_raw` and per-test booleans; 409 while a run is in progress
  (REQ-SYS-007).
- **check-in** — 409 while software is installed or the disks are
  formatted (OAS 1800-1872); 1.3.1 stores a renewed certificate the cloud
  delivers and serves it after a reboot (OAS 1935-1949), so
  `cert_updated` is true only for `newcrt` "OK" and the REQ-NET-005
  recovery says what leg 3 answered (REQ-SYS-003, REQ-NET-005). A check-in
  that moves the clock by more than 60 s is audited as `RTC_SET` (OAS
  514-516).
- **attestation** — every build answers (EPA since DEV-505), `csr` is
  standard base64 DER (`csr_b64`), the `genuine` SIG is raw `r || s`
  (REQ-SYS-011); the nonce form binds a caller challenge (REQ-SYS-018);
  the POST returns a signed JWT with optional key proof of possession,
  passed through verbatim (REQ-SYS-019; verification helpers: BACKLOG
  item 13). Scope narrowing (documented-or-stricter, deliberate): the GET
  forms request `system:config` although the device checks no scope on an
  initialised device (REQ-SYS-011); the POST is an any-token call without
  `kid`, `keymgmt:use:<kid>` with one (decision D11).
- **reboot / shutdown** — every reboot invalidates every token of every
  user (the per-boot session key, OAS 216-221); both drop the context's
  token cache. 409 while an install or a disk format runs.
- **defrag** — the key storage is append-only until a reclaim; `check` is
  a dry run, `start` reboots and rewrites (202), 409 in an FLS state, 503
  when the reclaim buffers cannot be allocated (OAS 3946-4120, 357;
  REQ-SYS-016, REQ-SYS-017).

## keymgmt — 11 paths / 11 operations, all bound

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| GET | `/api/keymgmt/list` | 4123 | All | BOUND | `ehem_key_list` (offset 0, limit 0, `flags` 0 — the bare path) | REQ-KEY-001 |
| GET | `/api/keymgmt/list/{offset}` | 4237 | All | BOUND | `ehem_key_list` (offset > 0, limit 0) | REQ-KEY-001 |
| GET | `/api/keymgmt/list/{offset}/{limit}` | 4283 | All | BOUND | `ehem_key_list` (limit > 0); every page of `ehem_key_list_all` | REQ-KEY-001 |
| GET | `/api/keymgmt/list/{offset}/{limit}/pubkey` | 4332 | All | BOUND (2.0.0) | `ehem_key_list` / `ehem_key_list_all` with `EHEM_KEY_LIST_PUBKEY` | REQ-KEY-010 |
| POST | `/api/keymgmt/search` | 4412 | All | BOUND | `ehem_key_search`, `ehem_key_search_all` (`ehem_key_search_params`: pattern, match, `type`, `mode`, `with_pubkey`) | REQ-KEY-002, REQ-KEY-011 |
| GET | `/api/keymgmt/get/{kid}` | 4547 | All | BOUND | `ehem_key_get`, `ehem_key_details_free` | REQ-KEY-003 |
| DELETE | `/api/keymgmt/delete/{kid}` | 4651 | All | BOUND | `ehem_key_delete` | REQ-KEY-004 |
| POST | `/api/keymgmt/create` | 4731 | All | BOUND | `ehem_key_create` (`ehem_key_create_params`; the stored record through `record_out`) | REQ-KEY-005, REQ-KEY-012 |
| POST | `/api/keymgmt/update` | 4884 | All | BOUND | `ehem_key_update` (`ehem_key_descr_op`) | REQ-KEY-007 |
| POST | `/api/keymgmt/import` | 5010 | All | BOUND | `ehem_key_import` (`ehem_key_import_params`) | REQ-KEY-008 |
| POST | `/api/keymgmt/derive` | 5133 | All | BOUND | `ehem_key_derive` (`ehem_key_derive_params`) | REQ-KEY-009, REQ-KEY-012 |

Every keymgmt route is HTTPS only (418 over plain HTTP — refused locally on
an `http://` context, REQ-NET-007). What firmware 1.3.1 changed:

- **Records and statuses** — the status clean-up (OAS 434-435): an unknown
  KID is 404 (was 406), 406 is a storage failure, 409 a state conflict
  (full, duplicate, read-only system record); no 404 → empty-page remap on
  search any more — a filter that fits nothing is an empty 200 page
  (REQ-API-013, REQ-KEY-002). `get` returns the list-style record: the
  flag-set `type`, `label`, `created`, `updated`, `descr`, and `pubkey` or
  `der` (OAS 4546-4600; REQ-KEY-003). The list reply's `listed` counts the
  slots the device walked; the SDK exposes it as `ehem_key_page.slots`
  beside `deleted` / `invalid` and walks by it (REQ-KEY-001).
- **Limits and reserved values** — label 1..64 bytes, descr ≤ 128, search
  pattern 1..128, an imported public key ≤ 2592 B with exact per-type
  lengths and point checks (OAS 5009-5025, 5101-5117); the `descr` prefix
  `EXTAID` is reserved for pairing records (OAS 478-483) — all checked
  before any I/O (REQ-KEY-005, REQ-KEY-008, REQ-KEY-007). Importing the
  same public key twice is 409 → `EHEM_ERR_STATE`.
- **Vocabulary** — the 24 creatable types (`SHA1`, the OTP seed, is new),
  the six mode literals incl. `ECDH_RAW` (DEV-520, OAS 472-477) and `HPKE`,
  the `PQC` role bit; `EHEM_KEY_FAMILY_HMAC_SHA1` appended (REQ-KEY-005,
  REQ-KEY-006). `keymgmt/import` refuses `ECDH_RAW` / `HPKE` (400).
- **`update`** — per field: an absent `label` / `descr` is kept, `descr`
  `""` removes it, neither field is 400 (OAS 478-483, 4891-4897;
  `ehem_key_update` with `EHEM_KEY_DESCR_KEEP` / `_SET` / `_REMOVE`,
  REQ-KEY-007). The 1.2.2 whole-record rewrite is history.
- **`derive`** — redesigned: HKDF-SHA512 with `hkdf_salt` and info
  `"encedo-derive:v1:<type lowercase>"`, reproducible off the device, an
  HMAC parent without a peer, a repeat is 409 (OAS 5136-5170;
  REQ-KEY-009).
- **Public keys in replies and the stored record** — `list/…/pubkey` and
  the search `return_pubkey` work only with the device policies
  `pubkey_in_list` / `pubkey_in_search` (without them the reply is the plain
  one); `create` / `derive` return the stored record (REQ-KEY-010 … 012).
- **Search auth surface deliberately unused** — the unauthenticated
  `^pattern` search (device option `allow_keysearch`) is BACKLOG item 13;
  the alternate scopes `keymgmt:list` / `auth:ext:pair` are never
  requested (the SDK uses `keymgmt:search`). `get` accepts `keymgmt:get`,
  `keymgmt:gen` or `keymgmt:use:<kid>` (OAS 4560-4563); the SDK requests
  `keymgmt:use:<kid>`, so one bearer serves get and every crypto call on
  that key.

## crypto — 21 paths / 21 operations: 20 bound, 1 deliberately unbound

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| POST | `/api/crypto/hmac/hash` | 5296 | All | BOUND | `ehem_hmac` | REQ-OPS-005 |
| POST | `/api/crypto/hmac/verify` | 5438 | All | BOUND | `ehem_hmac_verify` | REQ-OPS-005 |
| POST | `/api/crypto/hmac/otp` | 5573 | All | BOUND (2.0.0) | `ehem_otp_generate`, `ehem_otp_verify` (`ehem_otp_params`) | REQ-OPS-012 |
| POST | `/api/crypto/exdsa/sign` | 5736 | All | BOUND | `ehem_sign` | REQ-OPS-001 |
| POST | `/api/crypto/exdsa/verify` | 5865 | All | BOUND | `ehem_verify` | REQ-OPS-003 |
| POST | `/api/crypto/cipher/encrypt` | 5989 | All | BOUND | `ehem_encrypt` (`ehem_derive_args`) | REQ-OPS-006 |
| POST | `/api/crypto/cipher/decrypt` | 6145 | All | BOUND | `ehem_decrypt` | REQ-OPS-006 |
| POST | `/api/crypto/cipher/wrap` | 6294 | All | BOUND | `ehem_wrap` | REQ-OPS-009 |
| POST | `/api/crypto/cipher/unwrap` | 6436 | All | BOUND | `ehem_unwrap` | REQ-OPS-009 |
| POST | `/api/crypto/ecdh` | 6576 | All | BOUND | `ehem_ecdh` (raw or hashed), `ehem_ecdh_hkdf` (`hkdf_args`) | REQ-OPS-004, REQ-OPS-013 |
| POST | `/api/crypto/kdf` | 6740 | All | BOUND (2.0.0) | `ehem_kdf` | REQ-OPS-011 |
| GET | `/api/crypto/random` | 6873 | All | UNBOUND-DELIBERATE | — the default form (32 bytes) of the prefix route `/api/crypto/random*` (OAS 6880-6882): `ehem_random` always sends `/{n}`, so every reply has a length to check; `ehem_random(ctx, buf, 32)` is the equivalent | (REQ-OPS-010) |
| GET | `/api/crypto/random/{n}` | 6937 | All | BOUND (2.0.0) | `ehem_random` | REQ-OPS-010 |
| POST | `/api/crypto/pqc/mlkem/encaps` | 7007 | All | BOUND | `ehem_mlkem_encaps` | REQ-OPS-007 |
| POST | `/api/crypto/pqc/mlkem/decaps` | 7094 | All | BOUND | `ehem_mlkem_decaps` | REQ-OPS-007 |
| POST | `/api/crypto/pqc/xwing/encaps` | 7172 | All | BOUND (2.0.0) | `ehem_xwing_encaps` | REQ-OPS-014 |
| POST | `/api/crypto/pqc/xwing/decaps` | 7257 | All | BOUND (2.0.0) | `ehem_xwing_decaps` | REQ-OPS-014 |
| POST | `/api/crypto/hpke/seal` | 7334 | All | BOUND (2.0.0) | `ehem_hpke_seal` (`ehem_hpke_params`, `ehem_hpke_params_init`, `ehem_hpke_sealed_free`) | REQ-OPS-015 |
| POST | `/api/crypto/hpke/open` | 7489 | All | BOUND (2.0.0) | `ehem_hpke_open` (`ehem_hpke_opened_free`) | REQ-OPS-016 |
| POST | `/api/crypto/pqc/mldsa/sign` | 7591 | All | BOUND | `ehem_mldsa_sign` | REQ-OPS-008 |
| POST | `/api/crypto/pqc/mldsa/verify` | 7706 | All | BOUND | `ehem_mldsa_verify` | REQ-OPS-008 |

Every crypto route is HTTPS only (REQ-NET-007 refuses an `http://` context
locally) and, except `random` and the HPKE seal to an external public key
(the any-token rule, decision D11), needs exactly `keymgmt:use:<kid>` —
X-Wing encaps / decaps and an HPKE `kid` + `ext_kid` (X-Wing pair)
recipient the two-value set `keymgmt:use:<kid> keymgmt:use:<ext_kid>`. What
firmware 1.3.1 changed:

- **Verify results** — `exdsa/verify`, `hmac/verify`, `mldsa/verify` (and
  `hmac/otp` in verify mode) answer 200 with `"verified": false` for an
  invalid input (OAS 339); the SDK reads the member — `EHEM_OK` /
  `EHEM_ERR_VERIFY_FAILED` / `EHEM_ERR_PROTOCOL` (fail closed) — REQ-OPS-003,
  REQ-OPS-005, REQ-OPS-008, REQ-OPS-012.
- **ECDSA** — raw `r || s` in and out (OAS 436); the `det` flag
  (`EHEM_SIGN_DETERMINISTIC`) and the prehashed `ECDSA` alg (REQ-OPS-001,
  REQ-OPS-003); `ehem_key_type_info.sig_len` is the exact length
  (REQ-KEY-006). A NIST key without the `ExDSA` mode is 400 (was 406).
- **Cipher / wrap** — the ECDH-derived key or KEK is HKDF-SHA512 with
  `hkdf_ctx` + `hkdf_salt` (the 1.x `ctx` field is ignored by 1.3.x) and the
  labels `"encedo-encrypt:v1:<alg>:"` / `"encedo-wrap:v1:aes<bits>:"`
  (OAS 497-501); a caller context starting with `encedo-` is 400 (OAS
  385-387) — refused locally; a stored AES key must match the alg size
  (OAS 497-498); GCM IV 12 B (16 accepted on decrypt), ChaCha20-Poly1305
  with an AES256 key, `aad` ≤ 256 B (GCM / ChaCha only), ECB compiled out;
  unwrap input up to 2064 B (REQ-OPS-006, REQ-OPS-009). RFC 3394 alignment
  stays device-side (lead decision L7).
- **ECDH** — raw Z at full length (32 / 48 / 66 / 56 B) only with the
  device policy `raw_ecdh_enabled` or a key created with mode `ECDH_RAW`
  (403 otherwise, with a hint in the detail; OAS 380-384, 472-477); a peer
  of another curve family is 400; the HKDF derivations (`hkdf_args`, up to
  8 outputs) are `ehem_ecdh_hkdf` — `ehem_ecdh` refuses the `HKDF-*` algs
  (REQ-OPS-004, REQ-OPS-013).
- **ML-KEM** — the decaps reply's `alg` is reliable (a required enum, OAS
  12486-12491); a ciphertext of the wrong size is 400 (the SDK refuses a
  `ct_len` other than 768 / 1088 / 1568 locally, lead decision L9); encaps
  works on imported and `HPKE`-mode keys (REQ-OPS-007).
- **ML-DSA** — the `mode` parameter (pure, HashML-DSA-SHA256/384/512,
  ML-DSA-mu), verify on imported public keys, the 30 s signing lock (409 →
  `EHEM_ERR_STATE`, OAS 502) against the 30 s default request timeout, and
  the 7300 B body limit for long messages (REQ-OPS-008, REQ-NET-007).
- **New** — `crypto/random` (device DRBG, replaces the 1.x IV harvest,
  REQ-OPS-010), `crypto/kdf` (HKDF / SP 800-108 from a stored HMAC key,
  REQ-OPS-011), `hmac/otp` (HOTP / TOTP, REQ-OPS-012), X-Wing on an
  MLKEM768 + CURVE25519 key pair with a two-value scope set (REQ-OPS-014),
  HPKE seal / open (RFC 9180 Base mode; the 403 detail of a `kid`
  recipient names both causes — lead decision L18; REQ-OPS-015,
  REQ-OPS-016).
- **Secret wire buffers** — every request or reply that carries secret
  material is wiped before the memory is released and never copied into
  `device_payload` (REQ-API-014).

## storage — 4 paths / 4 operations: 2 bound, 2 deliberately unbound

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| GET | `/api/storage/lock` | 7803 | PPA | BOUND | `ehem_storage_lock` | REQ-SYS-010 |
| GET | `/api/storage/unlock` | 7867 | PPA | BOUND | `ehem_storage_unlock` | REQ-SYS-010 |
| GET | `/api/storage/unlock/rw` | 7920 | PPA | UNBOUND-DELIBERATE | — the disk and the write mode come from the token scope `storage:disk<N>[:rw]` (the one prefix-matched scope, OAS 618), which `ehem_storage_unlock(ctx, disk, writable)` requests; the `/rw` suffix only re-asserts it (403 without `:rw`) — a Manager-side narrowing (recorded in `src/proto_storage.c`) | (REQ-SYS-010) |
| GET | `/api/storage/unlock/ro` | 7956 | PPA | UNBOUND-DELIBERATE | — the same: the read-only form of the scope already selects it | (REQ-SYS-010) |

Firmware 1.3.1: disks 0..1 on release builds (disk 2 only on DEBUG builds —
refused client-side); a disk / mode / role refusal is 403 →
`EHEM_ERR_SCOPE_DENIED` (was 406); `lock` works in an FLS state, `unlock`
is 409 there; an FLS state or a USB bus reset locks disk 1 (OAS 7802-7917,
503-506; REQ-SYS-010). The 1.2.2 uninitialised-`sub` undefined behaviour
is fixed (firmware `api_storage.c:54`, `:166`; KNOWN-ISSUES history).

## logger — 6 paths / 6 operations: 5 bound, 1 deliberately unbound

| Method | Path | OAS | Build | Disposition | SDK symbol(s) | REQ |
|---|---|---|---|---|---|---|
| GET | `/api/logger/key` | 7989 | All | BOUND | `ehem_logger_key`, `ehem_logger_key_free`; the proof checked locally by `ehem_logger_key_verify` (no I/O) | REQ-SYS-009, REQ-SYS-021 |
| GET | `/api/logger/key/{nonce}` | 8048 | All | BOUND (2.0.0) | `ehem_logger_key_challenge` | REQ-SYS-020 |
| GET | `/api/logger/list` | 8088 | PPA | UNBOUND-DELIBERATE | — the first page; `ehem_logger_list` always sends an offset (`/list/0` is the same page), so the call has one shape for every page | (REQ-SYS-009) |
| GET | `/api/logger/list/{offset}` | 8151 | PPA | BOUND | `ehem_logger_list` (limit 0 = the device default), `ehem_logger_page_free` | REQ-SYS-009 |
| GET | `/api/logger/list/{offset}/{limit}` | 8190 | PPA | BOUND (2.0.0) | `ehem_logger_list` (limit > 0) | REQ-SYS-009 |
| GET | `/api/logger/{file}` | 8230 | PPA | BOUND | `ehem_logger_get`, `ehem_logger_file_free` | REQ-SYS-009 |
| DELETE | `/api/logger/{file}` | — (OAS 277: the `logger:del` scope exists, no route) | — | DEFERRED-MFW | — the handler exists, its dispatch is still commented out at tag 1.3.1 (firmware `api.c:2629-2633`); not in the OAS `paths:`, so outside the 89 | (REQ-SYS-009) |

Firmware 1.3.1: `nonce_signed` covers the label `encedo-logger-key:v1:`
followed by the nonce (OAS 512-513; `EHEM_LOGGER_KEY_PROOF_LABEL`,
REQ-SYS-021); the challenge form signs a caller nonce of 32..64 B
(REQ-SYS-020); the list has a limit and the statistics `offset`, `listed`,
`oldest` / `newest` / `current` (OAS 8087-8227); a file id is exactly 8 hex
digits, the open session file is 409 → `EHEM_ERR_STATE` (was 406); a file
is audit-log format v2 — a header line, per-file signing key, every line
signed (OAS 8239-8268) — returned verbatim (an offline v2 verifier is
BACKLOG item 13). Every call needs `logger:get`.

## diag — 17 paths / 17 operations, all in BACKLOG

| Method | Path | OAS | Build | Disposition |
|---|---|---|---|---|
| GET | `/api/diag/test` | 8343 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/test_trng` | 8376 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/wipe_config` | 8412 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/test_b64` | 8440 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/policy_corrupt/{slot}` | 8478 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/hang` | 8528 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/fault` | 8552 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/break_kat` | 8578 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/break_temp` | 8602 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/break_trng` | 8628 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/break_tls` | 8663 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/disable_selftest` | 8686 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/corrupt_repo/{address}` | 8709 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/tear_delete/{address}/{words}` | 8751 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/chain_break/{address}` | 8801 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/cfg_tear/{mode}` | 8846 | DIAG | DEFERRED-BACKLOG (item 4) |
| GET | `/api/diag/memdump/{address}/{length}` | 8901 | DIAG | DEFERRED-BACKLOG (item 4) |

DIAG builds only (R&D; release images answer 404): unauthenticated
diagnostic and fault-injection routes, several destructive. BACKLOG item 4
keeps the design constraint — no diag support in the production library.

## Firmware-pending surface (MFW) re-swept at 1.3.1

Re-swept at STEP-M14-270 against the firmware source at tag `1.3.1`
(ARCHITECTURE.md §11 MFW):

- `DELETE /api/logger/{id}` — still not routed (firmware `api.c:2629-2633`);
  the `logger:del` scope is valid but unused (OAS 277). DEFERRED-MFW.
- `POST /api/keymgmt/list` (Encedo Manager's "extended version") — still
  absent: the OAS has GET only (OAS 4122). DEFERRED-MFW.
- `system/health` — declared in `api.h:126-127`, never routed.
  DEFERRED-MFW.
- `stream/*` and `x509/*` — still commented out of the route table
  (firmware `api.c:1858-1862`, `2240-2266`, `2474-2482`, `2502-2509`,
  `2620-2624`); the x509 scopes are rejected (OAS 410). DEFERRED-MFW.
- `misc/rnd` — **closed**: superseded by `GET /api/crypto/random[/<n>]`
  (OAS 6872, 6936), bound by `ehem_random` in 2.0.0 (REQ-OPS-010).

## History (SDK ≤ 1.2.1, firmware 1.2.2)

STEP-M9-010 (2026-08-06) built the 1.x record against the pages of the
encedo-hem-api-doc repository (firmware 1.2.2 era) — keymgmt 8 pages,
crypto 13, auth 7, system 14 (8 bound, 6 parked in BACKLOG), logger and
storage 6, the device-options concept page, a cross-check of the doc
repository's README / FIRMWARE_NOTES (52 endpoints, no orphans) and the 28
entries of its three discrepancy registries — and re-checked it for 1.1.0
(M10: `auth/init` and the `wipeout` write bound), 1.2.0 and 1.2.1 (no
change). The full text is in git history (`git show
v1.2.1:docs/COVERAGE.md`). What it recorded and where it stands on 1.3.1:

- **Doc-vs-device conflicts of firmware 1.2.2** — the update whole-record
  rewrite, the derive output not reproducible, the dead 70-byte import cap
  and the duplicate-import 406, the HKDF info strings `"encedo-aes"` /
  `"encedo-kek"`, the raw ECDH truncated to 32 bytes, the decaps `alg`
  echo, the mldsa-verify raw status, the search 404 on no match, the
  pipe-delimited log format, the storage uninitialised-`sub` caution: each
  is fixed or redesigned in 1.3.x (the sections above; KNOWN-ISSUES.md
  "History").
- **Upstream doc-fix candidates of the doc repository** (the 66 vs 67-byte
  compressed P-521 peer cap, status `tts` typed Number, `token.md`'s stray
  `cfg` 400 row, `update.md`'s omitted-`descr` text) — moot: the doc
  repository is history since M14 (REQUIREMENTS-MANAGEMENT.md §8). The SDK
  keeps the 67-byte compressed-point bound (`EHEM_ECDH_PUBKEY_MAX` and the
  derive peer check).
- **Two SDK defects found by that sweep** (the version parser's hard
  `blv`, a dead `repo_stats` block in status) were fixed at STEP-M9-015;
  the fixes stand.
- **Deliberately unbound in 1.x and still so** — the general config writes,
  the storage `/ro` / `/rw` URL variants, the anonymous search; the
  firmware-pending list (MFW) is re-swept above.
