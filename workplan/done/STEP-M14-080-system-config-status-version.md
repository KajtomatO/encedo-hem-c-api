---
id: STEP-M14-080
title: "System status / version / config on 1.3.1 — devid removed, policy / eid_sign / dosprot / cc_mode / logger / defrag / keystore / fwc / blc parsed, EHEM_FLS_* and EHEM_POLICY_* constants, ehem_system_check_firmware, install-cert canonicalises a wrapped chain"
milestone: M14
implements: ["REQ-SYS-001", "REQ-SYS-002", "REQ-SYS-004", "REQ-SYS-015", "REQ-TEST-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["130d7fd", "5008dc6"]   # start; the implementation (status / version / config on 1.3.1, the policy and FLS constants, ehem_system_check_firmware, canonical certificate chains); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), tests/unit/test_system.c 24/24 (`verifies: REQ-SYS-001, REQ-SYS-002, REQ-SYS-015, REQ-API-005`): status — test_status_oas_ppa (OAS 1581-1590 + a repo_stats object and an unknown array, ignored; storage `7811071:rw` / `7811071:-`, ts / time, has_cc_mode true / 0, every conditional member absent, one GET /api/system/status without Authorization), test_status_oas_epa_fresh (OAS 1591-1602: inited / https present false, hostname, no storage, integer temp), test_status_fault_fields (logger `queue`, defrag `service`, keystore `broken`, format `done`, cc_mode 3, fls_state = EHEM_FLS_REMOTE_LOCK | EHEM_FLS_INTEGRITY, storage `0:-`, fw_upgrade true, tts false), test_fls_constants (0x01 … 0x80), test_status_minimal_optionals_absent (the new members NULL / has_cc_mode false), test_status_missing_required, test_status_503_soft_brick (STATE, 503, no payload, no Authorization), the 500 / transport / malformed cases; version — test_version_oas_ppa (OAS 1662-1673: fwc set, blc NULL, fw 1/3/1), test_version_with_blc (blc parsed, an unknown member ignored), test_version_oas_epa (OAS 1674-1680: blv / blk / bls / blc / fwc / uis NULL), test_version_no_footer_keys (no fwk / fws), test_version_fw_numbers (15 fwv rows: v1.3.1, -sim, v1.3.2-sim, -DIAG-DEBUG, v1.2.2-DIAG, v1.3.0, v10.20.30, a bare v2.0.0, the last of two tokens; -1/-1/-1 with EHEM_OK for garbage, `… v1.3`, empty, `v1.3.1x`, a 'v' after a letter, a 10-digit run), test_version_missing_required; check_firmware — test_check_firmware_supported (v1.3.0, v1.3.1, -DIAG, -DIAG-DEBUG, -sim, v1.3.2-sim, v1.4.0, v2.0.0 → OK, *out set, exactly one GET /api/system/version without Authorization), test_check_firmware_out_and_null_out (*out 1/3/1 + fwc; out NULL OK, leak-free), test_check_firmware_too_old (v1.2.2-DIAG, v1.2.2 → UNSUPPORTED, detail `device firmware v1.2.2 is not supported by encedo-hem 2.x (requires v1.3.0 or newer; encedo-hem 1.2.1 supports 1.2.x); fwv '…'`, http_status 200, *out NULL; v0.9.9 with out NULL), test_check_firmware_unparseable (garbage, `Encedo nGINE FW v1.3`, empty → PROTOCOL `cannot read a firmware version from '<fwv>'`, *out NULL), test_check_firmware_failures_pass_through (NULL ctx → ARG, *out NULL, 0 requests; UNREACHABLE; no fwv → PROTOCOL; 503 → STATE; *out NULL each), test_check_firmware_expired_cert_recovery (added at the review fix: an expired device certificate with the recovery on → 5 requests — the version GET, the three check-in legs, the GET again on a fresh connection, no Authorization — and OK with fw 1/3, ehem_cert_refreshed true; with no_auto_checkin → the one GET, NETWORK, *out NULL), test_no_automatic_firmware_probe (0 requests after ehem_ctx_create and ehem_login, a status call sends exactly its own GET)."
    - "2026-11-27, unit, tests/unit/test_config.c 31/31 (`verifies: REQ-SYS-004`, the header list updated): test_config_get_full (the OAS `ppa` example, OAS 2078-2104, no devid: every member incl. eid_sign, policy 0x1, dosprot 0; the bearer on the GET), test_config_get_epa (OAS 2105-2127: policy [] → has_policy true / 0, dosprot 2, the PPA-only members absent), test_config_devid_ignored, test_config_get_minimal (hostname + user only → OK; has_policy false, eid_sign NULL, has_http_dosprot_mode false), test_config_missing_required (`'user'`, then `'hostname'` named), test_config_policy_variants (all three → 0x7; an unknown name + pubkey_in_list → 0x4; [42, pubkey_in_search] → 0x2; [] → true / 0; a string → has_policy false), test_policy_constants (0x1u / 0x2u / 0x4u), test_config_calls_declare_system_config (a 403 on the GET and on the install → SCOPE_DENIED naming `declared scope 'system:config'`), test_config_get_409_state (empty 409 → STATE, 409, no payload); install-cert — test_install_cert_body_and_flags / _no_reboot_and_null_out (strict fixtures `VEVTVENFUlQ=` / `Q1JU` replace the 1.x `TESTCERTB64` / `C`, which are not strict base64), test_install_cert_wrapped_chain_canonicalised (the leaf fixture wrapped every 64 chars with CR LF + space, a leading space, a trailing LF → body exactly `{tls:{crt:<the unwrapped chain>}}` (JSON)), test_install_cert_not_strict_refused (`Zg=`, `Zh==`, `Zg`, `Z-==`, a trailing tab, `!`, an inner `=`, empty, CR / LF / space only → ARG, http_status 0, `install-cert:` detail, 0 requests — no login either), test_install_cert_oversized_refused (a 7300-char strict chain → ARG `… 7300 B`, 0 requests — the REQ-NET-007 pre-check), test_install_cert_400_validator (empty 400 → ARG, 400, `rejected input`, device_payload NULL), test_install_cert_409_and_500 (empty 409 → STATE without payload; `{updated:false}` 409 → STATE with it; 500 → DEVICE); the reboot / wipeout / selftest / attestation / shutdown / tls-recover cases unchanged and green."
    - "2026-11-27, unit, tests/unit/test_cert.c 5/5 — new test_inspect_wrapped_chain (the leaf fixture wrapped with CR LF + space reads the same serial / CN / validity; a tab in place of a CR → PROTOCOL; CR / LF / space only → PROTOCOL `empty`) (`verifies: REQ-SYS-004` added to the file header; the function's own tag names REQ-SYS-004 and REQ-SYS-006); tests/unit/test_ejwt.c 6/6 — new test_b64_std_strict_check (accepted `Zg==`, `Zm8=`, `Zm9v`, `Zm9vYg==`, `Zm9vYmE=`, `Zm9vYmFy`, `////`, `+/+/`, `AAAA`, `AA==`, each also decodable; refused `Zh==`, `Zm9=`, `Zg`, `Zg=`, `Z-==`, `Z_==`, `Zg==\\n`, `Zg ==`, `Z\\r\\ng==`, `Zg=a`, `Zg==Zg==`, `=Zg=`, `Z===`, `====`, `Zm9v!A==`, empty, NULL, n 0, an embedded NUL; `n` bounds the check; every encoder output of 1..7 bytes is canonical) (`verifies: REQ-SYS-004` added)."
    - "2026-11-27, verification matrix on the final tree: `./dev ci` — gcc 40/40, clang 40/40; `./dev ci --openssl` — gcc 40/40, clang 40/40; `./dev test asan` 40/40 (ASan / LSan clean, incl. the out-NULL check_firmware path and every new free); on every leg the gates export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed; no compiler warning in any log (scratchpad step-m14-080/final/ci.log, ci_openssl.log, asan.log). The first build after the struct change failed exactly where 1.x code read `cfg->devid` (tests/unit/test_config.c: `has no member named 'devid'`) — rewritten. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_system.c, src/ejwt.c, src/context.c, tests/unit/test_system.c, test_config.c, test_cert.c, test_ejwt.c, tests/integration/test_config_live.c, test_system_live.c (cmocka.h from step010/mingw-inc; final/mingw.log). `nm -D` lists ehem_system_check_firmware (export_symbols with the baseline line). Re-run after the review fixes (the system.h / API-GUIDE / proto_system.c comments, the new unit case): `./dev ci` gcc 40/40, clang 40/40; `./dev ci --openssl` gcc 40/40, clang 40/40; `./dev test asan` 40/40; all seven gates Passed on every leg; 0 warnings; test_system 24/24 and test_cert 5/5 in each of the five build dirs; MinGW clean for the same nine files (scratchpad step-m14-080/fix/ci.log, ci_openssl.log, asan.log, mingw.log)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock, scratchpad step-m14-080/run_virtual.sh): test_system_live alone green, 2/2 — test_status_version_roundtrip (fw_major 1 / fw_minor 3 asserted, `hwv=PPA rev 2.2 … (1.3.1) blv=Encedo Secure Bootloader v2.0.2 fwc=(absent) blc=(absent)`; has_cc_mode asserted, the two storage entries matched `^\\d+:(rw|ro|-)$` (both `<n>:-`), `fls_state=0 cc_mode=0 logger=(absent) defrag=(absent) keystore=(absent) format=done hostname=(absent)` printed) and test_check_firmware_live (`check_firmware: OK, fwv=Encedo nGINE FW v1.3.1-sim (1.3.1)`, the out-NULL call OK). test_config_live 3/3 with EHEM_TEST_HOSTNAME unset (host name non-empty and printed, `policy=0x0 []`, instanceid and eid_sign present, dosprot 0; selftest; attestation crt leaf read through the strict chain check) and 3/3 with EHEM_TEST_HOSTNAME set to the module's configured host name (read from the unset run's log in the shell, never written to a tracked file): `== EHEM_TEST_HOSTNAME`; a control run with a wrong name failed test_config_hostname. test_checkin_live green unset and set (status OK both times; no current serial (csn) and no newcrt chain in either run — `harvest: current_serial=(absent) newcrt_chain=(absent)`). `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (265 s): 9 pass / 12 fail — test_config_live newly green; every binary that passed in the STEP-M14-030 run passes, every failing one fails first at the same line as there (test_ext_login_live `:270` = its raw-body devid probe, STEP-M14-150)."
  notes: "Public API (D5, D9, D17): include/ehem/system.h — EHEM_FLS_KAT 0x01 … EHEM_FLS_SOFT_BRICK 0x80 with the OAS meanings (shared with ehem_selftest_info, whose fls_state comments point at them); ehem_status_info gains has_cc_mode / cc_mode, logger, defrag, keystore (freed by ehem_system_status_free) and its member comments follow the 1.3.1 contract; ehem_version_info gains fw_major / fw_minor / fw_patch (after fwv), fwc (in the footer group), blc (in the bootloader group); ehem_system_check_firmware(ctx, out) declared with the range, the three outcomes, the *out rules and the no-probe rule; ehem_config_info loses devid and gains eid_sign, has_http_dosprot_mode / http_dosprot_mode, has_policy / unsigned policy; EHEM_POLICY_RAW_ECDH_ENABLED 0x1u / _PUBKEY_IN_SEARCH 0x2u / _PUBKEY_IN_LIST 0x4u (STEP-M14-140 reuses them for ehem_init_params); the config / install-cert / cert-inspect comments rewritten (nonce side effect, access, canonical chain, the device check, empty 400 → ARG, 409 → STATE, 500 → DEVICE, 403, reboot). include/ehem/ehem.h: EHEM_ERR_UNSUPPORTED's comment names the firmware check (doc only). Code (src/proto_system.c): parse_status (`implements: REQ-SYS-001`), parse_version + parse_fw_version (`implements: REQ-SYS-002`; the REQ-TEST-008 token rule, digit runs capped at 9), ehem_system_check_firmware (`implements: REQ-SYS-015`; one ehem_system_version call, PROTOCOL / UNSUPPORTED with http_status 200 since the device did answer 200), parse_config + parse_policy, canonical_chain, ehem_cert_inspect and ehem_system_config_install_cert (`implements: REQ-SYS-004`). src/ejwt.c / ejwt.h: bool ehem_b64_std_is_canonical(s, n) (non-empty, length % 4, standard alphabet, '=' only as one or two trailing pads, canonical last character; `implements: REQ-SYS-004`) — STEP-M14-150 reuses it for epk / pid. ehem_cert_inspect is now strict too (CR / LF / space removed, then the checker): an unpadded or non-canonical string that 1.x decoded is now PROTOCOL — listed in Migrating from 1.x. tests/unit/exports_baseline_2.0.txt: ehem_system_check_firmware inserted in its sorted place (the list is C-sorted); no export removed. Docs: API-GUIDE Getting-started example calls the check, a new `Firmware compatibility` section, the system index rows (EHEM_FLS_*, EHEM_POLICY_*, ehem_system_check_firmware, the 1.3.x members, config without devid, the canonical chain), six Migrating rows (devid removed, the firmware check, the new members / constants, the install-cert input and refusals, the cert-inspect input). Review fixes: the system.h and API-GUIDE check_firmware texts say the version GET goes through the expired-certificate recovery like every call (pinned by test_check_firmware_expired_cert_recovery), and the fw_major / fw_minor / fw_patch rule names the 1-to-9-digit runs (the gate's rule, which has no cap, per the proto_system.c comment); record-only revisions — REQ-SYS-004 rev 6 (ehem_cert_inspect uses the install's canonical reading, under Certificate install) and REQ-SYS-015 rev 2 (the recovery next to 'exactly one GET'), statuses unchanged. docs/FW-1.3.1-DIFFERENCES.md: three rows (status cc_mode / fault strings / storage / format; version fwc / blc absent on -sim with blv present; config without devid, policy [], eid_sign, dosprot 0, instanceid) and a run section. tests/support/integration_env.h untouched (its 1.3.x-only gate stays stricter). The `header gate` of REQ-SYS-004's criterion is the compile itself: a reference to devid no longer compiles (seen on the first build), and grep finds devid in system.h only in the comment on its removal. Not done here: encedo-hem-tool's status / config output prints devid — its pin bump (other repository) must drop it; the selftest / attestation / shutdown comments in system.h still say `409 → EHEM_ERR_DEVICE` (the STEP-M14-030 mapping made it STATE) — left to their owning steps (STEP-M14-260 attestation) or the lead. TRACE.md not regenerated and REQ statuses unchanged (the lead's)."
reopened: []
cancelled: null
---

**Goal:** `ehem_system_status`, `ehem_system_version` and
`ehem_system_config` parse firmware-1.3.1 replies — `devid` is gone (today
every config read fails with PROTOCOL "missing required field 'devid'",
baseline root cause 5), the new fields are exposed — and the new
`ehem_system_check_firmware()` returns `EHEM_ERR_UNSUPPORTED` for firmware
below 1.3.0 (D5). `ehem_system_config_install_cert` accepts a line-wrapped
chain by canonicalising it to strict base64 (D26). `test_config_live` and
`test_system_live` pass on the virtual HEM.

**Notes:**

*Public API (D5, D9, D17)* — `include/ehem/system.h`:
- `ehem_status_info` (:35-65) gains `bool has_cc_mode; int64_t cc_mode;
  char *logger; char *defrag; char *keystore;` (NULL / false when absent;
  freed by `ehem_system_status_free`). Status `fls_state` bits as
  `EHEM_FLS_KAT 0x01`, `EHEM_FLS_TRNG 0x02`, `EHEM_FLS_TEMP 0x04`,
  `EHEM_FLS_INTEGRITY 0x08`, `EHEM_FLS_MEMORY 0x10`, `EHEM_FLS_STACK 0x20`,
  `EHEM_FLS_REMOTE_LOCK 0x40`, `EHEM_FLS_SOFT_BRICK 0x80` (OAS 10073-10093;
  the names REQ-SYS-001 fixes, shared with `ehem_selftest_info`,
  REQ-SYS-007).
- `ehem_version_info` (:76-95) gains `char *fwc; char *blc; int fw_major,
  fw_minor, fw_patch;` (-1 when `fwv` does not parse).
- `EHEM_API ehem_rc ehem_system_check_firmware(ehem_ctx *ctx,
  ehem_version_info **out /* may be NULL */);` — one `GET
  /api/system/version` (no token, any state, OAS 1632-1635);
  `EHEM_ERR_UNSUPPORTED` below 1.3.0 with a detail naming the found and the
  required version (e.g. "device firmware v1.2.2 is not supported by
  encedo-hem 2.x (requires v1.3.0 or newer; encedo-hem 1.2.1 supports
  1.2.x)" — REQ-SYS-015's text); OK for 1.3.0, 1.3.1, 1.3.2-sim and newer
  minors and majors; `EHEM_ERR_PROTOCOL` quoting `fwv` when unparseable;
  `*out` set only on OK with a non-NULL `out` (NULL on every failure); NULL
  `ctx` → ARG with no I/O. No automatic probe (the FIFO fake transport would shift
  every scripted test, D5); consumers (encedo-hem-tool status / login,
  encedo-pkcs11 slot open) call it at connect.
- `ehem_config_info` (:213-241): `char *devid` removed; gains `bool
  has_policy; unsigned policy; char *eid_sign; bool has_http_dosprot_mode;
  int64_t http_dosprot_mode;`; `#define EHEM_POLICY_RAW_ECDH_ENABLED 0x1u`,
  `EHEM_POLICY_PUBKEY_IN_SEARCH 0x2u`, `EHEM_POLICY_PUBKEY_IN_LIST 0x4u`
  (D9 — shared with `ehem_init_params.policy` in STEP-M14-140, which
  includes `<ehem/system.h>` from auth.h); unknown policy names are ignored.

*Code* — `src/proto_system.c`: `parse_status` (:63-138) — tolerant, the
required set stays ctx / fls_state / uptime / temp (`cc_mode` is
OAS-required, OAS 10011, but parsed optional per ARCHITECTURE §6's tolerant
parsing — log it if the sim omits it); an integer `temp` is accepted (OAS
10070-10072). `parse_version` (:181-229) — `fwc` / `blc` optional (release
builds only; bootloader fields only with a matching footer Publisher, OAS
1644-1647); the `fwv` parse takes the last `v<major>.<minor>.<patch>` with an
optional `-suffix` (`Encedo nGINE FW v1.3.1` OAS 1666, `-DIAG`,
`-DIAG-DEBUG`, `-sim`; firmware `Firmware/src/main.h:68-78`).
`parse_config` (:563-631) — `devid` leaves the required set (:575-578) and
the struct (OAS 437, 2062-2063, firmware `api_system.c:1270`); required core
= hostname + user (both always emitted); policy array → bits (OAS
10372-10377); `eid_sign` (the same key the logger exports, firmware
`api_system.c:1282` vs `api_logger.c:410`); `http_option_dosprot_mode`
(0..4). `implements:` tags: REQ-SYS-001 parse_status, REQ-SYS-002
parse_version, REQ-SYS-004 parse_config / install-cert, REQ-SYS-015
ehem_system_check_firmware.

*Install-cert (REQ-SYS-004, D26)* — an internal strict checker `bool
ehem_b64_std_is_canonical(const char *s, size_t n)` (`src/ejwt.c` /
`ejwt.h`: length a multiple of 4, standard alphabet, `=` only at the end,
canonical last character, no whitespace — OAS 362-372) and a canonicaliser
(strip CR / LF / space, then require strict) used by
`ehem_system_config_install_cert` (`src/proto_system.c:671-725`) and
`ehem_cert_inspect` (:516; today the decoder rejects `\n`); config `tls.crt`
must be strict base64 (OAS 2459-2461); non-canonical after stripping → ARG.
STEP-M14-150 uses the same checker for epk / pid — whichever of 080 / 150
lands first adds it. Docs: a TLS-import 400 carries no body; 409 = busy incl.
the disk format; an oversized chain is ARG before sending (the 7300 B
pre-check of STEP-M14-030).

*Headers* — system.h :35-115, :209-277 rewritten: status storage strings
`<sectors-1>:<rw|ro|->` PPA only, `0:-` before the card is mapped (OAS
546-547, 10056-10062); `format` PPA-only (`status1`..`status9`, `done`);
`inited` / `tts` only ever false, `fw_upgrade` only true, `https` only on a
plain-HTTP connection; `hostname` omitted
when the Host header starts with it (OAS 1566-1568); `fwk` = the footer
X25519 ApplicationPublicKey; `instanceid` = the device identity, present
only when initialised (OAS 10333-10339); every config GET mints a
single-use nonce (OAS 2057-2058); the "deliberately not surfaced" note
(:209-211) narrowed to spk / nonce.

*Harness* — `tests/support/integration_env.h` keeps its own 1.3.x string
gate (REQ-TEST-008 is stricter than `ehem_system_check_firmware`, which
accepts newer minors).

*Unit tests* — `tests/unit/test_system.c`: STATUS_FULL (:24-41: doc
placeholders, an impossible `inited:true`) → the OAS `ppa` and `epaFresh`
examples (OAS 1581-1602) plus a variant with `logger:"queue"`,
`defrag:"service"`, `keystore:"broken"`, and the absent case (NULL /
false); a status 503 → STATE, no Authorization header on the request;
VERSION_FULL (:49-59) → the OAS `ppa` example (OAS 1662-1673) with `fwc`
set and `blc` NULL, a fixture with `blc`, the `epa` example (no bootloader
group, all NULL), a reply without `fwk` / `fws`; fw_major / minor / patch
for v1.3.1, -sim, v1.3.2-sim, -DIAG-DEBUG, v1.2.2-DIAG and -1 for
"garbage", "… v1.3" and ""; check_firmware — v1.3.0, v1.3.1, -DIAG,
-DIAG-DEBUG, -sim, v1.3.2-sim, v1.4.0, v2.0.0 → OK, v1.2.2-DIAG and v1.2.2 →
UNSUPPORTED with "1.2.2" and "1.3.0" in the detail, "garbage", "… v1.3" and
"" → PROTOCOL quoting the string, `*out` NULL on every failure, `out` NULL
allowed and leak-free, exactly one `GET /api/system/version` without an
Authorization header, NULL ctx → ARG with zero requests, the existing
suites' request sequences unchanged (no automatic probe) (`verifies:
REQ-SYS-001, REQ-SYS-002, REQ-SYS-015`).
`tests/unit/test_config.c`: CONFIG_FULL (:100-110) without devid, with
policy / eid_sign / dosprot (the OAS example, OAS 2079-2104); a reply
carrying `devid` still parses; `test_config_get_minimal` /
`test_config_missing_required` rebuilt on hostname + user; policy
`["raw_ecdh_enabled"]` → the bit, all three → 0x7, an unknown name next to
a known one ignored, `[]` → has_policy true / 0, a non-array → has_policy
false; config GET 409 → STATE; install-cert with a CR LF / space-wrapped crt
→ the body carries the stripped string, bad padding / a non-alphabet
character / empty after stripping → ARG with zero requests;
`test_install_cert_400_validator` with an empty body (ARG, no device
payload), 409 empty and 409 `{"updated":false}` → STATE, 500 → DEVICE
(`verifies: REQ-SYS-004`). `tests/unit/test_cert.c`:
inspect a wrapped chain. `tests/unit/test_ejwt.c`: strict-checker vectors
(`Zg==` accepted; `Zh==`, `Zg`, `Zg=`, `Z-==`, `Zg==\n` refused).

*Live tests* — `tests/integration/test_config_live.c`
`test_config_hostname`: the devid assert / print (:50, :55-56) go;
`has_policy` true, instanceid and policy printed; the hostname check from
STEP-M14-010 runs from here on, once with `EHEM_TEST_HOSTNAME` unset and
once set to the module's configured name (REQ-TEST-009's test_config_live
criterion, recorded here). `tests/integration/test_system_live.c`:
`ehem_system_check_firmware` → OK with fw_major 1 / fw_minor 3 (`verifies:
REQ-SYS-015`); status `has_cc_mode` true (a missing `cc_mode` logged in
the difference log instead), on a PPA-like module two `storage` entries
matching `^\d+:(rw|ro|-)$`; cc_mode / logger / defrag / keystore and blv /
fwc / blc printed; version fw_major 1 / fw_minor 3.

*Docs* — API-GUIDE entries for `ehem_system_check_firmware`, the
`EHEM_POLICY_*` and `EHEM_FLS_*` macros (docs_coverage); the system rows
(:326-341; "config read without devid" :334). "Migrating from 1.x": `devid`
removed (use `instanceid`), the new fields, `ehem_system_check_firmware`
recommended at connect. Append `ehem_system_check_firmware` to
`tests/unit/exports_baseline_2.0.txt`. Cross-repo: encedo-hem-tool's status /
config output prints devid — its pin bump.

*Difference log* — the virtual HEM's status (cc_mode present? no hostname),
version (fwc / blc absent on a -sim build, blv present) and config (its
policy value — STEP-M14-170 / 240 live tests branch on it; eid_sign, dosprot
mode).

*Size:* M.

**Definition of done**
- [x] The struct changes, `EHEM_FLS_*`, `EHEM_POLICY_*` and
      `ehem_system_check_firmware` implemented; `devid` removed from the
      struct and the required set; `implements:` tags at the four places.
      — 2026-11-27: include/ehem/system.h (the evidence notes);
      `implements: REQ-SYS-001` parse_status, `REQ-SYS-002` parse_version /
      parse_fw_version, `REQ-SYS-004` parse_config / canonical_chain /
      ehem_cert_inspect / ehem_system_config_install_cert, `REQ-SYS-015`
      ehem_system_check_firmware (src/proto_system.c; the file header list
      gains REQ-SYS-015).
- [x] Install-cert and cert-inspect canonicalise a wrapped chain; the strict
      checker in `src/ejwt.c` with its vectors. — 2026-11-27:
      `ehem_b64_std_is_canonical` (src/ejwt.c / ejwt.h) behind
      canonical_chain; test_ejwt `test_b64_std_strict_check`, test_config
      `test_install_cert_wrapped_chain_canonicalised` /
      `_not_strict_refused`, test_cert `test_inspect_wrapped_chain`.
- [x] Unit cases listed above green (`verifies: REQ-SYS-001`, `REQ-SYS-002`,
      `REQ-SYS-004`, `REQ-SYS-015`). — 2026-11-27: test_system 24/24,
      test_config 31/31, test_cert 5/5, test_ejwt 6/6 on all five legs
      (gcc, clang, gcc / clang OpenSSL, ASan).
- [x] `ehem_system_check_firmware` appended to
      `tests/unit/exports_baseline_2.0.txt`; export_symbols green. —
      2026-11-27: inserted in the list's sorted place; export_symbols
      Passed on every leg (`nm -D` shows the symbol).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      function and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_system.c` and `src/ejwt.c`. —
      2026-11-27: 40/40 on each of the five legs, all seven gates Passed,
      no warning; MinGW clean for those two and the changed tests (the
      matrix entry in evidence.tests).
- [x] `./dev test it --virtual`: `test_config_live` (all three functions)
      and `test_system_live` (check_firmware OK, fw_minor 3) green; no
      integration test green before this step fails after it. —
      2026-11-27: 9 pass / 12 fail (was 8 / 13): test_config_live 3/3 and
      test_system_live 2/2 green; the STEP-M14-030 run's passers all pass,
      the failures are its own, at the same first lines.
- [x] system.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written. — 2026-11-27: see the evidence notes (docs_coverage Passed).
- [x] REQ-SYS-001 / 002 / 004 / 015 criteria this step meets ticked with
      evidence (the physical ones stay for STEP-M14-310); REQ-TEST-009's
      test_config_live both-ways run recorded; difference-log rows added;
      TRACE regenerated. — Not ticked: everything but the last clause is
      done (REQ-SYS-001 5 of 6, REQ-SYS-002 6 of 7, REQ-SYS-004 6 of 7,
      REQ-SYS-015 6 of 7 — each open one the physical criterion of
      STEP-M14-310; REQ-TEST-009's test_config_live criterion ticked with
      the both-ways run; three difference-log rows and a run section);
      TRACE regeneration is the lead's (this run was told not to
      regenerate it).
- [x] REQ-TEST-009 (carried from STEP-M14-010): with `devid` gone, `test_config_live` runs both ways on the virtual HEM — `EHEM_TEST_HOSTNAME` set (compared) and unset (non-empty, printed) — and its criterion is ticked. — 2026-11-27: both runs green (3/3 each), a wrong name fails the comparison; the criterion is ticked in requirements/REQ-TEST-009-live-device-independence.md.
