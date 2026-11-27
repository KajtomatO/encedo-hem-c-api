---
id: STEP-M14-080
title: "System status / version / config on 1.3.1 — devid removed, policy / eid_sign / dosprot / cc_mode / logger / defrag / keystore / fwc / blc parsed, EHEM_FLS_* and EHEM_POLICY_* constants, ehem_system_check_firmware, install-cert canonicalises a wrapped chain"
milestone: M14
implements: ["REQ-SYS-001", "REQ-SYS-002", "REQ-SYS-004", "REQ-SYS-015", "REQ-TEST-009"]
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
- [ ] The struct changes, `EHEM_FLS_*`, `EHEM_POLICY_*` and
      `ehem_system_check_firmware` implemented; `devid` removed from the
      struct and the required set; `implements:` tags at the four places.
- [ ] Install-cert and cert-inspect canonicalise a wrapped chain; the strict
      checker in `src/ejwt.c` with its vectors.
- [ ] Unit cases listed above green (`verifies: REQ-SYS-001`, `REQ-SYS-002`,
      `REQ-SYS-004`, `REQ-SYS-015`).
- [ ] `ehem_system_check_firmware` appended to
      `tests/unit/exports_baseline_2.0.txt`; export_symbols green.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      function and macros); MinGW cross `x86_64-w64-mingw32-gcc
      -fsyntax-only` clean for `src/proto_system.c` and `src/ejwt.c`.
- [ ] `./dev test it --virtual`: `test_config_live` (all three functions)
      and `test_system_live` (check_firmware OK, fw_minor 3) green; no
      integration test green before this step fails after it.
- [ ] system.h docs, API-GUIDE entries and the "Migrating from 1.x" rows
      written.
- [ ] REQ-SYS-001 / 002 / 004 / 015 criteria this step meets ticked with
      evidence (the physical ones stay for STEP-M14-310); REQ-TEST-009's
      test_config_live both-ways run recorded; difference-log rows added;
      TRACE regenerated.
- [ ] REQ-TEST-009 (carried from STEP-M14-010): with `devid` gone, `test_config_live` runs both ways on the virtual HEM — `EHEM_TEST_HOSTNAME` set (compared) and unset (non-empty, printed) — and its criterion is ticked.
