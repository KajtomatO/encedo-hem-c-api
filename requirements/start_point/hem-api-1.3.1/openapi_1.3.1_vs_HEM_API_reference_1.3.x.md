# OpenAPI 1.3.1 vs HEM API reference 1.3.x - comparison

Compared (2026-11-26):

- **REF** - `docs/out/HEM_API_reference_1.3.x.html` (updated 2026-11-26). Its text is
  `docs/HEM_API_reference_1.3.x.md` 1:1 plus the annex figures (built by
  `php docs/tools/annex/build.php`); fixes belong in the md / annex sources.
- **OAS** - `docs/openapi_1.3.1.yaml` (line numbers below are of this file).
- **Code** - `Firmware/src/` at tag `1.3.1` (38b47c5f), authoritative.

Method: endpoint and status-code sets compared by script; prose compared per section
(General, Authentication, Key management, classic crypto, PQC / HPKE, System,
upgrade / storage / logger / DIAG); every difference checked against the code.
Items marked *(verified)* were re-read in the code a second time. Nothing was built
or run on a device.

## Summary

- Endpoints and status codes agree. OAS lists the dispatcher codes (400 header /
  `Origin`, 411, 412, 413, 414, 501, 503) on every operation; REF states them once in
  *General*. OAS has separate entries REF does not: the 17 DIAG endpoints,
  `keymgmt/list/{offset}/{limit}/pubkey`, `upgrade/erase_cut/{us}`,
  `upgrade/res_stat`, `storage/unlock/rw|ro`.
- About 60 content differences. In all but one OAS matches the code; REF is wrong,
  contradicts itself, or lacks the detail. Several REF annex figures still show
  1.3.0 behaviour.
- One OAS error (base64 whitespace, see 2).
- One firmware weakness found on the way (see 1).

## 1. Firmware issue

**Provisioning accepts an unverified `genuine` token** *(verified)*. In
`atecc608_attestation_token_validate` (`secure_enclave.c:826-841`) a token that does
not start with the slot 0 SKID followed by `.`, or has no second `.`, jumps to
`ONFAIL` while `status` still holds 0 from `wc_ShaHash` (line 813), so
`ATCA_SUCCESS` is returned and `POST /api/system/config/provisioning` accepts the
token (`api_system.c:6025`). REF says 400 ("SKID of another key"); OAS documents
the actual behaviour (OAS 2995-3004, 3040-3044, 11142-11145). Needs a code fix
(`status = ATCA_BAD_PARAM` before both `goto ONFAIL`).

## 2. OAS error

**Base64 whitespace exceptions** (OAS 366-369) *(verified)*. `B64_F_ALLOW_WS` skips
CR, LF, space **and tab** (`misc.c:1683-1687`) and is used for check-in `newcrt`
(`api_system.c:800`, `api_system.c:878`), the PPA provisioning `crt`
(`api_system.c:6049`) and the stored `tls.crt` file (`httpsd.c:434`). So
"provisioning also spaces" and "a tab or a bare CR gives 400" are wrong: all of these
accept CR, LF, space and tab anywhere. REF's header note is wrong too: it names the
"EPA `crt`", which is strict (`api_system.c:1470`); the lenient one is the PPA
provisioning `crt`.

## 3. REF wrong - General

| # | REF says | Code / OAS |
|---|---|---|
| G1 | Upload on an initialised device needs `system:upgrade` (*Bearer token*; 403 rows of `upload_fw` / `upload_ui`; `upload_bootldr` "only") | `system:upgrade` **or** `system:config` for all three uploads (`api.c:1843-1844` *(verified)*; `upload_bootldr` has no own check, `api.c:1936`). OAS 258-261, 3487, 3600, 3689. REF's own access matrix agrees with OAS |
| G2 | `upload_fw` file name: any name ending in `.bin` / `.hex` | exactly `firmware.bin` / `firmware.hex`, case-insensitive, else 400 (`api.c:1881-1885`; OAS 108) |
| G3 | Non-JSON POST on EPA is always 400; upload limits "PPA" | the 413 (no `filename=` / > 16 MiB) and 400 (bad name) checks run in both builds before `#ifdef USB_MSC_AVAILABLE` (`api.c:1812-1824`) - EPA answers 413 without a file name (OAS 107) |
| G4 | HSTS sent "unless HSTS is disabled" | factory default is off (`main.c:851`, `api.c:385`; OAS 330) |
| G5 | CORS `*.domain` entry matches with "no port" | suffix of `host[:port]` compared, so a port matches when the entry carries it; only the first label must have no dot (`api.c:477-482`; OAS 176-179) |
| G6 | Any request with `Origin` gets `Access-Control-Allow-Origin` / `Vary` | a refused origin (412) is not echoed - `SAFE_FREE(cors_origin)` before the 412 (`api.c:455`, `api.c:489`; OAS 180-183, 9107) |
| G7 | Only the GET attestation 500s carry a tag, `atecc_1`..`atecc_6` | GET has `atecc_1`..`atecc_5` (`api_system.c:3598-3685`), `atecc_6` is POST attestation (`api_system.c:5915`); `defrag/start` 409 carries the reclaim report (`api_system.c:3367-3370`); `POST /api/system/config` 400/406/409 carry `{"updated":false}` (`api_system.c:2484-2488`). OAS 327 |
| G8 | DIAG `install_bl`, `erase_cut`, `res_stat`: no busy check | every `GET /api/system/upgrade/*` sub-path gets 409 while the disks are formatted, before the sub-path is parsed (`api_system.c:2795-2800`; OAS 161-162). PPA only |
| G9 | `selftest` checks 401 / 403 before 409 | busy 409, then 401, 403, then 409 for a run in progress (`api_system.c:372-408`; OAS 1728-1731) |
| G10 | HTTP version not checked | request line must end in `HTTP/1.<digit>`, else the connection is dropped (`picohttpparser.c:280-294`, `httpd.c:283-288`; OAS 50) |
| G11 | Any `..` in a static path gives 406 | only `/../`, `/..`, `../` (`api.c:878`); `a..b` is served (OAS 89) |
| G12 | `crypto/ecdh` without `alg`: policy 403 before the peer / `kid` checks | after the agreement (`api_crypto.c:2914-2924`); the agreement's own 4xx/5xx come first (OAS 475-477). REF *Common rules (crypto)* says "early", the ECDH section says late - self-contradiction |

REF incomplete in *General*: 405 is listed as keep-alive but always closes (sent
before header parsing, `api.c:2775`, `httpd.c:260`); tokens are also invalidated by a
check-in lock `L`, not only by a reboot (`api_system.c:670-677`); not every scope 403
is audit-logged (e.g. storage disk checks after the scope match, `api_storage.c:96-99`);
pipelined bytes are discarded only within the same read, a later read is parsed as the
next request (`httpd.c:268-281`); missing from the General section: 8-level JSON
nesting limit as a request limit, DoS-protection default 2 s, 202 from `defrag/start`
and 503 from `defrag/*` in the status table, DIAG `upload_bootldr` 413 > 128 KiB and
408/502/504/505, `hpke/seal` to a `pubkey` and POST attestation without `kid` in the
"any valid token" list.

## 4. REF wrong - Authentication

| # | REF says | Code / OAS |
|---|---|---|
| A1 | `auth/token` / `auth/init` `jti` must be the one from `GET /api/auth/token`; every challenge is unique | any device nonce issued this boot without a bound `ctx` passes (from `ext/init`, `ext/mac`, `ext/request` without `ctx`, a token `jti`, check-in, config, logger); only the 120 s window and single use limit it (`crypto.c:5635-5720`, `api_auth.c:450`, `api_auth.c:719`; OAS 728-733, `AuthNonce` 9182) |
| A2 | `exp` absent or <= 0 gives a 5 min token (`auth/token`, `ext/token`) | only absent, non-numeric or exactly -1; any other value <= now is expired -> 401 (`3rd/libjwt/libjwt/jwt.c:1415-1417`; `api_auth.c:406`, `api_auth.c:2610`; OAS 9474, 9989) |
| A3 | `cfg.masterkey` / `userkey` must be a valid point, low-order refused | `wc_curve25519_check_public` refuses only 0, 1, >= p-1 and top bit set; other order-8 points pass (`api_auth.c:770`, `api_auth.c:792`; OAS 9590) |
| A4 | `ext/validate` `epk` checked before the key is stored | only the format; the X25519 agreement fails after `REPO_ImportKey` -> 400 with the app key already paired, no audit entry (`api_auth.c:1571-1615`, audit at 1654 not reached; OAS 1147-1156) |

REF incomplete: after check-in `L` the `userkey` gives 401 at `auth/token` until
power-up (`api_auth.c:436`; OAS 709-711); `cfg.storage_mode` is an enum 80, 81, 83,
160, 161, 163, else 400 (`misc.c:1045-1054`; OAS 9626-9633); `ext/request` looks only
at the first `keymgmt:use:` value for the `#info` suffix, info cut to 63 chars, label
not JSON-escaped (`api_auth.c:208-221`, 1818-1838; OAS 1328-1335); `ext/validate`
`label` 1..64 printable ASCII (`api_auth.c:1561`, `misc.c:1056-1089`; OAS 9799-9805);
`auth/init` 500 cases (no `DEVICE_INITED` log / no disk format on PPA; early 500 on
the config snapshot with the `jti` consumed; `csr` returned although `REPO_SaveDER`
failed) (`api_auth.c:739-744`, 1075-1190, 1124-1128; OAS 963-966, 1040-1049);
`ext/token` `upt` = uptime when the `authreq` was issued (`api_auth.c:2372-2377`;
OAS 1454-1458); `nbf` must be omitted until the RTC is set; 401 when a JWT header
`iss` / `sub` / `aud` differs from the claim (`jwt.c:1425-1440`); used-nonce table
replaced round-robin; `iat` signed 32-bit, clamped; `auth/init` 400 / 406 restore the
config (repeatable); `userkey` equal to `masterkey` gives role `M`; the `authreq`
`exp` is not enforced at `ext/token` (only the 24 h `jti` window); `GET auth/token`
`exp` is uptime + 60 s while the RTC is not set; the 12 h cap caveats.

## 5. REF wrong - Key management

| # | REF says | Code / OAS |
|---|---|---|
| K1 | `derive`: `ext_kid` takes precedence over `pubkey` (also annex DERIVE-1/2/3) | both -> 400 (`api_keymgmt.c:2031-2033`, 2051-2054 *(verified)*; OAS 5153, 5244). REF's own error table says 400 |
| K2 | `update`: absent, empty or non-string `descr` removes the description (annex UPDATE-1 too) | absent = kept, `""` removes, non-string 400, at least one of `label` / `descr` required (`api_keymgmt.c:1611-1622`, 1669-1677; OAS 4891, `KeymgmtUpdateRequest` 11509). REF's own field table agrees with OAS |
| K3 | Key-type table: X25519 / X448 only `ATT,PKEY,ECDH` or `ATT,PKEY,HPKE`; `mode` used by SECP* and ED25519 only (annex CREATE-1/2, DERIVE-1 without `ECDH_RAW`) | X25519 / X448 accept `ECDH_RAW` / `ECDH_RAW,ExDSA` -> `ECDH,ECDH_RAW` (`api_keymgmt.c:1359`, 1364, 2238, 2248; `repo.c:399`; OAS 4747-4750, 5167). ED25519 row also lacks `ECDH_RAW` (OAS 4750; not traced into `REPO_GenKey_ED25519`) |
| K4 | `list` offset / limit "1..9 digits" (annex LIST-1) | value <= 999999999, leading zeros unlimited (`misc.c:1203-1227`; OAS 9008-9033). Same for `logger/list` and DIAG numbers |

REF incomplete: `search` with both markers `^...$` -> 400 (`api_keymgmt.c:449-452`,
483-486; OAS 4423); `search` `invalid` counts unreadable records from the start of the
storage, repeated on every page (`repo.c:3378-3382`; OAS 4451-4453); `search` `type`
`GENERIC_DER` -> 400 (`api_keymgmt.c:419-423`; OAS 4431); `get` builds the
`keymgmt:use:<kid>` scope only for a 32-char suffix (`api_keymgmt.c:1093-1096`;
OAS 4565); broken ranges beyond the 8th and breaks found at runtime; full storage
(`list` / `search` 500, `get` / `delete` 406 for an absent KID); `get` / `delete` 406
for a corrupted record length; `delete` 406 after the record is already wiped
(repeat -> 404); `update` 406 when the cleanup of a leftover copy fails.

## 6. REF wrong - classic crypto

| # | REF says | Code / OAS |
|---|---|---|
| C1 | Annex ENC-1/2/3, DEC-1/2/3, WRAP-1, UNWRAP-1: a smaller `alg` uses the first k/8 bytes of the key (`K[0..k/8)`); error tables "key smaller than `alg`" | size must equal the stored key size, else 400 - a larger key too (`crypto.c:2190-2208`, 2380-2398, 2584-2602, 2871; OAS 6094-6095, 6387, 11704-11722). REF body text is right |
| C2 | ECDH: "a wrong key type 406" | 400 (`api_crypto.c:152-157`; `crypto.c:677`, 1191; OAS 6692-6694). REF's own table says 400 |
| C3 | Annex ECDH-1: raw Z only with the `raw_ecdh_enabled` policy | policy **or** a `kid` with the `ECDH_RAW` flag (`api_crypto.c:2919`; OAS 6590-6592) |
| C4 | Wrap / unwrap `iv` length checked after the key lookup | bad base64 or > 8 B -> 400 before the lookup; < 8 B after it (`api_crypto.c:1275`, ~1580, 1356; OAS 6348-6352, 12178-12180). An unknown `kid` with a 12 B `iv` is 400, not 404 |

REF incomplete: `exdsa/verify` `Ed25519ctx` requires `ctx` (400; annex VER-3 marks it
optional) (`crypto.c:2079`; OAS 5950-5951, 12008-12009); an EdDSA signature of the
wrong length gives `verified:false`, not 400 (`crypto.c:2023`, `api_crypto.c:1053`;
OAS 11984-11985); ECDH `ext_kid` lookup failure is always 404, `kid` repository not
ready is 409 (`crypto.c:682`, 837, 1197; OAS 6705-6715); OTP fractional `time` /
`counter` are truncated (`api_crypto.c:3427-3445`; OAS 11845-11853); the second
key-lookup 409 / 406 causes on `hmac/otp` and the cipher endpoints; decrypt modes 1/2
own-key load failure 400 (406 in encrypt); the general "wrong type -> 400" rule does
not exempt the ECDH `hkdf_*` fields.

## 7. REF wrong - PQC / HPKE

| # | REF says | Code / OAS |
|---|---|---|
| P1 | `mldsa/verify`: engine busy 30 s -> `verified:false` (annex DSAV-1/2/3); 409 only "repository not ready" | 409 (`crypto.c:3814-3828`, `api_crypto.c:5041-5049` *(verified)*, 54-55; OAS 7729-7730, 7786, 12777) |
| P2 | `hpke/seal` with `pubkey` + `kem`: any valid token (annex SEAL-1/2) | role `M` -> 403, `FAILED_SCOPE_CHECK` data `hpke/seal` (`api_crypto.c:4467-4472` *(verified)*; OAS 7381-7386, 7463-7467) |

REF incomplete: `hpke/seal` / `open` out of memory for the X25519 key objects
(DHKEM-X25519, X-Wing X25519 half) -> 406, X448 -> 500 (`hem_hpke.c:434-472`,
549-550; `api_crypto.c:4288-4289`; OAS 7473-7484, 7574-7586); `hpke/open` P-256/384/521
DRBG init failure -> 406 (`hem_hpke.c:633-641`; OAS 7576-7577); `xwing/decaps` OOM /
key-load failure in ML-KEM or X25519 -> 406, 500 only for the reply allocation
(`crypto.c:3617-3625`, `api_crypto.c:4219-4255`; OAS 7320, 7329); `mldsa/sign`
seed-format key: ML-DSA lock timeout while regenerating -> 404 (`repo.c:5002-5010`,
`crypto.c:3763-3765`; OAS 7616-7620); `mlkem/encaps` accepts keys with the `HPKE`
flag, only decaps refuses them (`crypto.c:3300`, 3399; OAS 7023-7025); the reworded
400 / 404 texts, `hpke/open` check order, `mldsa/verify` internal failure -> `false`.

## 8. REF wrong - System (status .. provisioning)

| # | REF says | Code / OAS |
|---|---|---|
| S1 | Provisioning: `genuine` with another SKID -> 400 | accepted unverified - see 1 |
| S2 | Check-in: "one of the two built-in backend keys" | four (`TRUSTED_BACKENDS_COUNT 4`, `api_system.c:61-66` *(verified)*; OAS 1892-1895, 10274-10276) |
| S3 | Check-in `iat`: any non-zero value sets the RTC, no range check | only 1631050000 < `iat` < 4102444800 (`api_system.c:1190` *(verified)*; OAS 1951-1957) |
| S4 | FLS 409 includes `POST /api/system/config`; `wipeout` refused in any FLS state (other REF lines say not blocked) | no FLS check (`api_system.c:1381-1382`; OAS 2163-2168, 2320, 10091-10093) |
| S5 | `selftest`, GET / POST check-in, GET config work "in any state"; no busy 409 | busy 409 first, before the token / body (`api_system.c:372`, 530, 954, 1232; OAS 1724-1731, 1787-1791, 1810-1812, 1860, 1881-1884, 2023-2024, 2050-2054, 2142-2143) |
| S6 | `fwk` / check-in `aud` is the firmware publisher public key | the footer X25519 `ApplicationPublicKey`, not the Ed25519 `Publisher` shown as `blk` (`api_system.c:562-563`, 607, version handler ~252; OAS 1815-1828, 1886-1887, 10151) |
| S7 | Annex "Device attestation token": on EPA no `crt`, the reply carries the `csr` | `crt` when the bootstrap `att.crt` matched, `csr` otherwise (`api_system.c:3693-3695`; OAS 2578-2580, 10714-10718). REF body text is right |

REF incomplete: a TLS import on an initialised PPA rewrites the `/tmp` boot copies
(key + cert -> `/tmp/tls.json`, `tls.crt` deleted; cert only -> `/tmp/tls.crt`)
(`api_system.c:2284-2310`; OAS 2300-2306); GET config 500 when the `nonce` cannot be
generated, GET check-in 500 when the `jti` cannot (`api_system.c:1329-1334`, 546-551;
OAS 1866-1869, 2147-2151); the PPA bootstrap `tls` has no certificate-only mode
(`httpsd.c:345-389`; OAS 2181-2185); non-string `pop_args` fields count as absent
(`api_system.c:5252`, 5269, 5286; OAS 10789-10791); POST check-in checks `iss` before
`jti` (`api_system.c:1009-1040`; OAS 1907-1912); "any FLS state" except soft brick
0x80 (503); check-in `L` after `B` replaces FLS with 0x40; config 406 can become
active after a restart; `tls.crt` / EPA `crt` about 5460 B DER; `storage_capacity`
wrap; why a nonce-bound `genuine` is refused.

## 9. REF wrong - upgrade, reboot, defrag, storage, logger, DIAG, EPA

| # | REF says | Code / OAS |
|---|---|---|
| U1 | reboot "not blocked by a disk format"; 409 lists of uploads, `upgrade/*`, `install_ui`, shutdown, `defrag/check` omit the disk format | 409 on all of them; on `upgrade/*` before the 404 for an unknown sub-path (`api_system.c:2796`, 3258, 3406, 3465; `api.c:1867`, 1914; `misc.c:154-162`; OAS 3104-3110, 3156, 3233, 3498, 3606, 3869, 3921, 3970) |
| U2 | `defrag/start` access "as `defrag/check`" | also 409 in any FLS state, before the token (`api_system.c:3349`; OAS 4055, 4102) |
| U3 | `install_bl` errors: 400, 401 / 403 | also 500 with the hash when the flash write / read-back fails; RESERVED erased after a verified copy; no reply on an EPA DIAG build (`api_system.c:2824`, 2972, 3004-3015, 3250; OAS 3423, 3439, 3463) |
| U4 | `upload_bootldr`: no code for a short body | 408 (`api.c:629`; OAS 3742) |
| U5 | `STORAGE_DEFRAG` third uint32 = recovered-after-power-loss flag | recovery-path count 0..2; OK for result 0/1, FAILED 2/3/5, ERROR service mode; logged only when a reclaim was requested / recovered or service mode entered (`repo.c:6223`, 6250-6254; OAS 4043-4046) |
| U6 | EPA HEM chip slot 1..10, up to 10 chips (own example uses slot 15) | 4 board pins, slot 0..15 (`misc.c:200-213`, `crypto.c:4413`; OAS 31, 606) |

REF incomplete: upload body deadline 15 s + 1 s per 32 KB -> 406, `Connection: close`
on every upload reply, partial file kept on 406 (`api.c:497-511`, 750-765;
OAS 3513-3520, 3570); `upload_ui` 500 while `check_ui` holds `/tmp/webroot.tar` open
(`api.c:700-705`; OAS 3610, 3665); `defrag/start` details (unresolvable duplicate
refuses the reclaim at boot, repeated call while pending -> 202, 500 with an
interrupted journal) (`api_system.c:3380-3384`, `repo.c:6285`; OAS 4027-4031, 4062,
4112); `TLS_ERROR` (type 6, last error code || count) missing from the event list
(`logger.h:54`, `logger.c:45`, 901, `httpsd.c:980`; OAS 8269-8272); `CONFIG_RESTORED`
FAILED only for a torn configuration without a copy, a blank one is not logged
(`main.c:768`, 1714; OAS 8281-8283); `diag/policy_corrupt`: a `POST /api/system/config`
in between persists the corrupted word (OAS 8493-8497, not verified); `check_fw` image
rules, `check_ui` manifest rules, storage lock WRITE(10) write-protected, log events
before `auth/init`, `cfg_tear` mode 2, busy-409 exception for `upload_bootldr`.

## 10. Stale source links in REF

Most handler links point 7-23 lines early at tag 1.3.1, e.g. `api_auth.c` 134 / 269 /
505 / 556 / 1148 / 1321 / 1584 / 1787 / 2123 (now 141 / 276 / 526 / 587 / 1196 / 1383 /
1660 / 1869 / 2232); `api_crypto.c` hmac/hash 168 -> 175, ecdh 2544 -> 2557, otp
3284 -> 3299, mlkem/encaps 3566 -> 3581, mlkem/decaps 3754 -> 3769, xwing/encaps
3974 -> 3989, xwing/decaps 4116 -> 4131, hpke/seal 4386 -> 4401, hpke/open
4517 -> 4538, mldsa/sign 4627 -> 4648, mldsa/verify 4844 -> 4865; `api_system.c`
upgrade 2538 -> 2746; `api.c` diag 968 -> 1017; `api_storage.c` lock 128 -> 135;
`api_logger.c` key 326 -> 335.

## Not checked

`status` `storage` `"0:-"`, `instanceid` before initialisation, `ctx` / `iat` clamping,
EPA `tls.hostname` / `pkey` limits, `ECDH_RAW` keys as X-Wing `ext_kid`, audit result
values on every path, `reclaim.c` boot-refusal paths, `check_ui` task internals,
the keep-alive close list beyond 503, `100 Continue` placement for uploads, DHCP / DNS
rows, annex SVG text beyond captions and labels.
