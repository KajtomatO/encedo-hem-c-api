# Firmware 1.3.1 — differences log (OpenAPI vs the virtual HEM vs the device)

M14 moves the SDK to the HEM REST API of firmware 1.3.1 (ARCHITECTURE.md
§11 M14). Everything up to the release candidate is developed and verified
on a **virtual HEM** ([hem-playground](https://github.com/encedo/hem-playground));
only the final validation (STEP-M14-310) uses a physical device. This log
records every place where the three disagree, or where a test run showed
something the contract does not say, and what the SDK does about it.

**Precedence** (REQUIREMENTS-MANAGEMENT.md §8): the real device > the
firmware source at tag `1.3.1` (38b47c5f) > the OpenAPI file
`requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml` (cited as
`OAS <line>`) > the HEM API reference. The virtual HEM is the test vehicle,
not the contract: where it differs from the OpenAPI file, the SDK follows the
OpenAPI file (or the firmware source, where they disagree) unless a row says
otherwise, and the physical validation settles the row.

**Rules for this file.** Findings only: no device configuration bodies, no
credentials, tokens, key ids or wire logs (the raw logs of the runs stay in
the developer's scratch space). One row per finding; the "physical device"
column was filled by STEP-M14-310 — a row its runs did not reach reads
*not exercised*. A row names the M14 step
that acts on it.

**The physical column** (STEP-M14-310, 2026-12-11) records the final runs on
a physical PPA rev 2.2 with the official 1.3.1 release image (bootloader
2.0.2, initialised by the user, policy `pubkey_in_search` + `pubkey_in_list`):
the integration suite on the wolfSSL, OpenSSL 3.0 and static OpenSSL 3.5
builds and the disruptive suite, v2.0.0-rc1 code. A cell states only what
those runs showed — a log line or an assertion on that exact behaviour; a
row they did not reach reads *not exercised* with what would reach it (most
are the attended runs: the SDK wipe and init, `ehem_tls_recover`, a
delivered `newcrt`, the phone flows).
On 2026-12-12 (STEP-M14-310) the same unit filled five more rows, from
read-only probes (`openssl s_client`, raw `curl`, a Python keep-alive
client) and two scratch programs on the public API (the port-80 probe with
the bearer of an SDK login; the device-clock TOTP): TLS on the HTTPS port,
plain HTTP (port 80), the JSON body limit, the HTTP version and connection
lifetime, and the TOTP on the device clock — all five as the OAS.

## Differences

| Date | Area / endpoint | OAS line | OAS 1.3.1 says | Virtual HEM (fwv) | Physical device (STEP-M14-310) | SDK disposition |
|---|---|---|---|---|---|---|
| 2026-11-27 | `GET /api/crypto/random[/{n}]` (new in 1.3.1) — the route, `n` and the reply | 392, 6872-6884, 6936-7000, 9038-9047, 12419-12428 | `n` 1..8192 in decimal digits (leading zeros allowed); 0, over 8192, an empty or non-digit start and trailing text → 400; a suffix without `/` (`randomX`) → 404; the bare route → 32 B; `{"rnd": <standard base64>}` of exactly `n` Hash_DRBG bytes (never raw TRNG output); no audit entry | `v1.3.1-sim` (STEP-M14-200 probe through the SDK's request path with a `keymgmt:search` bearer, and `test_random_live`): `/8192` → 200, a 10924-character padded canonical value decoding to 8192 B; `/8193` → 400; the bare route → 32 B; `/1` → 1 B; `/007` → 7 B; `/0`, `/32x` and `/` (empty) → 400; `randomx` → 404; 1 / 32 / 8192 / 8193-byte `ehem_random` calls and 1 + 16384 B in one context all OK, two 32-byte draws differ — as the OAS | 1.3.1 release PPA, 2026-12-11 (`test_random_live`, three crypto builds): `ehem_random` of 1 / 32 / 8192 / 8193 B → `EHEM_OK` with exactly those lengths (8193 B as two requests ≤ 8192), two 32-B draws differ, the key store's record count unchanged (3 → 3). This matches the OAS and `v1.3.1-sim`. Not sent: the route's edge cases (`/0`, `/007`, `/32x`, `randomx`, the bare route), which only the raw probe covered | Matches the OAS. `ehem_random` always sends `/<n>` with `n` ≤ `EHEM_RANDOM_MAX_PER_REQUEST` (8192) in decimal without leading zeros, one request per 8192 B, and takes only strict (padded, canonical) base64 of exactly `n` bytes, else `EHEM_ERR_PROTOCOL` with `buf` zeroed; a 400 / 404 cannot come from its path builder (→ `EHEM_ERR_ARG` / `EHEM_ERR_NOT_FOUND` by the table if one does) (REQ-OPS-010). |
| 2026-11-27 | `GET /api/crypto/random[/{n}]` — access: no token, any token, an invalid token | 250-257, 392-393, 6886-6894 | HTTPS only (418 before the token); an uninitialised device needs no token; an initialised one any valid token — no scope check, every role; a sent but invalid token → 401 (dispatcher); check order 409 (FLS / busy — not "not initialised") → 418 → 401 (initialised, no token) → suffix → 500 / 200 | `v1.3.1-sim` (initialised): a request without `Authorization` → 401; a `keymgmt:search` bearer and a `keymgmt:use:<kid>` bearer of an `AES256` key → 200 (no scope check, as the OAS); a well-formed but invalid bearer → 401. The no-token 200 of an UNINITIALISED module was not run (no wipe grant in this session, lead decision L14); the lead's attended run saw it later (17:19Z, its section below). **Local hem-playground (f475f49, STEP-M14-280):** uninitialised — on arrival (19:17Z) and after the classic and the factory wipe (19:30Z) — a context that never logged in drew `ehem_random(32)` twice → `EHEM_OK`, 32 B, the draws differ (the attended driver's `uninit-random`; not run after the 19:57Z wipe): the no-token 200, as the OAS; that no `Authorization` header goes on the wire stays unit-proven | 1.3.1 release PPA, 2026-12-11 (initialised): a context that never logged in → 401 → `EHEM_ERR_AUTH_FAILED` with the log-in-first hint, and a cached `keymgmt:use:<kid>` bearer of an AES256 key → 64 B (no scope check). This matches the OAS and `v1.3.1-sim`. Not sent: an invalid bearer. Not run: the no-token 200 of an UNINITIALISED unit (it needs the attended wipe, before `ehem_device_init`) | Matches the OAS for every case run. The any-token rule (REQ-OPS-010, D11): the newest cached bearer, else one `keymgmt:search` login for a session, else no header — the 401 then `EHEM_ERR_AUTH_FAILED` "device is initialised: log in first (ehem_login or ehem_login_mobile)"; a 401 to a sent bearer drops it and retries once with a fresh `keymgmt:search` bearer; a session without a retained credential cannot acquire one (`EHEM_ERR_AUTH_EXPIRED`, `http_status` 0, nothing resent); without a session the 401 stays `EHEM_ERR_AUTH_FAILED`. |
| 2026-11-26 | `GET /api/system/version` `fwv` | 1666 | release image: `Encedo nGINE FW v1.3.1` (firmware `main.h` APP_NAME `"Encedo nGINE FW v" APP_VERSION`, build suffixes such as `-DIAG`) | `Encedo nGINE FW v1.3.1-sim` (`v1.3.1-sim`); the same module reported `… v1.3.2-sim` on 2026-11-15, and the audit-log file on it still starts `# Encedo nGINE FW v1.3.2-sim` (written by the earlier build) | 1.3.1 release PPA, 2026-12-11: `fwv` `Encedo nGINE FW v1.3.1` with no build suffix, parsed 1.3.1, and `ehem_system_check_firmware` → OK. This is the OAS release string (the virtual HEM: `…v1.3.1-sim`) | The live firmware gate accepts any `v1.3.<n>` with an optional `-suffix` (REQ-TEST-008, STEP-M14-010); no test pins the patch level or the suffix (REQ-TEST-009). `ehem_system_check_firmware` (STEP-M14-080) reads the same token. |
| 2026-11-26 | `GET /api/logger/key` `nonce_signed` | 512-513 (8000-8003) | Ed25519 over the ASCII label `encedo-logger-key:v1:` followed by the nonce (DEV-519; before: the raw nonce) | `v1.3.1-sim`: the label form — a captured triple verifies over label ‖ nonce and fails over the raw nonce; `v1.3.2-sim` (2026-11-15): the raw-nonce check of `test_logger_live` passed | 1.3.1 release PPA, 2026-12-11: the label form. The device triple verifies over `encedo-logger-key:v1:` ‖ nonce (`ehem_logger_key_verify` → OK), and a copy with a flipped nonce bit → `EHEM_ERR_VERIFY_FAILED`. This matches the OAS and `v1.3.1-sim`; the `v1.3.2-sim` raw-nonce pass stays history | The SDK follows the OAS: the labelled proof and `ehem_logger_key_verify` (STEP-M14-180, REQ-SYS-021). The sim build changed between the two dates; the 1.3.1 contract is the label. |
| 2026-11-27 | `GET /api/logger/key` — the labelled proof through the SDK | 512-513, 7988-8046, 12779-12807 | `key` 32 B, `nonce` the 32-byte device nonce, `nonce_signed` 64 B: Ed25519 by the device log key over `encedo-logger-key:v1:` (21 B) ‖ nonce | `v1.3.1-sim` (`test_logger_live`, wolfSSL 5.6.6 and OpenSSL 3.0.13 builds): the triple decodes 32 / 32 / 64, `ehem_logger_key_verify` → `EHEM_OK`; the same triple with one nonce bit flipped → `EHEM_ERR_VERIFY_FAILED` "logger key proof does not verify" — as the OAS (the row above: the `v1.3.2-sim` raw-nonce pass stays history) | 1.3.1 release PPA, 2026-12-11 (three crypto builds): the triple decodes with a 32-B nonce, and `ehem_logger_key_verify` → `EHEM_OK`. The same triple with one nonce bit flipped → `EHEM_ERR_VERIFY_FAILED` "logger key proof does not verify". This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_logger_key` sets `nonce_len` 32; `ehem_logger_key_verify` checks label ‖ nonce[0 .. nonce_len) locally through the shim's Ed25519 on both backends (REQ-SYS-021, STEP-M14-180). The OAS example triple (OAS 8031-8033) verifies neither over label ‖ nonce nor over the raw nonce (checked offline) — an illustrative example, not a fixture; the unit fixtures are RFC 8032 TEST 1 signatures. |
| 2026-11-27 | `GET /api/logger/list/{offset}[/{limit}]` — the statistics and the limit | 8087-8227, 9064-9076, 12809-12844 | reply `{offset, total, listed, id[], oldest?, newest?, current?}`; `total` = downloadable `<8 hex>.log` files (no `log.tmp`, not the open session file, whose id is `current`); `limit` 1..999999999, capped at 128; an offset past the end → an empty `id` | `v1.3.1-sim` (`test_logger_live`): `list/0/1` → `offset` 0, `listed` 1, one id, `total` 4, `oldest` / `newest` / `current` present as 8 hex digits; `list/4/1` (offset = total) → `listed` 0, an empty `id`, `offset` echoed; the whole listing with the default page (`list/<offset>`) holds exactly `total` ids, none of them `current` — as the OAS | 1.3.1 release PPA, 2026-12-11: `list/0/1` → `offset` 0, `listed` 1, one id, `total` 2, with `oldest` / `newest` / `current` as 8 hex digits. `list/2/1` (offset = total) → `listed` 0 with the offset echoed. The whole listing (limit 0) holds exactly `total` ids, none of them `current`. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_logger_list(ctx, offset, limit, out)`: limit 0 → `/list/<offset>`, else `/list/<offset>/<limit>`; offset / limit above 999999999 → `EHEM_ERR_ARG` before any I/O; `offset` / `listed` −1 and `oldest` / `newest` / `current` NULL when absent, a non-8-hex value → `EHEM_ERR_PROTOCOL` (REQ-SYS-009). The 128 cap (a limit over 128) was not probed live — the module holds fewer files; unit-tested as "sent as given". |
| 2026-11-27 | `GET /api/logger/{file}` — the open session file; the format of a file written by an older sim build | 8229-8336 | the current session's file → 409 (DEV-438, was 406); a file id other than exactly 8 hex digits → 400; format v2: a `# <firmware name>` line, then `<seq>\|<ts>\|<type>\|<result>\|<subject>\|<data>\|<sig>` lines, the first a header (type 0, subject `v2`) | `v1.3.1-sim`: a GET of the `current` id → 409 → `EHEM_ERR_STATE`; the oldest downloadable file — written by the earlier `v1.3.2-sim` build — starts `# Encedo nGINE FW v1.3.2-sim` and its second line is a v2 header (`0\|…\|0\|0\|v2\|…`) | 1.3.1 release PPA, 2026-12-11: a GET of the `current` id → 409 → `EHEM_ERR_STATE`. The oldest file, written by the release image itself, starts `# Encedo nGINE FW v1.3.1`, and its second line is a v2 header (seq 0, type 0, result 0, subject `v2`). This matches the OAS. The older-build question does not arise on the unit. Not sent: a non-8-hex id (400) | Matches the OAS. `ehem_logger_get`: exactly 8 hex digits (either case) or `EHEM_ERR_ARG` with no I/O; the route's 409 → `EHEM_ERR_STATE` with the detail "log file in use by the current session, or the device is not initialised / busy" (a login 409 keeps the login's detail); the body is returned verbatim, not parsed (REQ-SYS-009). The physical device's v2 header is STEP-M14-310's criterion. |
| 2026-11-27 | `GET /api/storage/unlock`, `GET /api/storage/lock` on the sim | 287, 7802-7917 | PPA only (EPA: 404); the disk and mode from the scope `storage:disk<N>[:ro\|:rw]`, N 0..1 on a release build; empty 200; 403 for a scope / role M / disk-digit refusal (was 406); 409: unlock in an FLS state, not initialised, busy — a lock is allowed in an FLS state; a locked disk reports no medium | `v1.3.1-sim` (`test_storage_live`, `EHEM_ALLOW_DISRUPTIVE=1`, once): the routes are present (PPA-like); unlock disk 0 read-only (`storage:disk0`) → empty 200 → `EHEM_OK`; `system/status` served mid-unlock; lock disk 0 → `EHEM_OK`; unlock disk 0 with `storage:disk0:rw` → `EHEM_OK`, then re-locked → `EHEM_OK`. The sim has no USB host, so the exposure itself, the no-medium answer and the automatic re-lock are not observable there; the 403 / 409 refusals were not provoked (no FLS state or role-M token on demand) | 1.3.1 release PPA, 2026-12-11 (`test_storage_live`, disruptive): unlock disk 0 ro (`storage:disk0`) → `EHEM_OK`, status served mid-unlock, lock → `EHEM_OK`. Unlock with `storage:disk0:rw` → `EHEM_OK`, then re-locked. This matches the OAS. Host-side `lsblk` watch (scratch log, 2-s polls): the disk-0 medium (14 GB, the size status gives disk 0) was present before the test, and status in the integration run before it already showed disk 0 `rw`. It read 0 B (no medium) from about the test's end (timed by the ctest durations; the test log has no clock), as the OAS's locked disk. It came back as 14 GB with no unlock call after the unit re-enumerated during the `defrag/start` restart, consistent with disk 0's power-up mode (OAS 7830-7834). Not isolated: the medium appearing on an unlock call (the attended check stays open). Not provoked: the 403 / 409 | Matches the OAS for every case run. The SDK refuses disks other than 0 / 1 before any I/O; 403 → `EHEM_ERR_SCOPE_DENIED`, 409 → `EHEM_ERR_STATE`, 404 → `EHEM_ERR_NOT_FOUND` by the device table — unit-proven (REQ-SYS-010, STEP-M14-180). |
| 2026-11-26 | `GET /api/system/status` `hostname` | 1565-1568 | omitted when the request's `Host` header starts with the configured host name, returned otherwise (access by IP, no `Host`) | `v1.3.1-sim`: no `hostname` field — consistent with the rule: on this module the configured host name equals the URL host, so `Host` starts with it. **Local hem-playground (f475f49, STEP-M14-280):** no `hostname` through `https://test.localhost` (the module chosen by the TLS server name, `Host` = its configured name); through the extra loopback door `https://localhost` of the local Caddyfile (the attended driver's URL; same module) `hostname` is returned — the rule as the OAS states it | 1.3.1 release PPA, 2026-12-11: no `hostname`. The run's URL host is the unit's configured host name, so `Host` starts with it. This matches the OAS rule and the virtual HEM. Not run: the 'returned otherwise' leg (access by IP) | Not a difference — recorded because it hides the name from status on this module. Live tests read the host name from `ehem_system_config` or `EHEM_TEST_HOSTNAME`, never from the URL (REQ-TEST-009); `hostname` stays optional in `ehem_status_info` (STEP-M14-080). |
| 2026-11-26 | `GET /api/system/config/attestation` `crt` | 2573-2585 | PPA, chip provisioned: `crt` = the device certificate stored in the secure element (ATECC608), `genuine` signed by slot 0 | `hwv` `PPA rev 2.2`, provisioned shape (`crt`), but the certificate's issuer is `Encedo EPA Custody CA` — an EPA-custody issuer on a PPA identity (sim artefact). **Local hem-playground (f475f49, STEP-M14-280):** without `PG_ATT_KEY` / `PG_ATT_CERT` in the playground's `.env` (its shared attestation key and the Encedo-issued certificate, which only the hosted server holds) the reply has `genuine` but neither `crt` nor a CSR — `test_config_live:173` fails (fresh-chip shape, `csr` missing); with a P-256 key and a self-signed certificate generated locally in `.env`, `crt` is returned (provisioned shape) and the test passes — a configuration of the playground, not of the module code | 1.3.1 release PPA, 2026-12-11: the provisioned shape. `crt` present, no `csr` / `key`, and the leaf parses (`ehem_cert_inspect`, valid 2024-03-04 .. 2027-03-04). This matches the OAS for a provisioned PPA. Not settled: the test does not print the issuer, so the sim's EPA-custody-issuer question stays open here (an `openssl x509` of the `crt` would settle it) | No SDK action: the SDK does not interpret the issuer; `test_config_live` asserts the shape only (a self-hosted module needs the generated pair; the CI prototype makes one in the job, STEP-M14-280). STEP-M14-260 reworks attestation; the physical device records the real PPA issuer. |
| 2026-11-27 | `GET /api/system/config/attestation` on 1.3.1 — the shape and the `genuine` SIG | 2571-2597, 2614-2619, 10707-10743 | every build answers; a provisioned PPA `{crt, genuine}`; `csr` standard base64 DER PKCS#10 (not PEM); `genuine` `<SKID>.<TS>.<SIG>`, SIG raw r‖s (64 B) over SHA-256 of the TS string (DEV-484, was DER) | `v1.3.1-sim` (STEP-M14-260, after the lead's 17:19Z re-initialisation; `test_config_live`, both builds): `{crt, genuine}` only — no `csr`, no `key` (the provisioned-PPA release shape); `crt` parses (`ehem_cert_inspect`: serial `02`, a `#<serial hex>` subject CN, valid 2026-11-08 .. 2029-11-07); its issuer is still `Encedo EPA Custody CA` (the row above, re-checked with `openssl x509`); `genuine` 134 characters, three segments, the SKID 20 bytes, SIG exactly 64 bytes | 1.3.1 release PPA, 2026-12-11 (three crypto builds): `crt` and `genuine`, no `csr`, no `key` (the provisioned-PPA shape). `genuine` has three segments and a 64-B raw r‖s SIG; the logged run also shows 134 characters and a 20-byte SKID. This matches the OAS and `v1.3.1-sim` | Matches the OAS (the issuer aside — the row above). The SDK renames `csr_pem` → `csr_b64`, maps 409 → `EHEM_ERR_STATE` and passes `genuine` through unverified (REQ-SYS-011, D17). |
| 2026-11-27 | `GET /api/system/config/attestation/{nonce}` (new since 1.2.2, DEV-474) | 2891-2966, 8993-9006 | the path remainder is the nonce: unpadded base64url, 32..64 B (43..86 chars); `genuine` `<nonce>.<SKID>.<TS>.<SIG>` with the nonce exactly as sent, SIG raw r‖s over SHA-256 of `<nonce>.<SKID>.<TS>`; a bound token is at least 166 characters; same reply members as the nonce-less GET | `v1.3.1-sim` (`test_config_live`, both builds): random 32- and 64-byte challenges (43 / 86 characters, `-` / `_` allowed) → 200; `genuine` begins with the segment as sent and a dot, four segments, 178 / 221 characters, SIG 64 bytes; the SKID and the `crt` equal the nonce-less call's (the same signer and certificate) | 1.3.1 release PPA, 2026-12-11: random 32- and 64-B challenges (43 / 86 chars) → `genuine` begins with the segment as sent and a dot. It has four segments, 178 / 221 characters and a 64-B SIG. The SKID, the shape and `crt` equal the nonce-less call's. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_system_attestation_nonce` encodes the challenge, checks the binding (prefix + four segments, else `EHEM_ERR_PROTOCOL`) and leaves SIG to the verifier (REQ-SYS-018). |
| 2026-11-27 | `POST /api/system/config/attestation` (new since 1.2.2) — a device-only token | 2690-2725, 2806-2819, 10821-11025 | `{"attestation":<compact JWS>}`; header `alg` ES256, `typ` `encedo-attest+jwt`, `kid` = lowercase hex SHA-1 of the signer's 04‖X‖Y, `jwk` P-256; payload `iss` `https://attest.encedo.com`, `aud` / `nonce` as sent, `exp` = `iat` + 300, `jti`, `device` (`assurance` `hard` = PPA secure element, `soft` = EPA), `auth` for the bearer's login (DEV-511); any valid token without `kid` | `v1.3.1-sim` (`test_attest_live`, both builds; a passphrase session's cached bearer): as the OAS — the ES256 signature (raw r‖s over `<header>.<payload>`) verifies with the header `jwk`; the header `kid` is the SHA-1 of the `jwk` point and equals the SKID of the GET attestation's `genuine` (the value is not recorded here: a key id); `aud` / `nonce` echoed; `exp` − `iat` = 300; `device`: `hwv` `PPA rev 2.2`, `fwv` `Encedo nGINE FW v1.3.1-sim`, `blv` present, **`assurance` `hard`** although the virtual HEM has no ATECC608 (it signs in software — a consequence of its PPA identity), `cc_mode` 0, `policy` the module's three (`raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list`), no `fw_cid` / `bl_cid` (no release CIDs on the sim build, OAS 10982-10987); `auth`: `v` 1, `mth` `pwd`, `iat` present, `age` a few seconds, `tts` true, no `org` (the SDK sends no `Origin`), no `akid` | 1.3.1 release PPA, 2026-12-11: header `alg` ES256, `typ` `encedo-attest+jwt`, and a `kid` that is the SHA-1 of the `jwk` point and equals the GET `genuine` SKID. The ES256 signature is valid with the `jwk`. `aud` / `nonce` are echoed, and `exp − iat` = 300. `device`: `hwv` `PPA rev 2.2`, `fwv` `Encedo nGINE FW v1.3.1`, `blv` v2.0.2, `assurance` `hard` (a real secure element here), `cc_mode` 4, `policy` [`pubkey_in_search`, `pubkey_in_list`], and `fw_cid` / `bl_cid` present (the sim build has neither). `auth`: `v` 1, `mth` `pwd`, `tts` true, no `org` / `akid`. This matches the OAS | Matches the OAS; the `hard` assurance of the virtual HEM proves nothing about a secure element — a verifier must not trust a sim token. The SDK returns the JWS verbatim with its header / payload decoded and verifies nothing (REQ-SYS-019, D17; verification helpers BACKLOG item 13). The physical PPA's token: STEP-M14-310. |
| 2026-11-27 | `POST /api/system/config/attestation` with `kid`, `include_metadata` and the signature PoP | 2707-2775, 10937-10948, 11028-11131 | with `kid`: scope exactly `keymgmt:use:<kid>`, HTTPS; the `key` block (`kid`, `type`, `pubkey.primary`, `modes`, `properties`, `created`, `updated`; `label` / `descr` with `include_metadata`); `pop_args` `{}` on an ExDSA key → `pop.signature`, ECDSA raw r‖s over `len16 ‖ "encedo-attest-pop:v1:sig" ‖ len16 ‖ aud ‖ len16 ‖ pubkey ‖ len16 ‖ nonce`; an unknown `kid` → a token without `key`, but 400 with `pop_args` | `v1.3.1-sim` (`test_attest_live`, both builds): an `EHEMTEST` SECP256R1 `ExDSA` key → `key.kid` / `type` / `label` as created, `pubkey.primary` = the 33-byte compressed point `ehem_key_get` returns, `modes` listed; `pop.signature` 64 bytes that verifies (P-256 / SHA-256, raw r‖s) with the key over that canonical input — every field, the prefix included, carries its 2-byte length (firmware `hem_canon_sig`); the same `kid` without `pop_args` / metadata → `key`, no `label`, no `pop`; an unknown `kid` with `pop_args` `{}` → 400, without → 200 with no `key` | 1.3.1 release PPA, 2026-12-11: an ExDSA key gives a `key` block whose kid / label / type / pubkey match the key, with `modes` listed and the label from `include_metadata`. `pop.signature` is 64 B and verifies with the key over the canonical input. The same `kid` without `pop_args` / metadata gives `key` with no `label` and no `pop`. An unknown `kid` with `pop_args` → 400, without them → 200 with no `key`. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_system_attest` sends the kid as given with its per-KID bearer, refuses a kid on `http://` before any bearer, and passes the PoP through unverified; the ECDH / KEM / HPKE methods were not probed live (open probe below). |
| 2026-11-27 | `GET /api/logger/key/{nonce}` (new since 1.2.2, DEV-501) | 8047-8085, 9050-9062, 12779-12807 | the device signs `encedo-logger-key:v1:` ‖ the caller's 32..64-byte challenge (unpadded base64url in the path) and echoes it in standard base64 | `v1.3.1-sim` (`test_logger_live`, both builds): random 32- and 64-byte challenges → 200, `nonce` decodes to exactly the challenge, the proof verifies with `ehem_logger_key_verify`, `key` equal to the plain route's | 1.3.1 release PPA, 2026-12-11: random 32- and 64-B challenges → `nonce` decodes to exactly the challenge, the proof over the label ‖ challenge verifies, and `key` equals the plain route's. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_logger_key_challenge` checks the echo (else `EHEM_ERR_PROTOCOL`); `ehem_logger_key_verify` checks the proof (REQ-SYS-020, REQ-SYS-021). |
| 2026-11-26 / 27 | TLS on the HTTPS port | 46 | the device terminates TLS 1.3 itself (ChaCha20-Poly1305 / AES-256-GCM) with its own certificate, the keystore record `DNS:<hostname>` | the module is reached through the playground's TLS front end: on 2026-11-27 it presented a Let's Encrypt certificate (issuer `YE1`, CN `playground.ence.do`, SAN `*.playground.ence.do`, `playground.ence.do`) over TLS 1.3 / `TLS_AES_256_GCM_SHA384` — the TLS peer is the front end, not the module (on this module the configured host name equals the URL host; in general it need not). **Local hem-playground (f475f49, STEP-M14-280):** Caddy 2.10 ends TLS with its local CA — root `Caddy Local Authority - 2026 ECC Root` (10 years), an ECC intermediate, a leaf per module name issued on demand (empty subject, SAN `DNS:test.localhost`, 12 h lifetime), TLS 1.3; the SDK verifies it with the root as `EHEM_TEST_CACERT` (taken with `docker compose cp`; no `EHEM_TEST_INSECURE`); the module is chosen by the TLS server name, so the URL is `https://test.localhost`; a new root with every fresh `caddy` volume | 2026-12-12 (STEP-M14-310, the 1.3.1 release PPA, `openssl s_client` 3.0.13): the unit terminates TLS itself — TLS 1.3 only (a TLS 1.2 ClientHello → alert 70 `protocol_version`); of the TLS 1.3 suites it accepts `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` (from the client's default offer it chose ChaCha20) and refuses `TLS_AES_128_GCM_SHA256` (alert 40); key exchange X25519, an ECDSA / SHA-256 server signature; the leaf: subject CN = the unit's host name, SAN that `DNS:` name only, issuer Let's Encrypt `YE1`, valid 2026-12-07 → 2027-03-07, verified under system trust — as the OAS | Live tests never derive the expected host name from `EHEM_TEST_URL` (REQ-TEST-009, `EHEM_TEST_HOSTNAME`). The device's own TLS (version, suites, keep-alive, the check-in `newcrt` install) is not observable through the front end: STEP-M14-190 probed the front end (the HTTP version / ALPN row below: `http/1.1` only); the physical validation covers the device. |
| 2026-11-26 | busy window after `auth/init` (PPA disk format) | 966-967 vs 157-166 | OAS-internal conflict: `auth/init` says "busy (409 on non-`/api/system/*` endpoints) until done"; the processing-order section says every `/api/` endpoint except `GET /api/system/status` and `GET /api/system/version` answers 409 | not observed (the module is initialised; init / wipe are attended-only, REQ-TEST-007). **Local hem-playground (f475f49, STEP-M14-280):** four attended inits (19:17, 19:30, 19:30, 20:11Z): `format` read `done` ~4 s after the init reply each time (the driver's status poll), as on the hosted module (the lead's run below); the 409s inside the window were not probed | not exercised (it needs `ehem_device_init` on the unit: the attended wipe and init, with the 409s probed inside the format window) | The firmware source decides for 157-166: `api_busy_check()` (Firmware/src/misc.c:154-167, install or disk format) is called by the `/api/system/*` handlers too (api_system.c:372 selftest, :530 / :954 check-in, :1232 config GET, :3406 reboot, …) but not by status (:90) or version (:252); the comment above it (misc.c:152-153, "outside /api/system") and OAS 966-967 are stale. STEP-M14-140 documents the post-init busy window (REQ-AUTH-011): `include/ehem/auth.h` `ehem_device_init` and the API-GUIDE "Migrating from 1.x" row say every endpoint except status / version answers 409 until `ehem_system_status()` `format` reads `done`, and the call does not wait (D9); STEP-M14-030 maps the 409 to `EHEM_ERR_STATE`. |
| 2026-11-27 | plain HTTP (port 80); `/api/keymgmt/*`, `/api/crypto/*` over HTTP → 418 | 289-296, 325, 354 | keymgmt / crypto (and attestation with `kid`) answer 418 with an empty reason phrase over plain HTTP; all other endpoints work over HTTP; the bearer is checked before the TLS check (Firmware/src/api_keymgmt.c:226-235) | `v1.3.1-sim`, raw `curl` (not the SDK): plain HTTP **is served** on port 80 through the playground front end (`GET /api/system/version` 200, keep-alive); `GET /api/keymgmt/list` without a bearer → 401; with a valid bearer (scope `keymgmt:use:` of a KID the module does not hold, so it grants nothing) `GET /api/keymgmt/get/<kid>` → `HTTP/1.1 418 ` (empty reason phrase, empty body) and `POST /api/crypto/hmac/hash` → 418, while the same `get` over HTTPS → 404 and `GET /api/system/status` over HTTP → 200 — as the OAS | 2026-12-12 (STEP-M14-310, the 1.3.1 release PPA; a scratch libcurl client with the bearer of an SDK login over HTTPS — scope `keymgmt:use:` of a KID the unit does not hold — kept in memory): over plain HTTP `GET /api/system/version` and `GET /api/system/status` → 200; `GET /api/keymgmt/list` without a bearer → 401; with the bearer `GET /api/keymgmt/get/<kid>` → `HTTP/1.1 418 ` (empty reason phrase, empty body) and `POST /api/crypto/hmac/hash` → 418, while the same two over HTTPS → 404 and 406 (the absent KID) — as the OAS (and, for the `get`, the virtual HEM); every reply `Connection: close` (no keep-alive asked) | Matches the OAS. The SDK never sends a keymgmt / crypto request on an `http://` context: `EHEM_ERR_ARG` with the TLS detail before the bearer is acquired (REQ-NET-007, STEP-M14-030); a device 418 that still arrives maps to `EHEM_ERR_ARG` (REQ-API-013). Auth / system calls stay usable over `http://` (the wipe after the upgrade, OAS 452-463 — physical, STEP-M14-310). |
| 2026-11-27 | JSON body limit 7300 B → 413 | 104, 352 | a JSON POST whose `Content-Length` exceeds 7300 B (`MAX_POST_JSON_BODY`, Firmware/src/api.h:78) is refused with 413 before the body is read or the route matched (Firmware/src/api.c:1963-1965) | `v1.3.1-sim`, raw `curl` over HTTPS without a bearer to `POST /api/system/status` (a GET-only route): an 8000-B JSON body → 413; a 7300-B body passes the size check and reaches the router (404, no POST route); a small body → 404 — the limit is enforced, at 7300 B | 2026-12-12 (STEP-M14-310, the 1.3.1 release PPA, raw `curl` over HTTPS without a bearer, `POST /api/system/status`): JSON bodies of 100 B and 7300 B → 404 (past the size check, no POST route); 7301 B and 8000 B → 413 — the limit is exactly 7300 B, as the OAS. Through the SDK no over-limit body is sent (`test_pqc_live`: the 8965-B ML-DSA-87 verify refused locally, a 7297-B body served) | Matches the OAS. The SDK refuses a device body over 7300 B locally (`EHEM_ERR_ARG`, `http_status` 0, no login, nothing sent — REQ-NET-007); a device 413 maps to `EHEM_ERR_ARG` with `http_status` 413 (REQ-API-013). The live leg `test_pqc_live` (ML-DSA-87 verify of a 2048-B message, ~8.9 KB) is refused locally. |
| 2026-11-27 | unknown KID: `DELETE /api/keymgmt/delete/{kid}`, `GET /api/keymgmt/get/{kid}` | 4627, 4707-4710 | no record with the KID → 404, empty body (DEV-438); 406 is a storage failure | `v1.3.1-sim`: the second delete of a just-deleted `EHEMTEST` key → 404, and a get of it → 404 (empty body; baseline N6 confirmed); without a bearer the delete answers 401 with an empty body | 1.3.1 release PPA, 2026-12-11: a second delete of a just-deleted `EHEMTEST` key → 404, and a get of it → 404 → `EHEM_ERR_NOT_FOUND`. This matches the OAS and the virtual HEM. Not checked: the empty body and the no-bearer 401 | Matches the OAS. The device table maps 404 → `EHEM_ERR_NOT_FOUND` (`http_status` 404) and 406 → `EHEM_ERR_DEVICE`; `map_406_not_found` is removed (REQ-API-013, REQ-KEY-004; `test_keymgmt_mutate_live` asserts both). |
| 2026-11-27 | `GET /api/system/status` `cc_mode`, `logger` / `defrag` / `keystore`, `storage`, `format` | 10011, 10049-10067, 10094-10135 | `cc_mode` is required (0..255, 0 = CC mode); `logger`, `defrag`, `keystore` appear only in their fault state; `storage` (PPA only) is two `"<sectors-1>:<rw\|ro\|->"` entries; `format` (PPA only) after a disk format since power-up | `v1.3.1-sim` (unauthenticated GET through the SDK): `cc_mode` 0 present; no `logger`, `defrag` or `keystore` (no fault state); `storage` two entries, both `<n>:-` (neither disk mounted); `format` `done`; `fls_state` 0; no `hostname` (row above) | 1.3.1 release PPA, 2026-12-11: `cc_mode` 4 present (the sim: 0). No `logger`, `defrag` or `keystore`. `storage` has two entries in the OAS form (`<sectors-1>:<mode>`): disk 0 `rw`, disk 1 `-`. No `format` (no disk format since power-up; the sim showed `done`). `fls_state` 0. This matches the OAS | Matches the OAS. `ehem_status_info` parses `cc_mode` as optional (`has_cc_mode`) although the OAS requires it; `test_system_live` asserts it present and the storage form on a PPA (`hwv` `PPA …`); the three fault strings are unit-proven only — the virtual HEM cannot produce those states on demand (STEP-M14-080, REQ-SYS-001). |
| 2026-11-27 | `GET /api/system/version` `fwc` / `blc` and the bootloader group | 1644-1647, 10156-10177 | release CIDs (`fwc`, `blc`) only on release builds; `blv` / `blk` / `bls` / `blc` only when the bootloader footer's Publisher equals the firmware's | `v1.3.1-sim`: no `fwc` and no `blc` (a simulator build carries no CID); `blv` `Encedo Secure Bootloader v2.0.2` with `blk` / `bls` present | 1.3.1 release PPA, 2026-12-11: the release CIDs are there: `fwc` and `blc` reported, with `blv` `Encedo Secure Bootloader v2.0.2`. This is the OAS's release-build branch (the sim build has none), which answers REQ-SYS-002. The test does not print `blk` / `bls` | Matches the OAS. `fwc` / `blc` are optional (NULL) and only printed by `test_system_live` (REQ-TEST-009); `fw_major` / `fw_minor` / `fw_patch` parse 1 / 3 / 1 from the `-sim` name and `ehem_system_check_firmware` answers `EHEM_OK` (STEP-M14-080, REQ-SYS-002, REQ-SYS-015). |
| 2026-11-27 | `GET /api/system/config` `devid`, `policy`, `eid_sign`, `http_option_dosprot_mode`, `instanceid` | 437, 2061-2063, 10325-10399 | `devid` removed in 1.3.0; the required list has `policy` (`[]` = none), `eid_sign`, `http_option_dosprot_mode` (0..4); `instanceid` only on an initialised device | `v1.3.1-sim`: no `devid`; `policy` `[]` — no device policy, so raw ECDH works only on keys with mode `ECDH_RAW` and list / search replies carry no public keys; `eid_sign` present; `http_option_dosprot_mode` 0; `instanceid` present. **Local hem-playground (f475f49, STEP-M14-280):** initialised with `ehem_init_params.policy` 0 → `policy` `[]` (`has_policy` true, 0) while the hosted module carries 0x7 since 17:19Z — the two modules cover both branches | 1.3.1 release PPA, 2026-12-11: `policy` 0x6 (`pubkey_in_search`, `pubkey_in_list`; no `raw_ecdh_enabled`), the value the user's initialisation set. `eid_sign` present, `http_option_dosprot_mode` 2 (the sim: 0), `instanceid` present. This matches the OAS. Not checked: `devid` (the SDK struct has no field) | Matches the OAS. `ehem_config_info` has no `devid` and requires only `hostname` + `user`; `has_policy` true / `policy` 0 on this module — STEP-M14-170 (raw ECDH) and STEP-M14-240 (public keys in list / search) branch on it; `test_config_live` asserts `has_policy` and prints the value (STEP-M14-080, REQ-SYS-004). |
| 2026-11-27 | `GET /api/system/selftest` — the 1.3.1 reply, the background KAT, the scope | 1699-1797, 10191-10246 | every call re-runs all self-tests (also those `cc_mode` disables: their failures go to `fls_raw` only); TRNG / temperature / policy / key-repository / configuration-CRC synchronous, the KAT in a background task (`kat_busy` only when one was already running); the reply adds `cc_mode`, `fls_raw`, `selftests {kat, trng, temp, integrity}`; exact scope `system:config` on an initialised device (DEV-501, 403 otherwise); one on-demand run at a time — a second call 409, not queued | `v1.3.1-sim` (`test_config_live` alone 21:55Z and in the suite run below, through the 2.0 SDK): 200 with `fls_state` 0, `last_fls_state` 0, `cc_mode` 0, `fls_raw` 0, `selftests` all four `true`, `se_state` 0 (the PPA field), `kat_busy` absent, `repo_stats` present; about 4 s wall clock per call (the 2026-11-26 baseline: about 4 s too); the `system:config` bearer is accepted. **One run at a time holds:** two `test_config_live` processes started together (22:12Z, one hold of the lock) — one self-test got **409** (empty body) while the other ran, → `EHEM_ERR_STATE`, and its one retry after the paced pause (the retry context's 2 s pace) passed; the other process passed at once. The 403 of another scope was not provoked (the public binding always asks for `system:config`) | 1.3.1 release PPA, 2026-12-11: 200 with `fls_state` 0, `last_fls_state` 0, `kat_busy` not set, `se_state` 0, `cc_mode` 4, `fls_raw` 0, and `selftests` {kat true, trng true, temp not true, integrity true} (the SDK reads an absent `last_fls_state` / `temp` as 0 / false too). `temp` off with `cc_mode` 0x04 (temperature disabled) is what the OAS says (the sim: all true, `cc_mode` 0). `repo_stats` present. About 2 s for the call (the sim: about 4 s), and the `system:config` bearer was accepted. Not provoked: the concurrent-run 409 and the 403 | STEP-M14-090 (D17): `ehem_selftest_info` gains `cc_mode` / `fls_raw` (-1 when absent) and `has_selftests` + `st_kat` / `st_trng` / `st_temp` / `st_integrity`, the header documents the background KAT and the exact scope; the 409 → `EHEM_ERR_STATE` without a retry and the 403 → `EHEM_ERR_SCOPE_DENIED` are unit-proven (`test_config` `test_selftest_409_and_403`); `test_selftest_live` retries a STATE once after a pause (a concurrent run on the shared module — seen live, the note in the virtual column). |
| 2026-11-27 | `GET /api/system/selftest` `repo_stats` `fragmented` / `freeslots` | 10232-10243 | `fragmented` = the deleted records' space as an integer percentage of all walked records' space; `freeslots` = free 32 B chunks after the end of the key log (the firmware: Firmware/src/repo.c:3843 `deleted * 100 / used` chunks, :3770 `(end - addr) / chunk` at tag 1.3.1) | `v1.3.1-sim`: **`fragmented` 0 and `freeslots` 510 on every run** — in the suite run below `total` 2, `deleted` 1897, `fragmented` 0, `freeslots` 510, while `GET /api/system/defrag/check` in the same run reported `used` 1007324 B and `deleted_size` 1006960 B (99.96 % of the log deleted: the firmware's formula gives 99); `freeslots` has stayed 510 since the 2026-11-26 baseline (N8) while the log grew and was re-created (the 17:19Z re-initialisation) — the simulator does not compute either value as the contract says | 1.3.1 release PPA, 2026-12-11: `total` 3, `deleted` 416, `fragmented` 97, `freeslots` 20105. Seconds later, after one more key deletion (`deleted` 417), `defrag/check` reported `used` 143200 B and `deleted_size` 139456 B, i.e. 97.4 %. That fits the OAS / source formula (`deleted * 100 / used` chunks, floored to 97), not the sim's constant 0 / 510. `freeslots` cannot be checked from the runs | No SDK change: both pass through as integers (-1 only when absent); `test_selftest_live` asserts neither (only `repo_total` ≥ 0); the reclaim decision reads `ehem_system_defrag_check()`, not these. The unit fixtures carry the OAS meanings. |
| 2026-11-27 | `GET /api/system/checkin` — the `csn` claim of the challenge | 1833-1835 | `csn` (base64 of the TLS certificate serial, up to 32 B) only when a TLS certificate is loaded in the HTTPS server **and** the host name is `<name>.ence.do` (DEV-502) | `v1.3.1-sim`: **no `csn`** in any challenge (`test_checkin_live` alone 21:57Z and in the suite run below; also every earlier M14 run — `current_serial` NULL), although the module's configured host name has the `<name>.ence.do` form and its key store holds the TLS certificate record — consistent with the rule if the module has no HTTPS server of its own: its TLS is the playground front end's (the TLS row above), and the firmware reads the serial from the certificate its HTTPS server loaded (Firmware/src/httpsd.c:491-493, the claim at api_system.c:586-592) | 1.3.1 release PPA, 2026-12-11: the challenge carries `csn` (`current_serial` present). This matches the OAS for a unit whose own HTTPS server loaded its certificate and whose configured host name has the `<name>.ence.do` form; the virtual HEM never sent it. Not checked: whether `current_serial` equals the served TLS leaf's serial (no test reads the served certificate) | `ehem_checkin_info.current_serial` stays NULL (tolerant); system.h states the 1.3.1 rule (STEP-M14-090); the harvest is unit-proven (`test_checkin` `test_checkin_harvests_chain_and_serial`, REQ-SYS-006). |
| 2026-11-27 | `POST /api/system/checkin` — the reply (`status`, `newcrt`, the echoes) | 1914-1960, 10291-10320 | `status` the decoded action (`OK` / `L` / `W` / `R` / `B` / `U` / `???`); `newcrt` `OK` / `ERROR` only when the cloud reply carried a certificate (`OK` = replaced or already current, used after a reboot); `newfws` / `newuis` echo the cloud's claims; the RTC set after the reply when 1631050000 < `iat` < 4102444800 | `v1.3.1-sim`, the check-in relayed to `api.encedo.com` (`test_checkin_live` alone 21:57Z, ~2 s for the three legs, and in the suite run below): `status` `OK`, **no `newcrt`** (the cloud delivered no certificate — no `newcrt` claim in its reply, `newcrt_chain` NULL, as in every M14 run), `newuis` present (the cloud's echo; PPA build), no `newfws` — as the OAS | 1.3.1 release PPA, 2026-12-11: `status` `OK`, no `newcrt` (the cloud delivered no certificate), `newuis` present, no `newfws`. This matches the OAS and the virtual HEM. Not exercised (attended): a delivered certificate → `newcrt` `OK`, served after `ehem_system_reboot` | STEP-M14-090 (D17): `cert_updated` = `newcrt` == `"OK"` — false here, consistent with the absent `newcrt` (asserted by `test_checkin_live`); the OK / ERROR semantics, the leg-named failures and the REQ-NET-005 detail per `newcrt` are unit-proven (`test_checkin`); the expired-certificate recovery cannot occur on the virtual HEM (its TLS is the front end's). |
| 2026-11-27 | `POST /api/auth/token` requested `scope` (the grammar) | 263-268, 812-817, 9199-9226 | the requested scope is required and validated: one value (a string) or an array of 1..8 values, no duplicate, at most one `storage:*`; a value is one of 14 fixed names, `keymgmt:use:<32 hex>` or `storage:disk<N>[:ro\|:rw]` with N 0..1 (0..2 only in a DEBUG build), at most 44 chars; anything else → 400, checked after the JWT, `iss` and `jti` (the nonce is consumed) | `v1.3.1-sim`, raw logins built with the SDK's internal eJWT signer past the client check (`test_auth_live`): `storage:disk2` → 400 (release rules — not a DEBUG build), an array of nine valid, distinct values → 400; the same raw login with `keymgmt:list` → 200 — as the OAS | 1.3.1 release PPA, 2026-12-11 (raw logins past the client check): `storage:disk2` → 400 (release rules, not a DEBUG build), a nine-value array → 400, and `keymgmt:list` → 200. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The SDK checks the grammar before any I/O: an invalid value is `EHEM_ERR_ARG`, `http_status` 0, nothing sent (`ehem_auth_ensure_token`, `ehem_ext_request`, `ehem_ext_confirm_begin`; storage disk 2 refused); a residual 400 is `EHEM_ERR_ARG` / 400 naming the scope (REQ-AUTH-013, STEP-M14-130). The array form for scope sets is STEP-M14-160's. |
| 2026-11-27 | login reply padding (`POST /api/auth/token`) | 645, 734-739 | every reply of the token `POST` (the 200 and every failure) is delayed to at least 500 ms after the request reached the handler; after more than 3 failures to 1500 ms, until a success more than 15 s after the last failure (device-wide); the challenge `GET` is not delayed | `v1.3.1-sim`, through the playground front end, client pace 150 ms: the token `POST` took 809-839 ms (the 200 and both 400s alike) against 311-324 ms for the undelayed challenge `GET` of the same login — about 500 ms added, as the OAS; the 1500 ms escalation was not exercised (two failures per run, each run starting with successful logins) | 1.3.1 release PPA, 2026-12-11: the token `POST` took 549-551 ms (the 200 and both 400s alike) against 45-69 ms for the undelayed challenge `GET`: about 500 ms added, as the OAS says. The timings are printed, not asserted. Not exercised: the 1500 ms escalation | No SDK action. The client scope check keeps a malformed scope from costing a padded failure and from counting toward the device-wide escalation (REQ-AUTH-013). |
| 2026-11-27 | the uptime clock (RTC not set, `trusted_ts` off) and the challenge `exp` | 741-749, 9387-9390 | the challenge `exp` is device time + 60 s; before the first RTC set the device time is the uptime (e.g. `exp` 101), and an epoch `exp` in the `auth` JWT always passes by design | not provokable on this module: its RTC is set (logins issue bearers with a TTL of 3598-3599 s of the requested 3600, `test_auth_live`); an RTC-unset state needs a fresh module or a wipe — not allowed in this run (lead decision L14). **Local hem-playground (f475f49, STEP-M14-280):** a module initialised with `trusted_ts` off and rebooted (20:11Z): RTC unset, `tts` false; the challenge GET answered 200 but its `exp` was the host's epoch time + 60 (1795810345 at host time 1795810285), **not** uptime + 60 — the simulator keeps the server's clock and only hides it from `status` (a difference from the OAS); a login with the automatic check-in off then succeeded and set the RTC (`status` `ts` back, no check-in: the `iat` rule). With `trusted_ts` on the same reboot gave a 403 challenge until a check-in | not exercised (the unit's RTC is set and `trusted_ts` is on: `tts` true in the attestation `auth` block, bearer TTL 3600 s. Needs a unit with `trusted_ts` off whose RTC is not set (attended; a wiped unit boots with `trusted_ts` on)) | Unit only (`test_auth` `test_drift_uptime_clock_no_recovery`): a challenge `exp` below 1631050000 (the firmware's epoch floor, api_auth.c:480) is no drift evidence, so a 401 there is `EHEM_ERR_AUTH_FAILED` with no check-in (REQ-AUTH-004 rev 2, STEP-M14-130); the self-hosted module of STEP-M14-280 could not: the playground answers with its server clock (the note in the virtual column), so the uptime clock stays unit-proven until STEP-M14-310. |
| 2026-11-27 | 403 / 409 of the auth endpoints (`auth/token`, `auth/init`, `ext/request`, `ext/token`) | 345, 643-646, 692-693, 863-864 | 403 when the RTC is not set (on `auth/token` only with `trusted_ts` on), then 409 when not initialised / busy (install, post-init disk format) | not provokable on this module: its RTC is set and it is initialised and idle; provoking either needs a fresh module before its first check-in, or an init / wipe — not allowed in this run (lead decision L14); the lead's attended run later saw the `auth/init` 403 and the second-init 409 (17:19Z, its section below). **Local hem-playground (f475f49, STEP-M14-280):** on arrival (unseeded, RTC unset) `GET /api/auth/init` → 403 before the check-in, served after it (the challenge leg of each of the four inits), and the challenge `GET /api/auth/token` → 409; a second `ehem_device_init` on the initialised module → 409 at the challenge leg → `EHEM_ERR_STATE` "device already initialised" (after each init); after `ehem_system_reboot` with `trusted_ts` on (19:55Z) the challenge → 403, a login with the automatic check-in recovery off → `EHEM_ERR_DEVICE` (`http_status` 403) "device RTC not set", with it on → `EHEM_OK` after one check-in, RTC set. **A difference in the challenge's check order:** the playground answers 409 (not initialised / busy) before its `trusted_ts` 403 (server/sim/auth.mjs:51-52, the token `POST` :58-59), the OAS (643-646) and the firmware (api_auth.c:150-166, the `POST` :302-315) the reverse — and the firmware's default configuration, which a device with no valid stored configuration (fresh or wiped) boots with, has `trusted_ts` on (main.c:814-816, 843-845), so by the source a wiped device whose RTC is not set answers the challenge 403 where the playground answered 409. `ext/request`, `ext/token` and the busy 409 were not provoked | not exercised (the unit is initialised, idle and has its RTC set. The 403 challenge of a wiped unit before its check-in and the not-initialised / busy 409s need the attended wipe / init) | Unit-tested only (`test_auth`, `test_ext`, `test_init`, `test_status_map`, `test_checkin`): the four RTC endpoints' 403 → `EHEM_ERR_DEVICE` "device RTC not set" (after the one check-in recovery on the challenge `GET`, `ext/request` and `ext/token`; at once on the token `POST` and `auth/init`), a login 409 (challenge or token `POST`) → `EHEM_ERR_STATE` with no check-in, a recovery check-in refused with 409 (busy) → `EHEM_ERR_STATE` (REQ-AUTH-003, REQ-API-013). The self-hosted module of STEP-M14-280 showed the `auth/init` 403, the challenge 403 with the recovery off and on, and both 409s through the SDK as stated (the note in the virtual column). No SDK change for the order difference: by the SDK's rules a device's 403 to a login on a wiped device costs one recovery check-in, after which (if the check-in succeeds) the retry meets the 409 → `EHEM_ERR_STATE` — STEP-M14-310 observes it. |
| 2026-11-27 | verify result: `POST /api/crypto/exdsa/verify`, `hmac/verify`, `pqc/mldsa/verify` | 339, 5870-5874, 5443-5447, 7722-7728 | every completed check is 200 with `{"verified": true\|false}` — "clients must read the field" (firmware `verify_reply`, api_crypto.c:169-173) | `v1.3.1-sim`, through the 2.0 SDK (`test_verify_live`, `test_hmac_live`, `test_pqc_live`): as the OAS — `true` for the device's own Ed25519 signature, SHA2-256 MAC, derived-mode (X25519 pubkey) MAC, ML-DSA-65 / -44 signatures and the ML-DSA-65 ctx round trip; `false` for a flipped Ed25519 bit, a truncated message, a 63-byte Ed25519 signature (a wrong EdDSA length is `false`, not 400 — OAS 11984-11985), a flipped SHA2-256 MAC bit, a flipped derived-mode MAC bit, a flipped ML-DSA-65 bit, an ML-DSA-65 ctx signature verified with another ctx and with none | 1.3.1 release PPA, 2026-12-11: every completed check returned 200. `true` for the device's own Ed25519 signature, SHA2-256 MAC, derived-mode MAC and ML-DSA-65 / -44 signatures. `false` → `EHEM_ERR_VERIFY_FAILED` for a flipped Ed25519 bit, a truncated message, a 63-B Ed25519 signature, a flipped SHA2-256 / derived MAC bit, a flipped ML-DSA-65 bit and an ML-DSA-65 ctx signature checked with another ctx or none. This matches the OAS and `v1.3.1-sim` | Root cause 1 closed (STEP-M14-040): the three bindings return `EHEM_OK` only for `true`, `EHEM_ERR_VERIFY_FAILED` (`http_status` 200) for `false`, `EHEM_ERR_PROTOCOL` for any other 200 (REQ-OPS-003, REQ-OPS-005, REQ-OPS-008). |
| 2026-11-27 | `POST /api/crypto/pqc/mldsa/verify`, a signature of another set's size | 7724-7728, 12771-12777 | `false` also when `sign` does not have the key's signature size (and for an internal failure of the check) | `v1.3.1-sim`: an ML-DSA-44 signature (2420 B) verified against an ML-DSA-65 key (3309-B signatures) → 200 `{"verified": false}` — as the OAS, not a 400 | 1.3.1 release PPA, 2026-12-11: an ML-DSA-44 signature verified against an ML-DSA-65 key → 200 `{"verified": false}` → `EHEM_ERR_VERIFY_FAILED`, not a 400. This matches the OAS and `v1.3.1-sim` | Matches the OAS: `EHEM_ERR_VERIFY_FAILED`, whose detail names all three causes ("signature not valid (or not the key's signature size, or the device could not run the check)", REQ-OPS-008). |
| 2026-11-27 | key lookups of `exdsa/verify`, `hmac/hash`, `hmac/verify` mode 0 | 5960-5963, 5348-5351, 5491-5494 | exdsa/verify: kid not found → 404; hmac/hash: every failure → 406, "not found" included; hmac/verify mode 0: kid not found or a symmetric non-HMAC key (AES, `SHA1`) → 404 | `v1.3.1-sim`: a just-deleted `EHEMTEST` kid → exdsa/verify 404, hmac/hash 406, hmac/verify 404; an `EHEMTEST` AES256 key → hmac/verify 404 and hmac/hash 406 — as the OAS | 1.3.1 release PPA, 2026-12-11: for a just-deleted kid, exdsa/verify → 404, hmac/hash → 406 and hmac/verify → 404. For an AES256 key, hmac/verify → 404 and hmac/hash → 406. This matches the OAS and `v1.3.1-sim` | Matches the OAS: 404 → `EHEM_ERR_NOT_FOUND`, the hash 406 → `EHEM_ERR_DEVICE` without a remap (the header says "not found" is a 406 there). The `SHA1` key leg waits for `ehem_key_create` type `SHA1` (STEP-M14-100). |
| 2026-11-27 | `POST /api/crypto/hmac/verify` mode 0 on an **asymmetric** key | 5491-5494, 11803-11806 | mode 0 with an asymmetric `kid` → 200 `{"verified": false}`; the firmware source at `1.3.1` agrees: `CRYPTO_HashVerify` skips an asymmetric key and keeps `ret` 1 (Firmware/src/crypto.c:1416-1419), and the handler sends `verify_reply(false)` for every `ret` other than -1 / -30 / `MEMORY_E` (api_crypto.c:632-644) | `v1.3.1-sim`: an `EHEMTEST` ED25519 key in mode 0 → **404** (empty body), the same answer as for an unknown kid or an AES key — **differs** from the OAS and the source | 1.3.1 release PPA, 2026-12-11: an `EHEMTEST` ED25519 key in mode 0 → 200 `{"verified": false}` → `EHEM_ERR_VERIFY_FAILED`, as the OAS and the 1.3.1 source say. **The virtual HEM differs** (404): the row's difference is a simulator artefact | No SDK dependency: 404 → `EHEM_ERR_NOT_FOUND`, `false` → `EHEM_ERR_VERIFY_FAILED`, neither is `EHEM_OK`. The header and REQ-OPS-005 follow the OAS / source (`false`); `test_hmac_live` `test_direct_mode0_refusals` accepts either outcome (never `EHEM_OK`) and prints which; the physical validation (STEP-M14-310) settles the row. |
| 2026-11-27 | `POST /api/crypto/cipher/encrypt` reply `iv` / `tag` | 5996-5998, 12062-12082 | the device makes the IV / nonce: CBC 16 B, GCM 12 B, ChaCha20-Poly1305 12 B, always returned; a 16-byte `tag` for GCM / ChaCha20-Poly1305 only; ciphertext = the padded length (CBC) or the `msg` length | `v1.3.1-sim` (`test_cipher_live`, mode 0 and mode 2): AES256-GCM, AES128-GCM, AES192-GCM → 12-byte `iv` + 16-byte `tag`, a 40-byte `msg` → 40-byte ciphertext; CHACHA20-POLY1305 → 12-byte nonce + 16-byte tag, 40 B; AES256-CBC / AES128-CBC → 16-byte `iv`, no `tag`, 40 → 48 B; two GCM encrypts of one message → different IVs — as the OAS | 1.3.1 release PPA, 2026-12-11: AES256-GCM → 12-B `iv`, 16-B `tag`, and a 40-B `msg` gives 40 B. CHACHA20-POLY1305 → 12-B nonce, 16-B tag, 40 B. AES256-CBC → 16-B `iv`, no `tag`, 40 → 48 B. This matches the OAS and `v1.3.1-sim` | Root cause 4 (GCM IV) closed (STEP-M14-060): `ehem_ciphertext` carries `iv_len` / `tag_len`, the reply `iv` is decoded per alg (any other length, a missing `iv` or an AEAD reply without its 16-byte `tag` → `EHEM_ERR_PROTOCOL`); the 1.x fixed 16-byte decode made every GCM encrypt PROTOCOL (REQ-OPS-006). |
| 2026-11-27 | cipher `alg`: ECB removed, ChaCha20-Poly1305 added | 440, 11694-11709 | seven literals, case-sensitive (`AES128/192/256-CBC`, `AES128/192/256-GCM`, `CHACHA20-POLY1305`); `AES*-ECB` → 400 (`CRYPTO_AES_ECB 0`) | `v1.3.1-sim`: `AES256-ECB` → 400, empty body (baseline 2026-11-26 — the 2.0 SDK no longer sends it); CHACHA20-POLY1305 works in mode 0 on an AES256 key and in mode 2, a flipped tag bit → 406 — as the OAS | 1.3.1 release PPA, 2026-12-11: CHACHA20-POLY1305 works in mode 0 on an AES256 key and in mode 2 (byte-exact), and a flipped tag bit → 406. This matches the OAS. Never sent: `AES256-ECB`, which the SDK refuses locally (http 0), so the device's 400 was not observed | The SDK allowlists the seven literals: ECB and any other string → `EHEM_ERR_ARG`, `http_status` 0, nothing sent; the ECB constants are removed and `EHEM_CIPHER_ALG_CHACHA20_POLY1305` added (STEP-M14-060, REQ-OPS-006). |
| 2026-11-27 | cipher mode 0: stored key size vs `alg` | 497-499, 6094-6095, 11704-11709 | the stored AES key's size must equal the alg's (ChaCha20-Poly1305 needs `AES256`), else 400 after the lookup (a smaller alg used to take the first key bytes) | `v1.3.1-sim`: AES128-GCM on an AES256 key → 400; AES256-GCM and CHACHA20-POLY1305 on an AES128 key → 400; AES128-GCM on the AES128 key and CHACHA20-POLY1305 on the AES256 key round-trip; `ehem_random` (AES128-CBC) on the AES128 key → OK — as the OAS (baseline N3) | 1.3.1 release PPA, 2026-12-11: AES128-GCM on an AES256 key → 400, and AES256-GCM and CHACHA20-POLY1305 on an AES128 key → 400. CHACHA20-POLY1305 on the AES256 key round-trips. This matches the OAS and `v1.3.1-sim` | Documented, not pre-checked (the SDK does not know the stored size): the device's 400 → `EHEM_ERR_ARG` / 400 (REQ-API-013); `ehem_random` needed an AES128 key until STEP-M14-200 replaced it (REQ-OPS-006, REQ-OPS-002); since then it reads `GET /api/crypto/random` and needs no key (REQ-OPS-010). |
| 2026-11-27 | cipher modes 1 / 2: the derived key (`hkdf_ctx`, `hkdf_salt`) | 385-387, 6001-6012, 11662-11679 | key = HKDF-SHA512(IKM = Z, salt = `hkdf_salt` or none, info = `"encedo-encrypt:v1:<alg lowercase>:"` ‖ `hkdf_ctx`, L = 16 / 24 / 32, 32 for ChaCha20-Poly1305); `hkdf_ctx` / `hkdf_salt` 1..128 B; a decoded `hkdf_ctx` starting `encedo-` → 400 | `v1.3.1-sim`, an `EHEMTEST` CURVE25519 key and a local X25519 peer (mode 2): the device's AES256-GCM, AES128-CBC and CHACHA20-POLY1305 ciphertexts (and tags) equal a local encryption under that key, byte for byte, with `hkdf_ctx` + `hkdf_salt`, with neither, with `hkdf_ctx` only and with `hkdf_salt` only, and AES192-GCM (L 24) with both; the same inputs under HKDF-SHA256 do not match; a decrypt with another `hkdf_ctx` or without the salt → 406; `hkdf_ctx` `encedo` (6 B, not the reserved prefix) → 200 and the key matches — as the OAS | 1.3.1 release PPA, 2026-12-11 (mode 2, a local X25519 peer): AES256-GCM, AES128-CBC and CHACHA20-POLY1305 with both, neither, ctx only and salt only, plus AES192-GCM with both, all MATCH a local encryption under HKDF-SHA512(Z, salt, `encedo-encrypt:v1:<alg>:` ‖ ctx). `hkdf_ctx` `encedo` (6 B) is accepted, and another `hkdf_ctx` or a left-out salt → 406. This matches the OAS and `v1.3.1-sim`. Not sent: the reserved `encedo-` prefix | Root cause 2 closed for the cipher (STEP-M14-060): `ehem_derive_args` sends `hkdf_ctx` + `hkdf_salt` (never the 1.x `ctx`, silently ignored by 1.3.x), the 128-byte caps and the reserved prefix are checked locally (`EHEM_ERR_ARG`, no I/O); crypto_ref reproduces the key with `ref_hkdf(REF_SHA512, …)` on both backends (REQ-OPS-006). Wrap's KEK is STEP-M14-070's. |
| 2026-11-27 | `POST /api/crypto/cipher/decrypt`: GCM IV 16, CBC integrity, aad 256, unknown kid | 6151-6156, 12045-12052, 12108-12115, 6105-6108 | GCM `iv` 12 or 16 B (16 for ciphertexts made before 1.3.x); CBC: a bad padding → 406, no integrity otherwise; `aad` 1..256 B (AEAD); `kid` not found → 404 | `v1.3.1-sim`: an AES256-GCM ciphertext made locally under the mode-2 key with a 16-byte IV → decrypt 200, the plaintext back; AES256-CBC with bit 0 of the 32nd ciphertext byte flipped (the pad byte) → 406, the same ciphertext under another IV → 200 with only the first block changed; a 256-byte `aad` round-trips and a changed last `aad` byte → 406; a just-deleted kid → encrypt 404 — as the OAS | 1.3.1 release PPA, 2026-12-11: a local AES256-GCM ciphertext with a 16-B IV under the mode-2 key → device decrypt OK. CBC with the pad byte flipped → 406, and under another IV → OK with only block 1 changed. A 256-B `aad` with its last byte changed → 406. A deleted kid → encrypt 404. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The SDK takes a 16-byte GCM IV on decrypt (12 / 16 GCM, 16 CBC, 12 ChaCha20-Poly1305, else `EHEM_ERR_ARG`), raises `EHEM_CIPHER_AAD_MAX` to 256, refuses `aad` and `tag` with CBC and a CBC `msg` that is not whole blocks locally (L8), documents CBC's missing integrity, maps 404 → `EHEM_ERR_NOT_FOUND` (REQ-OPS-006). |
| 2026-11-27 | `POST /api/crypto/cipher/wrap` / `unwrap` modes 1 / 2: the derived KEK (`hkdf_ctx`, `hkdf_salt`) | 385-387, 497-501, 6305-6317, 6448-6460, 11662-11679, 11711-11722 | KEK = HKDF-SHA512(IKM = Z, salt = `hkdf_salt` or none, info = `"encedo-wrap:v1:aes<bits>:"` ‖ `hkdf_ctx`, L = 16 / 24 / 32) with `<bits>` the KEK size of `alg` (default 256; 1.3.0 had one label `"encedo-wrap:v1:"` for every size); the field is `hkdf_ctx` (1.x `ctx` ignored as unknown); `hkdf_ctx` / `hkdf_salt` 1..128 B | `v1.3.1-sim` (STEP-M14-070, `test_wrap_live`, wolfSSL 5.6.6 and OpenSSL 3.0.13 builds), an `EHEMTEST` CURVE25519 key and a local X25519 peer (mode 2): the device's AES128 wrap equals a local RFC 3394 wrap under HKDF-SHA512(Z, `hkdf_salt`, `"encedo-wrap:v1:aes128:"` ‖ `hkdf_ctx`, 16), byte for byte, with `hkdf_ctx` only, with `hkdf_salt` only and with both; AES192 (`"…aes192:"`, 24-byte KEK) and `alg` NULL (`"…aes256:"`, 32-byte KEK) with both match too; the 1.2.2 KEK (HKDF-SHA256, `"encedo-kek"` ‖ ctx) and the 1.3.0 label without the size do not; the device unwraps its own mode-2 blob with the same inputs, and answers 406 for another `hkdf_ctx` or a left-out salt — as the OAS | 1.3.1 release PPA, 2026-12-11 (the OpenSSL-backend log): the AES128 wrap is BYTE-EXACT against RFC 3394 under HKDF-SHA512(Z, salt, `encedo-wrap:v1:aes128:` ‖ ctx) with ctx only, salt only and both. AES192 (24-B KEK) and `alg` NULL (`…aes256:`) match too, 5 of 5. The 1.2.2 KEK and the 1.3.0 label differ, and another `hkdf_ctx` or a left-out salt → 406. This matches the OAS and `v1.3.1-sim`. The two other crypto builds passed too (summary logs only) | Root cause 2 closed for wrap (STEP-M14-070): `ehem_wrap` / `ehem_unwrap` take the cipher calls' `ehem_derive_args` and send `hkdf_ctx` + `hkdf_salt` (never `ctx`), the 128-byte caps and the reserved prefix checked locally (`EHEM_ERR_ARG`, no I/O); crypto_ref reproduces the KEK with `ref_hkdf(REF_SHA512, …)` + `ref_aes_keywrap` on both Linux backends (MSYS2's wolfSSL has no key wrap: the comparison prints a skip there) (REQ-OPS-009). |
| 2026-11-27 | `POST /api/crypto/cipher/wrap` / `unwrap` mode 0: the stored KEK's size, the `alg` default, an unknown kid | 497-499, 6306-6309, 6348-6352, 6381-6400, 6538-6540, 11711-11720 | the stored AES key's size must equal the KEK size of `alg` (default `AES256`), so an AES128 / AES192 key needs `alg` — else 400 after the lookup (1.3.0 used the first bytes of a larger key); `kid` not found → 404 | `v1.3.1-sim`: an AES256 key with `alg` NULL wraps 32 B → 40 B and unwraps to the original, one flipped blob byte → 406; `alg` AES128 on that key → 400; `alg` NULL on an AES128 key → 400, `alg` AES128 on it round-trips (16 → 24 B); a just-deleted kid → 404 for wrap and unwrap — as the OAS (baseline N3) | 1.3.1 release PPA, 2026-12-11: an AES256 key with `alg` NULL wraps 32 → 40 B and unwraps it, and a flipped blob byte → 406. `alg` AES128 on that key → 400, and `alg` NULL on an AES128 key → 400. AES128 with `alg` AES128 round-trips (16 → 24 B). A deleted kid → 404 for wrap and unwrap. This matches the OAS and `v1.3.1-sim` | Documented, not pre-checked (the SDK does not know the stored size): the device's 400 → `EHEM_ERR_ARG` / 400, 404 → `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE` (REQ-API-013). The 1.x "an AES-256 key serves an AES128 KEK" text is gone from `include/ehem/crypto.h` (REQ-OPS-009). |
| 2026-11-27 | `POST /api/crypto/cipher/wrap` / `unwrap`: the RFC 3394 alignment statuses and the unwrap cap | 6348-6352, 6491-6493, 12163-12170, 12212-12219 | wrap `msg` 1..2048 B: not a multiple of 8 → 400 after the key lookup, 8 B → 406 (one semiblock); unwrap `msg` 1..2064 B: not a multiple of 8 → 400 before the lookup, under 24 B → 406 | `v1.3.1-sim`: a 20-byte wrap → 400 (1.2.2: 406 — baseline N6), an 8-byte wrap → 406; a 20-byte unwrap → 400, a 16-byte unwrap → 406; a 2048-byte wrap → a 2056-byte blob, which unwraps to the original; a 2064-byte unwrap that is no wrap under the key → 406 (the length accepted, the integrity check failing — not the 400 of an over-long `msg`) — as the OAS | 1.3.1 release PPA, 2026-12-11: a 20-B wrap → 400, an 8-B wrap → 406, a 20-B unwrap → 400 and a 16-B unwrap → 406. A 2048-B wrap gives a 2056-B blob that unwraps. A 2064-B unwrap that is not a wrap under the key → 406. This matches the OAS and `v1.3.1-sim` | Alignment stays the device's check (the rev-1 decision, study design question 19): the SDK sends every length in range, the 400 surfaces as `EHEM_ERR_ARG` / 400 and the 406 as `EHEM_ERR_DEVICE`. New `EHEM_UNWRAP_MSG_MAX` 2064 for unwrap (the 1.x SDK capped both calls at 2048 and refused the 2056-byte blob locally); 2049 / 2065 → `EHEM_ERR_ARG` with no I/O (REQ-OPS-009). |
| 2026-11-27 | `POST /api/auth/ext/validate` re-pair of a paired key; `GET /api/keymgmt/get` of the pairing record | 1158-1162, 1217-1222 | an app key that is already paired → 409 (`REPO_ImportKey_status`; 1.2.2 answered 406 for every import failure); 406 = storing failed; no pairing cap at validate; get returns the pairing record with descr `EXTAID` + pid | `v1.3.1-sim` (`test_ext_pair_live`, ext_sim): re-pairing the same identity key under a fresh pid → 409 with an empty body, and no second record (the `EXTAID` search is unchanged, no record carries the fresh pid); `keymgmt/get` returns the 38-byte descr `EXTAID` ‖ pid — as the OAS | 1.3.1 release PPA, 2026-12-11 (ext_sim): re-pairing the same app key → 409 → `EHEM_ERR_STATE`. `keymgmt/get` of the pairing record → `ECDH,CURVE25519` with the 38-B `EXTAID` ‖ pid descr. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_ext_validate`: 409 → `EHEM_ERR_STATE` "authenticator key already paired, key storage full or not ready, or the device is busy / not initialised / in a self-test failure state", 406 → `EHEM_ERR_DEVICE` (storing failed), 400 → `EHEM_ERR_ARG` (reply rejected, the after-store `epk` case named), 500 → `EHEM_ERR_DEVICE` (REQ-AUTH-006, STEP-M14-150). The 406 and 400 / 500 causes were not provoked (flash failure, low-order `epk` claim) — unit-tested. |
| 2026-11-27 | `POST /api/auth/ext/token` — the `ctx` binding | 413-414, 1318-1323, 1432-1438, 9997-10004 | the authreq `jti` MAC binds the request's `ctx`; an authreply `ctx` that differs, is missing, is added or is invalid → 401 WITHOUT consuming the `jti`; one authreq yields one token | `v1.3.1-sim` (`test_ext_login_live`): `ctx` "other" → 401, no `ctx` → 401, then the right authreply → 200 (the `jti` survived both); the same authreply again → 401; on a request without `ctx` an authreply adding `ctx` "added" → 401, then one without → 200; the bearer's `ctx` = the requested one (absent when none) — as the OAS | 1.3.1 release PPA, 2026-12-11: `ctx` "other" → 401 and no `ctx` → 401, after which the right authreply → 200 (the `jti` survived). The same authreply again → 401. An authreply that adds a `ctx` → 401, and one without → 200. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The 401 detail names the `ctx` mismatch and that the nonce is not consumed then; the simulated authenticator only echoes the request's `ctx` (REQ-AUTH-007, REQ-TEST-006). |
| 2026-11-27 | `POST /api/auth/ext/token` — the sealed scope rules and the bearer lifetime | 1446-1458, 9975-9992 | the decrypted scope must pass the `auth/token` rules (1..8 valid values, single spaces) → else 406; bearer `exp` = authreply `exp` capped at now + 12 h, absent / -1 → now + 5 min, other ≤ 0 → 401 | `v1.3.1-sim`: a reply sealing `bogus` → 406; an authreply `exp` of the authreq `iat` + 2 days → bearer `exp − iat` = 43200 s; no `exp` → 300 s; an `exp` below the cap (the authreq `exp`, `iat` + 3600) is copied unchanged — as the OAS. The ≤ 0 → 401 case was not sent | 1.3.1 release PPA, 2026-12-11: a reply sealing `bogus` → 406. An authreply `exp` of iat + 2 days gives a bearer `exp − iat` of 43200 s, and no `exp` gives 300 s. This matches the OAS and `v1.3.1-sim`. Not sent: the ≤ 0 → 401 case | Matches the OAS. 406 → `EHEM_ERR_AUTH_FAILED`, the detail naming the scope rules (the documented remap, lead decision L2); auth.h states the lifetime rule (REQ-AUTH-007). The token cache reads the bearer's own `exp`, so nothing else changes. |
| 2026-11-27 | `POST /api/auth/ext/token` reply padding | 1440-1444 | every reply after the JSON parse (401, 406, 500, 200) is delayed to ≥ 500 ms; after more than 3 remote failures ≥ 1500 ms until a success more than 15 s after the last failure (device-wide, separate from `auth/token`) | `v1.3.1-sim`, client pace 150 ms: the first three 401s and the following 200 took 805-831 ms; after the fourth failure (the replay) every reply — the 401 of an added `ctx`, the 406 and both 200s — took 1809-1827 ms (the escalation; the successes came within 15 s of a failure) — as the OAS | 1.3.1 release PPA, 2026-12-11: every `ext/token` reply took 1559-1591 ms from the first call on (the 401s, the 406 and the 200s): the ≥ 1500 ms level throughout, consistent with the OAS's device-wide escalation carried over from earlier runs on the unit (each run of this test ends with a 200 seconds after its 406, which does not reset it; not isolated). `auth/token` in the same run stayed at about 550 ms. Timings printed, not asserted. The 500 ms level was not seen | No SDK action (timeouts are far above 1.5 s). The 1.2.2 finding that the delay was dead code (KNOWN-ISSUES M8 item 2) is fixed in 1.3.x — closed by STEP-M14-270's sweep. |
| 2026-11-27 | `POST /api/auth/ext/token` — a base64url JWT signature with non-zero padding bits | 1318-1323 | the authreply is a compact JWT (HS256 here); the OAS does not say whether a segment's unused trailing bits must be zero | `v1.3.1-sim` (hosted, and a fresh local hem-playground module): an authreply whose last signature character differs only in its 2 padding bits (the 32-byte HS256 tag = 43 characters, the last with 4 data bits) is ACCEPTED — the decoder ignores the padding bits, so the verified tag is the same; seen as a test flake (test_ext_login_live's tamper leg, one run in 16) | not exercised (the tamper leg now changes the second-to-last signature character, a data bit, and got 401. An authreply that differs only in the last character's 2 padding bits would show this) | No SDK change (the SDK's encoder writes zero padding bits; the verified bytes are what counts, not a security finding). STEP-M14-285 fixed the test: it tampers a full-data character. |
| 2026-11-27 | `POST /api/auth/ext/request` with a scope ARRAY, `ctx`, `note`; the authreq JWT | 1077, 1318-1344, 1361 | `scope` may be an array of 1..8 values; the values are sealed joined by single spaces; `ctx` 1..64 / `note` 1..128 bytes copied into the authreq; JWT header `{"ecdh":"x25519","typ":"JWT","alg":"HS256"}` | `v1.3.1-sim`, a raw request (the internal path) with `["keymgmt:list","system:config"]`, a `ctx` and a `note`: 200, the entry decrypts to `keymgmt:list system:config`, `ctx` / `note` present, `exp − iat` = 3600 — as the OAS; the header's key ORDER is `{"alg","typ","ecdh"}` (the 1.2.2 device sent `{"ecdh","typ","alg"}`) and the claims come as iss, aud, iat, exp, jti, scope, ctx, note | 1.3.1 release PPA, 2026-12-11: the authreq echoes `ctx` / `note` with `exp − iat` 3600, and a two-value request's sealed entry decrypts to `keymgmt:list system:config` (single spaces). This matches the OAS and `v1.3.1-sim`. Not checked: the JWT header's key order | No SDK dependency (JSON key order carries no meaning; the verifier never rebuilds the header). The capture is frozen as `EXT_FX131_*` in tests/support/fixtures/ext_authreq_fixture.h (REQ-TEST-006). The SDK's array body is STEP-M14-160's (the `ehem_ext_request` set row below). |
| 2026-11-27 | the notification broker (cloud) for the virtual module | — (cloud, not the device contract) | — | `api.encedo.com` answers both session forms for the virtual module: the credential-free GET and the POST with the module's `eid` (taken from an authreq's `iss`) — `test_notify_session_live` passes; every session `epk` (5 GETs, 3 POSTs) was 44 characters, canonical, padded. **Local hem-playground (f475f49, STEP-M14-280):** `test_notify_session_live` passes the same way — the SDK reaches the broker from the client host, the module only supplies its `eid`: a self-hosted module does not remove the `api.encedo.com` contact | 1.3.1 release PPA, 2026-12-11: the Encedo broker also answers both session forms for the physical unit: the credential-free GET, and the POST with the unit's `eid` from an authreq, each returning a standard-base64 32-B `epk` (`test_notify_session_live`). `test_notify_register_live` (disruptive) started a registration. As on the virtual module, the unit only supplies its `eid` | No SDK action: the confirm engine passes the broker's `epk` to `ehem_ext_request`, whose strict 32-byte check it meets (REQ-AUTH-008, REQ-AUTH-006 / -007). |
| 2026-11-27 | `POST /api/crypto/exdsa/sign` ECDSA output | 436, 5743-5744, 11949-11953 | raw `r ‖ s` (IEEE P1363), each half zero-padded big-endian to the curve size: 64 B (P-256, secp256k1), 96 B (P-384), 132 B (P-521) — not DER; EdDSA 64 / 114 B | `v1.3.1-sim` (`test_sign_live`, `test_keygen_matrix_live`; wolfSSL and OpenSSL builds): every ECDSA signature exactly 64 / 96 / 132 / 64 B — keys created with mode `ExDSA` and with `ECDH,ExDSA` alike — and each verifies locally as raw `r ‖ s` against the compressed point from `keymgmt/get`; Ed25519 64 B and Ed448 114 B verify locally — as the OAS | 1.3.1 release PPA, 2026-12-11: ECDSA signatures are raw r‖s of exactly 64 / 96 / 132 / 64 B (P-256 / P-384 / P-521 / secp256k1, keys of mode `ExDSA` and `ECDH,ExDSA`), each verified locally against the compressed point. Ed25519 is 64 B and Ed448 114 B (the keygen matrix). This matches the OAS and `v1.3.1-sim` | Root cause 3 closed (STEP-M14-050): `ehem_sign` returns the bytes as they are, `ehem_key_type_info.sig_len` states the exact length (`sig_der` removed, `sig_max_len` renamed), the shim's local `ehem_ecdsa_verify` takes raw `r ‖ s` on both backends (REQ-OPS-001, REQ-KEY-006). |
| 2026-11-27 | `POST /api/crypto/exdsa/verify` ECDSA `sign` length | 5950, 11982-11985 | exactly 2 × the curve size; another length, DER included → 400 after the key lookup | `v1.3.1-sim` (`test_verify_live`): a P-256 `SHA256WithECDSA` signature (64 B) → `verified: true`, one flipped bit → `false`; the signature cut to 63 B, its DER encoding (71 B on the wolfSSL-build run, 72 B on the OpenSSL-build run: the length follows each random signature) and a 72-B value → 400 with an empty body — as the OAS | 1.3.1 release PPA, 2026-12-11: a P-256 64-B signature → `true` and a flipped bit → `false`. The signature cut to 63 B, its 70-B DER encoding and a 72-B value → 400. This matches the OAS and `v1.3.1-sim` | No client pre-check (the SDK does not know the curve of a KID): the 400 → `EHEM_ERR_ARG`, `http_status` 400 (REQ-OPS-003, REQ-API-013). |
| 2026-11-27 | `exdsa/sign` `det` (deterministic ECDSA) | 11936-11941, 5793-5799 | `det: true` → RFC 6979 nonce, HMAC hash = the hash of `alg` (for `ECDSA` chosen by the digest length); ignored for EdDSA | `v1.3.1-sim` (`test_sign_live`, both backends): on a P-256 key two `det` `SHA256WithECDSA` signatures of one message are byte-identical, two without `det` differ, all four verify locally; `det` `ECDSA` over SHA-256(msg) equals `det` `SHA256WithECDSA` over msg byte for byte (the same RFC 6979 k, as 11939-11940 imply) | 1.3.1 release PPA, 2026-12-11: on a P-256 key two `det` signatures are byte-identical and two without it differ, and all four verify locally. `det` `ECDSA` over SHA-256(msg) equals `det` `SHA256WithECDSA` over msg byte for byte. This matches the OAS and `v1.3.1-sim` | `EHEM_SIGN_DETERMINISTIC` (`flags` bit 0) sends `"det": true`; with `flags` 0 no `det` is sent (the 1.x body); any other bit → `EHEM_ERR_ARG`, nothing sent (REQ-OPS-001, D14). |
| 2026-11-27 | `exdsa/sign` / `verify` `alg` `ECDSA` (prehashed) | 5742-5745, 11907-11910, 11975-11976, 5822-5823 | `msg` is the host's digest, 20..64 B (with `det` exactly 32 / 48 / 64), else 400 after the key lookup | `v1.3.1-sim` (`test_sign_live`, `test_verify_live`): `ECDSA` over a 32-B SHA-256 digest on a P-256 key → 64 B raw, valid locally as a P-256 / SHA-256 signature of the message; the device verifies it with `ECDSA` + the digest and with `SHA256WithECDSA` + the message, and a `SHA256WithECDSA` signature with `ECDSA` + the digest; a 19-B digest → 400 — as the OAS | 1.3.1 release PPA, 2026-12-11: `ECDSA` over a 32-B SHA-256 digest is valid locally as SHA256WithECDSA of the message. The device verifies such a digest signature with `ECDSA` + digest and with `SHA256WithECDSA` + msg, and a full-message signature with `ECDSA` + digest. A 19-B digest → 400. This matches the OAS and `v1.3.1-sim` | `EHEM_SIGN_ALG_ECDSA` is passed verbatim like every alg; the digest-length rule stays the device's (400 → `EHEM_ERR_ARG`, no client check, D14) (REQ-OPS-001, REQ-OPS-003). |
| 2026-11-27 | `exdsa/sign` statuses | 5816-5842, 5748-5755 | 400 after the lookup for an `alg` that does not fit the key; 404 kid not found; 403 for a scope other than exactly `keymgmt:use:<kid>` | `v1.3.1-sim` (`test_sign_live`): `Ed25519` on a P-256 key → 400; a just-deleted kid → 404; a `keymgmt:get` token → 403 (the scope probe), get → sign on one `keymgmt:use:<kid>` token → 200 — as the OAS | 1.3.1 release PPA, 2026-12-11: `Ed25519` on a P-256 key → 400, a deleted kid → 404, and a `keymgmt:get` token → 403. Get → sign on one `keymgmt:use:<kid>` token → OK. This matches the OAS and `v1.3.1-sim` | The device table maps 400 → `EHEM_ERR_ARG`, 404 → `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE` with no remap; the 1.x "406 deliberately not NOT_FOUND" rule is gone (REQ-OPS-001, REQ-API-013). |
| 2026-11-27 | `POST /api/auth/token` with a scope ARRAY — the issued token's scope type | 228, 248-251, 263-268, 770-772 | `scope` may be an array of 1..8 values; the issued token keeps the requested type (array → array) and grants every value, matched exactly (one value of an array is enough) | `v1.3.1-sim`, the SDK's own login (`ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:search")`, `test_auth_live`): 200; the bearer's `scope` claim is the JSON array `["keymgmt:list","keymgmt:search"]` in the requested order, TTL 3599 s, the bearer 295 characters; `ehem_key_list` and `ehem_key_search` (prefix `EHEMTEST`) both succeed on that one bearer — as the OAS | 1.3.1 release PPA, 2026-12-11: `ehem_auth_prefetch("keymgmt:list keymgmt:search")` is one login, and the bearer's `scope` is the JSON array of both values in that order, TTL 3600 s. `ehem_key_list` and `ehem_key_search` both succeed on that bearer. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The SDK sends a set as a JSON array (a one-value set as the 1.x string) and caches one entry per set serving every member (REQ-AUTH-014, STEP-M14-160); the cache does not parse the token's scope, only its `exp`. |
| 2026-11-27 | `POST /api/auth/ext/request` with a two-value set through `ehem_ext_request`; the `ext/token` bearer for it | 1342, 1361, 1446-1448 | the values are sealed joined by single spaces; `ext/token` issues a string for one approved value and an array for more, whatever the request's type | `v1.3.1-sim` (`test_ext_login_live`): the body `"scope":["keymgmt:list","system:config"]` → 200, the simulated authenticator's entry decrypts to `keymgmt:list system:config` (authreq `exp − iat` 3600); the redeemed bearer's `scope` is the JSON array `["keymgmt:list","system:config"]`, and that one bearer answers `GET /api/system/config` 200 and `GET /api/keymgmt/list` 200 (`sub` = the app kid; only role `M` is refused there, OAS 4136-4137) — as the OAS | 1.3.1 release PPA, 2026-12-11: the sealed entry decrypts to `keymgmt:list system:config` (authreq `exp − iat` 3600). The redeemed bearer's `scope` is the JSON array of both, and that one bearer gets 200 for `GET /api/system/config` and for `GET /api/keymgmt/list`. This matches the OAS and `v1.3.1-sim` | Matches the OAS. One confirmation covers the set: the confirm engine seeds the bearer under the REQUESTED set (REQ-AUTH-014, REQ-AUTH-009); the phone's real behaviour for a set (approve as requested, or narrow) is STEP-M14-310's attended check. |
| 2026-11-27 | `GET /api/keymgmt/get/{kid}` — the record shape and scopes | 437, 4546-4612, 4563-4566, 11218-11312 | the list-style record `created, type (flag set), label, descr, updated, pubkey \| der`, no `kid`; `PKEY,GENERIC_DER` returns only the compressed EC point as `pubkey`, `CERT,GENERIC_DER` only `der`; scopes `keymgmt:get`, `keymgmt:gen` or `keymgmt:use:<kid>`; unknown KID → 404 | `v1.3.1-sim` (`test_keymgmt_get_live`): a created ED25519 key with a 4-byte descr → `ATT,PKEY,ExDSA,ED25519`, the label, the descr, `created` / `updated` equal to its list entry's, a 32-byte `pubkey`, no `der`; the module's `ATT,PKEY,GENERIC_DER` record (the TLS key) → a 33-byte `pubkey` starting `0x02`, no `der`; its `CERT,GENERIC_DER` record → a 643-byte `der` starting `0x30`, no `pubkey`; `keymgmt:get` and `keymgmt:gen` bearers → 200 with the same record; an unknown KID → 404 | 1.3.1 release PPA, 2026-12-11: an ED25519 key with a 4-B descr → `ATT,PKEY,ExDSA,ED25519`, a 32-B `pubkey`, no `der`. The `ATT,PKEY,GENERIC_DER` (TLS key) record → a 33-B `pubkey` starting 0x02, no `der`. The `CERT,GENERIC_DER` record → a 3381-B `der` starting 0x30, no `pubkey` (the sim's is 643 B). `keymgmt:get` and `keymgmt:gen` bearers → 200, and an unknown KID → 404. This matches the OAS | Matches the OAS (baseline root cause 8 closed). `ehem_key_details` gains `label` and `created`; the header documents the material per record kind (REQ-KEY-003). |
| 2026-11-27 | `GET /api/keymgmt/list*` — the envelope counters | 4149-4152, 11332-11362 | `{offset, deleted, invalid, total, listed, list}`; `listed` = page slots (entries + CRC-failed records); next page at `offset + listed` until `offset + listed >= total` | `v1.3.1-sim` (`test_keymgmt_live`, 11 records — 9 `EHEMTEST` AES keys + the 2 system records, 2 walk pages): all six fields present on every page; merged `total` 11 = `listed` 11 = `slots` 11, `invalid` 0, every created kid exactly once; `deleted` 1221 at that run, 1298 after the keygen matrix, 1301 after the failure-injection run (baseline N8: the deleted-record counter grows with every suite run) | 1.3.1 release PPA, 2026-12-11: a walk of 11 records (8 `EHEMTEST` AES keys and the unit's 3) gives merged `total` 11 = `listed` 11 = slots 11, `invalid` 0, `deleted` 417, with every created kid listed once. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The walk advances by the wire `listed` (`ehem_key_page.slots`) and the page carries `deleted` / `invalid` (REQ-KEY-001 rev 4). No CRC-failed record exists on the module, so the slot rule (an unreadable record counted in `listed` / `invalid`, absent from `list`) is unit-proven only; the defrag (STEP-M14-250) is the remedy for the counter growth. |
| 2026-11-27 | `POST /api/keymgmt/search` — no match, `total`, the pattern bound | 4424, 4431, 4450-4453, 11422-11452 | no match → 200 with an empty list (404 only for a route mismatch); `total` = every valid record in the storage, not the matches; the decoded pattern 1..128 B | `v1.3.1-sim` (`test_keymgmt_search_live`): a no-match prefix search → 200, empty list, `total` 4 (the storage); a prefix search with one match → `listed` 1, `total` 4; a 128-byte descr found by its whole 128 bytes as a `^` prefix and as a `$` suffix pattern | 1.3.1 release PPA, 2026-12-11: a no-match prefix search → 200 with an empty list and `total` 5 (the storage). A prefix search with one match → 1 listed, `total` 5. A 128-B descr is found by its whole 128 bytes both as a `^` prefix and as a `$` suffix pattern. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The 1.x 404 → empty-page remap is removed (a search 404 → `EHEM_ERR_NOT_FOUND`); `pattern_len` 0 / > 128 and `offset` / `limit` > 65535 are refused locally (REQ-KEY-002 rev 2). |
| 2026-11-27 | `GET /api/keymgmt/list/{offset}/{limit}/pubkey` (new in 1.3.0, DEV-447) — public keys in the list, the policy, the PQC page cut | 380-384, 403-404, 4331-4409, 11296-11308 | every asymmetric record with a stored public part carries `pubkey` (the `KeyObject.pubkey` format), `GENERIC_DER` and symmetric records never; honoured only with the policy `pubkey_in_list` (without it the segment is accepted and ignored); a page ends after 3 ML-KEM / ML-DSA public keys (`listed` < `limit`) — continue at `offset + listed` | `v1.3.1-sim`, policy 0x7 (`pubkey_in_list` on since the lead's 17:19Z re-initialisation) (`test_keymgmt_list_pubkey_live`, both backends): served; the listed public keys of a created ED25519 (32 B), SECP256R1 (33 B) and four MLKEM768 keys (1184 B) are byte-identical to `ehem_key_get`'s; the AES256 key and the module's two `GENERIC_DER` system records list none; `/list/0/15/pubkey` over 9 records answered 8 entries (`listed` 8, `total` 9) holding exactly 3 ML-KEM public keys, the third the page's last entry — the cut; with 12 more `EHEMTEST` AES128 records created ahead of the test's keys (a scratch variant of the test), `/list/6/15/pubkey` over 21 records answered 14 entries (`listed` 14, `total` 21), the walk's entries 6-19, ending on the third ML-KEM key — the cut at a non-zero offset; the `/pubkey` walk listed exactly the plain walk's kids (9, and 21 with the padding) — as the OAS. The policy-off leg ("accepted and ignored") is not observable on this module | 1.3.1 release PPA, 2026-12-11, policy 0x6 (`pubkey_in_list` on): the `/pubkey` walk lists exactly the plain walk's 10 kids. The listed ED25519 (32 B), SECP256R1 (33 B) and four MLKEM768 (1184 B) public keys equal `ehem_key_get`'s, and the two `GENERIC_DER` records and the AES key list none. `/list/0/15/pubkey` → 9 entries (`total` 10) ending on the third PQC key: the cut. This matches the OAS and `v1.3.1-sim`. Not observable on this unit: the policy-off leg | Matches the OAS. `EHEM_KEY_LIST_PUBKEY` sends `/list/{offset}/{limit or 15}/pubkey`, entries decode `pubkey` tolerantly, and the walk advances by the wire `listed`, so the cut loses nothing (REQ-KEY-010). |
| 2026-11-27 | `POST /api/keymgmt/search` — the `type` / `mode` filters (DEV-420, DEV-503, DEV-520) | 472-474, 4427-4433, 4508-4517, 11453-11466 | `type` = the exact subtype (`GENERIC_DER` → 400, an unknown name → 400); `mode` = every listed flag set on the record (`ECDH` also matches `ECDH,ExDSA` and `ECDH_RAW` keys, `ECDH_RAW` only raw keys, `HPKE` HPKE keys), one of six literals, else 400; both combine; a filter that fits nothing → an empty page | `v1.3.1-sim` (`test_keymgmt_search_live`, both backends; five `EHEMTEST` keys under one run-unique descr prefix — SECP256R1 `ECDH,ExDSA`, SECP256R1 `ExDSA`, ED25519, CURVE25519 `ECDH_RAW`, CURVE25519 `HPKE`): `type` SECP256R1 → both P-256 keys; `mode` `ECDH` → the `ECDH,ExDSA` P-256 key and the `ECDH_RAW` key (not ED25519, not the HPKE key); `mode` `ECDH_RAW` → the raw key only; `mode` `HPKE` → the HPKE key only; `type` SECP256R1 + `mode` `ExDSA` → both P-256 keys; `type` ED448 → 200, an empty list; `type` `GENERIC_DER` → 400; `mode` `SIGN` → 400 — as the OAS | 1.3.1 release PPA, 2026-12-11 (five `EHEMTEST` keys): `type` SECP256R1 → both P-256 keys. `mode` `ECDH` → the `ECDH,ExDSA` P-256 key and the `ECDH_RAW` key. `ECDH_RAW` → the raw key only, and `HPKE` → the HPKE key only. SECP256R1 + `ExDSA` → both P-256 keys, and `type` ED448 → empty. `GENERIC_DER` → 400 and `mode` `SIGN` → 400. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `type` / `mode` are sent verbatim when set (no SDK allowlist; the 400 → `EHEM_ERR_ARG`, http_status 400) (REQ-KEY-011). |
| 2026-11-27 | `POST /api/keymgmt/search` `return_pubkey` (DEV-447) and the PQC page cut in search | 380-384, 4455-4460, 11467-11473 | `return_pubkey: true` adds `pubkey` to asymmetric matches only with the policy `pubkey_in_search` and a token, silently ignored otherwise; never for `GENERIC_DER`; with public keys a page ends after 3 ML-KEM / ML-DSA matches | `v1.3.1-sim`, policy 0x7 (`pubkey_in_search` on): each of the five filter keys' `pubkey` equals its `ehem_key_get` pubkey (the HPKE-only X25519 key included); four ML-DSA-44 matches under a second prefix: one page of 15 with `return_pubkey` → 3 entries (the cut), the walk by entries → all four, each with its 1312-byte key — as the OAS. The policy-off leg is not observable on this module | 1.3.1 release PPA, 2026-12-11, policy 0x6 (`pubkey_in_search` on): each of the five filter keys' `pubkey` equals its `ehem_key_get` pubkey (the HPKE-only X25519 key included). Four ML-DSA-44 matches: one page of 15 with `return_pubkey` → 3 (the cut), and the walk by entries → all four. This matches the OAS and `v1.3.1-sim`. Not observable on this unit: the policy-off leg | Matches the OAS. `with_pubkey` sends `"return_pubkey": true`; `ehem_key_search_all` advances by the entries and ends only on an empty page (REQ-KEY-011, REQ-KEY-002). |
| 2026-11-27 | `POST /api/keymgmt/create` / `derive` reply — the stored record (DEV-435) and `return_pubkey` (DEV-421; baseline N7) | 4735-4740, 4822-4838, 5225-5239, 11388-11395, 11504-11507, 11637-11640 | `kid` always, then the record read back from flash (`created`, `type`, `label`, `descr`, `updated`), `pubkey` only with `return_pubkey: true`; the kid only when the read-back failed (the key is stored) | `v1.3.1-sim` (`test_keymgmt_mutate_live`, `test_derive_live`, both backends): an ED25519 create with `return_pubkey` → `type` `ATT,PKEY,ExDSA,ED25519`, label, the 6-byte descr, `created` / `updated` and the 32-byte `pubkey` equal to `ehem_key_get`'s; AES256 with `return_pubkey` → the record without `pubkey`; SECP256R1 without it → no `pubkey`; a CURVE25519 derive with `return_pubkey` → `type` `PKEY,ECDH,CURVE25519` (no `ATT`) and a `pubkey` equal to get's and to X25519(the local HKDF output, 9); a SHA2-256 derive → `type` the bare `SHA2-256`. The kid-only fallback is not reproducible on demand (unit tests only) — as the OAS | 1.3.1 release PPA, 2026-12-11: an ED25519 create with `return_pubkey` → `ATT,PKEY,ExDSA,ED25519`, the label, the 6-B descr, `created` / `updated` and a 32-B `pubkey`, all equal to the get record. AES256 → the record without `pubkey`, and SECP256R1 without the flag → no `pubkey`. A CURVE25519 derive → `PKEY,ECDH,CURVE25519` with a `pubkey` = X25519(local HKDF output, 9). A SHA2-256 derive → `SHA2-256`. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `record_out` returns the record as an `ehem_key_details` (NULL for a kid-only reply), `kid_out` first; `return_pubkey` without `record_out` is refused locally (REQ-KEY-012). |
| 2026-11-27 | `POST /api/keymgmt/create` — modes, `SHA1`, limits, the reserved `EXTAID` | 481-483, 4742-4768, 11227-11241, 11397-11415 | SECP* without a mode → no usage flag; `ECDH_RAW` = `ECDH` + the raw flag; `HPKE` alone for P-256/384/521, X25519/X448, ML-KEM (other types 400); `SHA1` = the OTP seed (`ATT,SHA1`); label 1..64 printable, descr ≤ 128 B; a descr starting `EXTAID` → 400 | `v1.3.1-sim` (`test_keymgmt_mutate_live`): SECP256R1 without a mode → `ATT,PKEY,SECP256R1`; with `ECDH_RAW` → `ATT,PKEY,ECDH,ECDH_RAW,SECP256R1`; CURVE25519 with `HPKE` → `ATT,PKEY,HPKE,CURVE25519`; `SHA1` → `ATT,SHA1`; ED25519 with `HPKE` → 400, nothing stored; a 64-character label and a 128-byte descr round-trip unchanged through list and get; a create body with an `EXTAID…` descr (sent through the internal request path) → 400, no new record | 1.3.1 release PPA, 2026-12-11: SECP256R1 without a mode → `ATT,PKEY,SECP256R1`, and with `ECDH_RAW` → `ATT,PKEY,ECDH,ECDH_RAW,SECP256R1`. CURVE25519 with `HPKE` → `ATT,PKEY,HPKE,CURVE25519`, and `SHA1` → `ATT,SHA1`. ED25519 with `HPKE` → 400. A 64-char label and a 128-B descr round-trip through list and get. An `EXTAID…` descr → 400. This matches the OAS and `v1.3.1-sim` | Matches the OAS (baseline N5: `ECDH_RAW` works through the pass-through). Labels / descrs and `EXTAID` are checked client-side (`EHEM_KEY_LABEL_MAX` 64, `EHEM_KEY_DESCR_MAX` 128; REQ-KEY-005 rev 3); modes stay a pass-through. |
| 2026-11-27 | create vocabulary — the 24 type strings (list = get) | 11227-11280, 11417-11420 | flag order `ATT,PKEY,ECDH,ECDH_RAW,ExDSA,CERT,PQC,HPKE` + the name | `v1.3.1-sim` (`test_keygen_matrix_live`, 24 rows): `ATT,PKEY,ECDH,ExDSA,SECP256R1` / `…SECP384R1` / `…SECP521R1` / `…SECP256K1` (mode `ECDH,ExDSA`), `ATT,PKEY,ExDSA,ED25519`, `ATT,PKEY,ExDSA,ED448`, `ATT,PKEY,ECDH,CURVE25519`, `ATT,PKEY,ECDH,CURVE448`, `ATT,SHA2-256` / `-384` / `-512`, `ATT,SHA3-256` / `-384` / `-512`, `ATT,SHA1`, `ATT,AES128` / `192` / `256`, `ATT,PKEY,PQC,MLKEM512` / `768` / `1024`, `ATT,PKEY,PQC,MLDSA44` / `65` / `87`; get's `type` equal to list's for every row | 1.3.1 release PPA, 2026-12-11 (`test_keygen_matrix_live`, 24 rows): the same 24 strings as `v1.3.1-sim`, from `ATT,PKEY,ECDH,ExDSA,SECP256R1` … `ATT,PKEY,PQC,MLDSA87`, with get's `type` equal to list's on every row. This is the OAS flag order | Matches the OAS; the classifier knows `SHA1` (`EHEM_KEY_FAMILY_HMAC_SHA1`), `ECDH_RAW` / `HPKE` (mode bits) and `PQC` (a role bit) (REQ-KEY-006 rev 2). |
| 2026-11-27 | `POST /api/keymgmt/import` — dedup, key checks, modes, PQC keys | 474, 565-569, 5016-5040, 5091-5092, 5114-5118 | the same KID already stored → 409; X25519 u = 0 / 1 → 400; `HPKE` / `ECDH_RAW` modes → 400; ED25519 takes `ECDH`; ML-KEM / ML-DSA keys decoded (exact lengths); no `ATT` / `PKEY` on an imported key; the OAS says nothing on importing material whose record was deleted | `v1.3.1-sim` (`test_update_import_live`): a duplicate X25519 import → 409; u = 0 and u = 1 → 400; SECP256R1 with `ECDH_RAW` → 400; SECP256R1 with `ECDH,ExDSA` lists as `ECDH,ExDSA,SECP256R1`, ED25519 without a mode as `ExDSA,ED25519`, ED25519 with `ECDH` as `ECDH,ExDSA,ED25519`; ML-KEM-768 and ML-DSA-44 public keys made on the module, read, the pair deleted, then imported → 200, get type `PQC,MLKEM768` / `PQC,MLDSA44`, readback byte-identical (1184 / 1312 B); an arbitrary 800-byte MLKEM512 key → 400 (1.2.2 stored it). **Dedup across a delete:** none — the fixed P-256 point and RFC 8032 Ed25519 key, imported and deleted by every earlier suite run, imported again with 200, and so did the public half of a just-deleted generated pair | 1.3.1 release PPA, 2026-12-11: a duplicate X25519 import → 409, u = 0 / u = 1 → 400, and SECP256R1 with `ECDH_RAW` → 400. SECP256R1 `ECDH,ExDSA` lists as `ECDH,ExDSA,SECP256R1`, ED25519 without a mode as `ExDSA,ED25519`, and with `ECDH` as `ECDH,ExDSA,ED25519`. Re-imported MLKEM768 / MLDSA44 public keys → `PQC,MLKEM768` / `PQC,MLDSA44` with byte-identical readback (1184 / 1312 B), and an arbitrary 800-B MLKEM512 → 400. No dedup across a delete: the fixed P-256 point and the RFC 8032 key, imported by earlier runs, were accepted again. This matches the OAS and `v1.3.1-sim` | Matches the OAS; the duplicate maps to `EHEM_ERR_STATE` (baseline N6 / REQ-API-013), the SDK caps `pubkey_len` at `EHEM_KEY_PUBKEY_MAX` 2592 (REQ-KEY-008 rev 5). The test keeps random import material (a time-only seed made two runs within one second collide with 409). |
| 2026-11-27 | `POST /api/crypto/hmac/hash` / `verify` mode 0 on a `SHA1` key | 5348-5351, 5491-5494, 11733-11736 | the OTP seed is refused: hash 406, verify 404 | `v1.3.1-sim` (`test_hmac_live`): an `EHEMTEST` `SHA1` key → hash 406, verify 404 | 1.3.1 release PPA, 2026-12-11: an `EHEMTEST` `SHA1` key → hash 406, verify 404. This matches the OAS and `v1.3.1-sim` | Matches the OAS: `EHEM_ERR_DEVICE` / `EHEM_ERR_NOT_FOUND` through the table (REQ-OPS-005). |
| 2026-11-27 | `POST /api/crypto/pqc/xwing/encaps` / `decaps` (new in 1.3.1): routes, the two-scope bearer, the keys, the statuses | 266, 286, 395, 7171-7331, 12493-12539 | X-Wing on an MLKEM768 `kid` + a CURVE25519 (`ECDH`) `ext_kid`; one bearer whose scopes contain both `keymgmt:use` values exactly (scope array); `ss` = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label), `ct` = ct_M ‖ ct_X (1120 B); encaps accepts public-only and `HPKE`-mode `kid`s, decaps needs both private keys without `HPKE`; implicit rejection on ct_M; 406 for an X25519 failure (low-order ct_X); 400 / 404 / 409 as listed | `v1.3.1-sim`, through the 2.0 SDK (`test_xwing_live`, both backends): both routes served; the login's eJWT `scope` array of the two values accepted, and that ONE bearer served encaps, decaps and `keymgmt/get` of each key (one acquisition counted); encaps → `alg` `X-Wing`, 32-B `ss`, 1120-B `ct`, decaps of it → the same `ss` / `X-Wing`; one ct_M byte changed → 200 with another `ss`; ct_X all zero → 406; `ext_kid` ED25519, `ext_kid` an `HPKE`-mode CURVE25519 key, `kid` MLKEM512 → 400; an `HPKE`-mode MLKEM768 `kid`: encaps 200, decaps 400; a deleted `ext_kid` → 404; an imported (public-only) MLKEM768 `kid`: encaps 200, decaps 400. OpenSSL 3.5.9 build (crypto_ref + `xwing_ref.c`): the device's encapsulation to an imported crypto_ref ML-KEM-768 + X25519 pair decapsulates locally to the same `ss`, decaps on that imported pair → 400, and a local X-Wing encapsulation to `pk_M ‖ pk_X` from `keymgmt/get` of a device pair decapsulates on the device to the same `ss` — every case as the OAS | 1.3.1 release PPA, 2026-12-11 (three crypto builds): encaps and decaps OK, with one acquisition for encaps + decaps + two gets. One changed ct_M byte → 200 (implicit rejection), and an all-zero ct_X → 406. `ext_kid` ED25519, `ext_kid` an HPKE-mode CURVE25519 key and `kid` MLKEM512 → 400. An HPKE-mode MLKEM768 `kid`: encaps 200, decaps 400. A deleted `ext_kid` → 404. An imported MLKEM768: encaps 200, decaps 400. On OpenSSL 3.5.9 both directions give the same ss against crypto_ref. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_xwing_encaps` / `ehem_xwing_decaps` declare the scope set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` (REQ-AUTH-014), reuse the ML-KEM result types, check the 1120-B `ct` both ways and refuse equal KIDs locally (REQ-OPS-014, STEP-M14-220). Not probed: 403 for a bearer holding only one of the two scopes (the SDK never sends one — unit-tested mapping only), 409. |
| 2026-11-27 | `POST /api/crypto/pqc/mlkem/encaps` / `decaps` — the 1.3.1 status table, the key rules, `alg` | 434-435, 439, 7021-7025, 7069-7091, 7103-7111, 7145-7169, 12480-12491 | decaps `ct` must be exactly the key's size, else 400 (1.2.2: 406); a wrong key type, an `HPKE`-mode key (decaps) and a public-only key (decaps) → 400; not found → 404; 406 only for a failed KEM call; implicit rejection; encaps also to imported public keys and `HPKE`-mode keys; `alg` required in both replies | `v1.3.1-sim` (`test_pqc_live`, both backends): MLKEM512 / 768 / 1024 round trips with 768 / 1088 / 1568-B `ct`, decaps `alg` `MLKEM512` / `MLKEM768` / `MLKEM1024` (the 1.2.2 leak is gone); a 768-B `ct` on an MLKEM768 key → 400; a right-sized `ct` with one byte changed → 200 with another `ss`; an `HPKE`-mode MLKEM768 key: encaps 200, decaps 400; encaps on an MLDSA44 key → 400; a deleted kid → 404. OpenSSL 3.5.9 build: a crypto_ref ML-KEM-768 public key imported (1184 B) → device encaps → local decaps equal; decaps on it → 400; a local encapsulation to a device key's `keymgmt/get` pubkey (1184 B) → device decaps equal — as the OAS | 1.3.1 release PPA, 2026-12-11: MLKEM512 / 768 / 1024 round trips with 768 / 1088 / 1568-B `ct` and decaps `alg` named. A 768-B `ct` on MLKEM768 → 400, and a tampered right-sized `ct` → 200. An HPKE-mode MLKEM768: encaps 200, decaps 400. Encaps on MLDSA44 → 400, and a deleted kid → 404. On OpenSSL 3.5.9, crypto_ref cross-checks agree both ways, and decaps on the imported key → 400. This matches the OAS and `v1.3.1-sim` | Matches the OAS. The SDK refuses a decaps `ct_len` that fits no set (anything but 768 / 1088 / 1568) locally, maps the rest by the device table and copies `alg` without interpreting it (REQ-OPS-007, STEP-M14-220). |
| 2026-11-27 | `POST /api/crypto/pqc/mldsa/sign` / `verify` `mode` (HashML-DSA, external mu), the sign statuses, imported-key verify | 439, 7600-7623, 7673-7703, 7715-7720, 12703-12711 | `mode` `ML-DSA` (default) / `HashML-DSA-SHA256` / `-SHA384` / `-SHA512` (`msg` = the digest, 32 / 48 / 64 B; verifies only as HashML-DSA with the same hash) / `ML-DSA-mu` (`msg` = mu, 64 B, no `ctx`; an ordinary pure signature); an unknown mode → 400; sign on a non-ATTESTED or non-ML-DSA key → 400; not found → 404; verify on any ML-DSA key with a public part, imported keys included | `v1.3.1-sim` (`test_pqc_live`, both backends; MLDSA65): HashML-DSA-SHA256 over SHA-256(msg) signs and verifies in the same mode, the same signature verified as pure ML-DSA over the digest → `{"verified": false}`; HashML-DSA-SHA384 with a `ctx` and -SHA512 round trips; the SHA-512 signature verified in mu mode with the digest as mu → `false`; mu computed host-side (crypto_ref SHAKE256 over the `keymgmt/get` pubkey, a 6-B `ctx` and the message) signs in mu mode, and that signature verifies as pure ML-DSA over the message with the `ctx` and in mu mode, not without the `ctx`; an unknown `"ML-DSA-X"` → 400; sign with an MLKEM768 kid → 400; sign and verify with a deleted kid → 404. OpenSSL 3.5.9 build: a crypto_ref ML-DSA-65 public key imported (1952 B): a local pure signature with a `ctx` → `true`, a tampered copy → `false`, sign on the imported kid → 400; a device ML-DSA-65 signature with a `ctx` verifies locally against the `keymgmt/get` pubkey — as the OAS | 1.3.1 release PPA, 2026-12-11 (MLDSA65): HashML-DSA-SHA256 / -384 (ctx) / -512 sign and verify in the same mode. The SHA256 signature checked as pure → false, and the SHA512 one in mu mode → false. A mu signature verifies as pure with the ctx and in mu mode, but not without the ctx. `ML-DSA-X` → 400, an MLKEM768 kid → 400, and a deleted kid → 404 (sign and verify). On OpenSSL 3.5.9 the imported crypto_ref key verifies a local signature true and a tampered one false, sign on it → 400, and a device signature verifies locally. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_mldsa_sign` / `ehem_mldsa_verify` take `mode` after `kid` (NULL = pure, the 1.x body), check the known literals' lengths and mu's missing `ctx` locally and send other strings verbatim (REQ-OPS-008, STEP-M14-220). Not probed: the ML-DSA lock 409 and the seed-load 404 (no route holds the lock — unit-tested mappings only). |
| 2026-11-27 | `POST /api/crypto/pqc/mldsa/verify` — the 7300-B body limit on this route | 352, 7732-7734 | a JSON body over 7300 B → 413 before the handler; with an ML-DSA-87 signature (6172 base64 chars) about 780 B of `msg` fit | `v1.3.1-sim`, raw `curl` over HTTPS WITHOUT a bearer (a scratch script, not the SDK), JSON bodies of exact sizes: 7299 B and 7300 B → 401 (the handler's token check — the body passed the dispatcher's size check), 7301 B and 8965 B (the ML-DSA-87 2048-B verify) → 413. Through the SDK: an ML-DSA-87 verify of a 798-B message (a 7297-B body) → 200 `true` | 1.3.1 release PPA, 2026-12-11: an ML-DSA-87 verify of a 798-B message (a 7297-B body) → 200 `true`, inside the 7300-B limit (the OAS estimates about 780 B of `msg`). The SDK refused the 2048-B verify (an 8965-B body) locally (http 0), so no body over 7300 B reached the device. This matches the SDK leg of `v1.3.1-sim`. Not exercised on this unit: the device's 413 (the sim showed it only to a raw `curl` probe) | Matches the OAS (the general limit row above, now on this route). The SDK refuses a verify body over 7300 B locally with the shared detail plus "(use HashML-DSA or ML-DSA-mu for long messages)" (REQ-NET-007, REQ-OPS-008). |
| 2026-11-27 | `POST /api/keymgmt/derive` — the KDF, the IKM forms, the stored key | 5142-5162, 11576-11636 | IKM = the full ECDH Z of `kid` and `ext_kid` / `pubkey`, or — neither field — the secret of an HMAC SHA2 parent; key = HKDF-SHA512(salt = `hkdf_salt` or none, IKM, info `encedo-derive:v1:<target lowercase>`); SECP* targets reduce L + 8 bytes to a scalar, every other target is the output as is; the KID follows the stored material | `v1.3.1-sim` (`test_derive_live`, the wolfSSL and the OpenSSL reference): **byte-exact for every class checked** — a SHA2-256 key from a CURVE25519 parent and a local X25519 public key, without and with a 16-byte salt (the device's HMAC equals the local HMAC-SHA256 keyed with the local HKDF output; KID = the first 16 bytes of SHA-1 of that output); a SHA2-256 child of an HMAC SHA2-256 parent (itself derived, so its secret is known locally) with no peer and a salt; an AES256 key by `ext_kid` (the local public key imported) — KID = SHA-1 of the output, and the same derive by `pubkey` then answers 409 (the same IKM); a CURVE25519 target whose public key equals X25519(output, 9) and whose KID is SHA-1 of it; a SHA1 target (20 B) whose KID is SHA-1 of the output; a salt changes the key. Derived types (get): `PKEY,ECDH,CURVE25519`, `SHA1` (no flag), `PKEY,ExDSA,SECP256R1` / `…SECP384R1` / `…SECP521R1` / `…SECP256K1` (mode `ExDSA`) — never `ATT`. A failure-injection copy (info `…:v2:`) failed all five byte-exact functions | 1.3.1 release PPA, 2026-12-11 (the OpenSSL 3.5.9 reference): byte-exact for every class checked. Covered: a SHA2-256 child of a CURVE25519 parent and a local X25519 key, with and without a salt; a SHA2-256 child of an HMAC parent; an AES256 by `ext_kid`, after which the same derive by `pubkey` → 409; a CURVE25519 target (pubkey = X25519(output, 9)); a SHA1 target. Each KID is SHA-1 of the output (of the public key for the CURVE25519 target), and a salt changes the key. Derived types are never `ATT`. This matches the OAS and `v1.3.1-sim` | Matches the OAS; baseline root cause 9 closed — the 1.2.2 "not reproducible" finding no longer holds (REQ-KEY-009 rev 4). `ehem_key_derive` takes `ehem_key_derive_params` (at most one peer, `hkdf_salt` 1..128 B). |
| 2026-11-27 | `POST /api/keymgmt/derive` — SECP* targets and deriving a key twice | 5158, 5170-5171, 5273-5277 | SECP*: L + 8 bytes reduced to a scalar in [1, n - 1] (FIPS 186-5 A.2.1); deriving the same key twice gives the same KID → 409 | `v1.3.1-sim`: SECP256R1 / SECP384R1 / SECP521R1 / SECP256K1 from an X25519 agreement (a 32-byte Z — SECP521R1 included, which firmware 1.2.2 refused with 406) with a salt and mode `ExDSA`: 33 / 49 / 67 / 33-byte points, KID = SHA-1 of the point; the second identical derive (another label) → 409; after a delete the same derive gives the same KID and point again (no dedup across a delete, as for import); an AES128 derive twice → 409. The SECP* scalar itself is not checked (the test shim has no scalar · G) | 1.3.1 release PPA, 2026-12-11: SECP256R1 / 384R1 / 521R1 / 256K1 from an X25519 agreement → 33 / 49 / 67 / 33-B points (`PKEY,ExDSA,…`), each with KID = SHA-1 of the point. A second identical derive → 409, and after a delete the derive gives the same KID and point again. An AES128 derived twice → 409. This matches the OAS and `v1.3.1-sim`. Not checked: the scalar itself | Determinism only for SECP* targets (REQ-KEY-009); 409 → `EHEM_ERR_STATE` (decision D2). |
| 2026-11-27 | `POST /api/keymgmt/derive` — refusals and the scope | 5147-5153, 5174-5183, 5240-5277 | an `HPKE`-only parent and a peerless parent that is not an HMAC SHA2 key → 406; an ML-KEM / ML-DSA / unknown target and `HPKE` with a non-HPKE target → 400 after the IKM; scope `keymgmt:derive` or `keymgmt:gen` | `v1.3.1-sim`: a CURVE25519 `HPKE` parent → 406; a SHA3-256 parent with no peer → 406; a CURVE25519 parent with no peer → 406; target `MLKEM768` → 400; mode `HPKE` with target `AES256` → 400; the exact scope `keymgmt:derive` (internal request path) → 200 | 1.3.1 release PPA, 2026-12-11: an HPKE-only parent → 406, an HMAC SHA3-256 parent with no peer → 406, and a CURVE25519 parent with no peer → 406. Target `MLKEM768` → 400, and mode `HPKE` with target AES256 → 400. The exact scope `keymgmt:derive` → 200. This matches the OAS and `v1.3.1-sim` | Matches the OAS: 400 → `EHEM_ERR_ARG`, 406 → `EHEM_ERR_DEVICE` through the table; the SDK keeps `keymgmt:gen` (shared with create). |
| 2026-11-27 | `GET /api/system/defrag/check` (new in 1.3.0) — the reclaim report | 3946-4014, 11169-11216 | a dry run of the reclaim plan: nothing written, not audited; 200 with the `SystemOpsDefragReport`, all eleven members required (11172) — `used`, `keys`, `deleted`, `deleted_size`, `invalid`, `duplicates`, `reclaimable`, `reclaimable_size`, `broken`, `broken_size` (1.3.1, DEV-521), `reserved` `idle` / `ours` / `erased` / `foreign`; scope exactly `system:config` | `v1.3.1-sim` (`test_defrag_live` alone, 12:56Z, through the 2.0 SDK): served; 200 with all eleven members — `used` 1158480, `keys` 2 (the module's two system records), `deleted` 2141, `deleted_size` 1158116, `invalid` 0, `duplicates` 0, `reclaimable` true, `reclaimable_size` 1158116 (= `deleted_size`: every hole reclaimable), `broken` 0, `broken_size` 0, `reserved` `idle`; a second call at once returned the same counters (the dry run writes nothing) — as the OAS | 1.3.1 release PPA, 2026-12-11: all eleven members: `used` 143200, `keys` 3, `deleted` 417, `deleted_size` 139456, `invalid` 0, `duplicates` 0, `reclaimable` true, `reclaimable_size` = `deleted_size`, `broken` 0 / `broken_size` 0 (required on 1.3.1), `reserved` `idle`. A second call gives the same counters (a dry run). This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_system_defrag_check` returns the typed `ehem_defrag_report`; the SDK requires only `keys` / `deleted` / `invalid` / `reclaimable` (tolerant parse, REQ-SYS-016, STEP-M14-250). Its 409 / 503 / 403 / 500 are unit-proven only (not provokable on demand on a shared module). |
| 2026-11-27 | `GET /api/system/defrag/start` (new in 1.3.0) — the reclaim request | 216-221, 300-309, 4016-4115 | 202 with the report and `Connection: close` when a reclaim is feasible, a restart about 2 s later and the reclaim at boot — every record keeps its KID, label and key material (broken ranges excepted); 200 with the report when nothing is reclaimable; 409 with the report when `invalid` > 0; every bearer dies with the reboot | `v1.3.1-sim` (`test_defrag_start_live`, label `disruptive`, run with `EHEM_ALLOW_DISRUPTIVE=1` at 12:56Z and once more at 13:54Z after the review fixes — the same outcome both times; the 12:56Z figures here): with `reclaimable` true (an `EHEMTEST` AES256 key created first: `keys` 3, `deleted` 2141) → 202 with the report (the check's counters) → `started` true; the first status probe (sent ≥ 1 s after the reply) already answered from a new instance — uptime 1, no unreachable gap seen: the sim restarts within about a second and boots at once; status afterwards `fls_state` 0, no `defrag`, no `keystore`; the report afterwards `used` 524, `keys` 3, `deleted` 0, `deleted_size` 0, `reclaimable` false, `reclaimable_size` 0, `reserved` `idle`; the `EHEMTEST` key listed with the same KID and label; the context re-logged-in transparently after the dropped token cache — as the OAS. Not provoked: the 200 (nothing to reclaim — the module had just been reclaimable), the 409 with a report (no CRC-failed record), a repeated 202 while pending | 1.3.1 release PPA, 2026-12-11 (disruptive): with `reclaimable` true → 202 (`started` true) with the report. The unit was back after about 19 s (6 status probes), a real reboot where the sim takes about 1 s. Afterwards: `fls_state` 0, no `defrag` / `keystore`, and the report shows `used` 3840 B, `deleted` 0, `reclaimable` false, `reserved` `idle`. The `EHEMTEST` key lists with the same KID and label. This matches the OAS. Not provoked: the 200 / 409 variants | Matches the OAS. `ehem_system_defrag_start(ctx, &started, &out)`: 202 → `EHEM_OK`, `started` true, the token cache dropped; 200 → `started` false; 409 with the report → `EHEM_ERR_STATE`, the report in `device_payload` (unit-proven); the live test waits for a NEW instance (a smaller uptime or a gap), never for a fixed delay (REQ-SYS-017, STEP-M14-250). |
| 2026-11-27 | key-store churn after the reclaim (baseline N8) | 4069, 11198-11204 | a reclaim is feasible from a gain of 8 KB | `v1.3.1-sim`: the reclaim took `deleted` from 2141 to 0 (`used` 1158480 → 524 B); the next full integration run (13:16-13:25Z) found `deleted` 1 at its fourth binary, and a report right after it `deleted` 127, `deleted_size` 71272, `reclaimable` true again, `keys` 2 (no `EHEMTEST` residue) — one suite run leaves about 70 KB of holes, so the module is reclaimable after every run | 1.3.1 release PPA, 2026-12-11: the reclaim took `deleted` from 642 to 0 (`used` 232704 → 3840 B). Churn: between the OpenSSL 3.5.9 run's `defrag/check` (its fifth binary: `deleted` 417, 139456 B) and the disruptive check (642, 228864 B), the run's other 24 binaries and the two disruptive tests before it left 225 more deleted records, about 87 KB of holes. Both checks found the unit reclaimable, as the sim is after a run. Not made: a suite run after the reclaim | No SDK action. The reclaim is the maintenance path for a long-lived test module: `test_defrag_start_live` (label `disruptive`, run explicitly, D20) reclaims it; the integration tests never depend on the counters. |
| 2026-11-27 | HTTP version (ALPN) and connection lifetime, every endpoint | 50, 52, 298-319, 425 | the request line must end in `HTTP/1.<digit>` (anything else is dropped without a reply) and replies are HTTP/1.1; the device keeps a connection open only when the request carried `Connection: keep-alive`, the body was read whole and the status is 2xx or 400 / 404 / 406 / 409 / 418 (401 / 403 / 405 / 411-414 / 5xx always close; Firmware/src/api.c:345-356, 1634-1646); 2 s idle limit; the device's wolfSSL offers no ALPN | `v1.3.1-sim` behind the playground's TLS front end (row "TLS on the HTTPS port"): offered `h2,http/1.1` by ALPN (raw `curl --http2`, libcurl 8.5.0 with nghttp2, and the SDK's own transport before the pin), the front end **accepted `http/1.1`** — it does not speak h2 to clients; every reply `HTTP/1.1 200` carried `Connection: keep-alive` although the request sent no `Connection` header (the front end's HTTP/1.1 default persistence, not the device's ask-first rule, which the front end hides). **Local hem-playground (f475f49, STEP-M14-280):** Caddy **accepts `h2`** when it is offered (`openssl s_client -alpn h2,http/1.1` → `h2`; curl's default → HTTP/2); the SDK offers `http/1.1` only and got HTTP/1.1 — the local suite ran unchanged. A front-end difference (Caddy vs the hosted front end), not the module | 2026-12-12 (STEP-M14-310, the 1.3.1 release PPA): `openssl s_client -alpn h2,http/1.1` → no ALPN negotiated (the device offers none); `curl --http2` → HTTP/1.1. A request without `Connection: keep-alive` → `HTTP/1.1 200`, `Connection: close`, the connection closed; with it → `Connection: keep-alive`, the connection reused at once and after 0.5 / 1.0 / 1.5 / 1.9 s idle, closed by the device after 2.1 / 2.5 / 3 / 5 s — the 2 s idle limit (a Python `http.client` probe on `GET /api/system/version`). The cost from the development host: a new TCP + TLS 1.3 connection 66-89 ms (median 78 ms of 10), the request itself ~3 ms on a new connection (median of 10) and 2-3 ms on a kept one — for BACKLOG item 13, a kept connection saves ~75 ms per request that follows within 2 s. As the OAS | The SDK pins HTTP/1.1 (`CURLOPT_HTTP_VERSION` = `CURL_HTTP_VERSION_1_1`: only `http/1.1` is offered by ALPN) and keeps one connection per request (`CURLOPT_FORBID_REUSE`, no `Connection` header sent): every SDK request of `test_system_live` and `test_keymgmt_live` reported HTTP/1.1 and one new connection, closed after the reply, whatever the front end answered (REQ-NET-002 rev 2, STEP-M14-190). A keep-alive opt-in stays on the BACKLOG (item 13); measured on the release PPA on 2026-12-12 (the physical column). |
| 2026-11-27 | `POST /api/keymgmt/update` — each field on its own | 478-483, 4889-4900, 4959-4960, 4977-4980, 11509-11538 | an absent `label` / `descr` is kept, a given label replaces it, `descr: ""` removes the description, a request with neither field → 400; the record is read first, then rewritten (appended, the old copy wiped), so it moves to the end of `list`; `updated` = the device time, `created` kept; success = an empty 200; no record with the KID → 404 | `v1.3.1-sim` (`test_update_import_live`, through the SDK): on a key created with a 12-byte descr, a label-only update kept the descr (get and list); a descr-only update (no `label` member) answered 200 and kept the label — a prefix search by the new descr finds the key, by the old one not; `"descr":""` removed it (get and list carry none); `updated` moved on, `created` unchanged; an unknown KID → 404 for a rename and for a removal; a raw `{kid}` body (neither field) → 400 — baseline N2 confirmed | 1.3.1 release PPA, 2026-12-11: a label-only update kept the 12-B descr, a descr-only SET kept the label, and REMOVE cleared the descr. `updated` moved on and `created` was kept. An unknown KID → 404, and a raw body with neither field → 400. This matches the OAS and `v1.3.1-sim` (baseline N2) | Matches the OAS. `ehem_key_update(ctx, kid, label /* NULL = keep */, ehem_key_descr_op, descr, descr_len)`: `EHEM_KEY_DESCR_KEEP` sends no descr, `_SET` its base64, `_REMOVE` `""`; label NULL + KEEP is refused locally (`EHEM_ERR_ARG`, `http_status` 0, nothing sent); 404 → `EHEM_ERR_NOT_FOUND`; success is an empty 2xx of the route's own reply (the empty-2xx variant; the module answers an empty 200) (REQ-KEY-007, STEP-M14-110). |
| 2026-11-27 | `POST /api/keymgmt/update` — the rewritten record's position in `list` | 4898-4900 (firmware `REPO_UpdateKey_byKID`, Firmware/src/repo.c:2316-2324 at `1.3.1`) | the new record is appended at the end of the storage first, then the old one is wiped, "so the record moves to the end of `list`"; the source agrees: the copy goes to the first free chunk after the last record (`__repo_get_first_free_address_for_raw_record_ll`, repo.c:5253-5312) and `list` walks the storage in order (repo.c:3263-3330) | `v1.3.1-sim` (a probe and `test_update_import_live`, `EHEMTEST` keys): key A, then key B created; after a label-only, a descr SET and a REMOVE update of A the list order stayed system, system, A, B — A kept its position — while the envelope's `deleted` grew by one per update (the old copy was wiped) | 1.3.1 release PPA, 2026-12-11: after a label-only update the record **moved to the end** of `list` (ours 3 → 4, the later key 4 → 3), and `deleted` went 454 → 455. This matches the OAS and the source. **The virtual HEM differs** (it kept the position) | The SDK follows the OAS and the source in its documentation, worded so a caller needs neither: `ehem_key_update` says the key can change its position (firmware 1.3.1 lists it last) and not to rely on the list order; `test_update_import_live` asserts the rewrite (`deleted` grows) and prints the position without pinning it (REQ-TEST-009). The physical validation (STEP-M14-310) records the device's order. |
| 2026-11-27 | `POST /api/keymgmt/update` on a paired authenticator's record (`EXTAID` descr) and on the `GENERIC_DER` system records | 437-438, 4906-4915, 4989-4995, 11532-11538 | a pairing record takes a new `label`, but a request that carries `descr` (also `""`) → 409; `GENERIC_DER` records (TLS key and certificate, attestation key and certificate) are read-only → 409; the record is read first, so a refusal writes nothing | `v1.3.1-sim` (`test_ext_pair_live`, the simulated authenticator's `EHEMTEST-extsim` pairing record): a rename to another `EHEMTEST` label → 200; a new descr → 409, `descr: ""` → 409, a label with a descr → 409; a get afterwards shows the new label, the 38-byte `EXTAID` + pid descr and the public key unchanged — the refused request's label was not applied; the record was deleted by the test's cleanup (no `EXTAID` record left). The `GENERIC_DER` case was not sent (REQ-TEST-003 forbids touching the module's TLS records) | 1.3.1 release PPA, 2026-12-11 (the simulated authenticator's pairing record): a rename → accepted (`EHEM_OK`), a descr SET → 409, a REMOVE (`descr: ""`) → 409 and a label with a descr → 409. A get afterwards shows the new label, the 38-B `EXTAID` descr and the public key unchanged. This matches the OAS and `v1.3.1-sim`. Not sent: the `GENERIC_DER` case (REQ-TEST-003) | Matches the OAS. The SDK does not pre-check either case (that needs a get): 409 → `EHEM_ERR_STATE`, `http_status` 409, documented in the header; the `GENERIC_DER` 409 is unit-proven only (REQ-KEY-007). |
| 2026-11-27 | `POST /api/crypto/kdf` (new in 1.3.1) — HKDF / SP 800-108 output | 394, 6739-6870, 12364-12417 | `kid` an HMAC SHA2-256 / 384 / 512 key, the HKDF / PRF hash the key type's; `alg` `HKDF` (RFC 5869, IKM = the key) or `SP800-108` (K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32), i = 1.., L = len × 8, big-endian); `len` 16..128; `salt` HKDF only; reply `{okm}` | `v1.3.1-sim` (`test_kdf_live`, the wolfSSL and the OpenSSL reference): served; on a created `EHEMTEST` SHA2-256 key the SP800-108 output of len 32 equals the device's own `hmac/hash` over [1]32 ‖ info ‖ [256]32, and a len-64 output is K(1) ‖ K(2) with L = 512 in both blocks; on a SHA2-256 and a SHA2-512 key derived from a local X25519 agreement (secrets known locally, KIDs = SHA-1 of them): HKDF with salt + info (len 42), without a salt (len 128) and with neither (len 32), SP800-108 at len 16 / 32 / 128 and without info (len 48) all **byte-exact** against the local HKDF / SP 800-108 — no deviation of the SP 800-108 output from the OAS formula | 1.3.1 release PPA, 2026-12-11 (OpenSSL 3.5.9 build, OpenSSL reference): SP800-108 len 32 equals the device's own HMAC over [1]32 ‖ info ‖ [256]32, and len 64 = K(1) ‖ K(2) with L 512. On SHA2-256 and SHA2-512 keys derived from a local agreement, HKDF (salt+info 42, no salt 128, neither 32) and SP800-108 (16 / 32 / 128, no info 48) are all byte-exact. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_kdf` (REQ-OPS-011, STEP-M14-210): the two literals, 16..128, the salt / info caps, no salt with SP800-108 and the reserved info prefix are checked locally (`EHEM_ERR_ARG`, no I/O); the decoded `okm` must be exactly `okm_len` bytes, else `EHEM_ERR_PROTOCOL`; the caller's buffer is all zero after every failure. |
| 2026-11-27 | `POST /api/crypto/kdf` — the key rules and an unknown kid | 6822-6850, 12371-12377 | not an HMAC SHA2 key (SHA3-*, SHA1, other) → 400 after the lookup; kid not found → 404 | `v1.3.1-sim`: an `EHEMTEST` HMAC SHA3-256 key → 400; a `SHA1` key → 400; a just-deleted kid → 404 (empty bodies) — as the OAS | 1.3.1 release PPA, 2026-12-11: an HMAC SHA3-256 key → 400, a `SHA1` key → 400, and a deleted kid → 404. This matches the OAS and `v1.3.1-sim` | Matches the OAS: 400 → `EHEM_ERR_ARG`, 404 → `EHEM_ERR_NOT_FOUND` through the device table; the SDK cannot pre-check the key type. |
| 2026-11-27 | `POST /api/crypto/hmac/otp` (new in 1.3.1) — compute and verify | 394, 5572-5733, 11808-11886 | HOTP (RFC 4226) / TOTP (RFC 6238) on a stored `SHA1` key; compute → `{code, step}` (exactly `digits` digits, leading zeros kept); verify → `{verified[, step]}` in a window (TOTP T ± w, HOTP counter .. counter + w); no replay state on the device | `v1.3.1-sim` (`test_otp_live`): served; on a `SHA1` key derived from a local X25519 agreement (seed = HKDF-SHA512(Z, salt, `encedo-derive:v1:sha1`, 20), KID = SHA-1 of it): HOTP at counters 0..3 (6 and 8 digits) and TOTP at times 59 and 1111111109 (6 / 8 digits, period 30 — the default — and 60) **byte-exact** against the local RFC 4226 / 6238 values, the steps included; verify: the generated code → true with its step, twice (no replay state); a wrong code (window 0) → false; the code of T + 1 → false with window 0, true / T + 1 with window 1; the code of T − 1 with window 1 → true / T − 1; HOTP counter + 1 with window 1 → true / counter + 1, counter + 2 → false; an 8-digit TOTP code → true; an HMAC SHA2-256 key → 400 (compute and verify); a deleted kid → 404 — as the OAS | 1.3.1 release PPA, 2026-12-11 (a SHA1 key derived from a local agreement): HOTP 0..3 and TOTP 59 / 1111111109 (6 / 8 digits, periods 30 / 60) are byte-exact with their steps. Verify: the generated code → true twice (no replay state), and a wrong code → false. T + 1 → false with window 0 and true with window 1, and T − 1 with window 1 → true. Counter + 1 with window 1 → true, counter + 2 → false. An 8-digit code → true. An HMAC SHA2-256 key → 400, and a deleted kid → 404. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_otp_generate` / `ehem_otp_verify` (REQ-OPS-012): `window` always sent (0 = the exact step), `false` → `EHEM_ERR_VERIFY_FAILED` (200), the host's replay duty in the header. |
| 2026-11-27 | `POST /api/crypto/hmac/otp` TOTP on the device clock (no `time`) | 5615-5617, 5701-5709, 11841-11847 | without `time` the device clock is used; a clock that is not set → 409, checked after the field validation | `v1.3.1-sim`, one manual probe through the SDK (a scratch program, not a suite assertion, 14:57Z): the clock is set on this module — a generate on a fresh `EHEMTEST` `SHA1` key returned a 6-digit code whose step equals floor(local now / 30) exactly, and its verify on the device clock (window 1) matched at that step; the 409 is not provokable here (a module before its first check-in, or a wipe — not in this run, L14) | 2026-12-12 (STEP-M14-310, the 1.3.1 release PPA, a scratch program on the public API): `ehem_system_checkin` OK, then on a fresh `EHEMTEST` `SHA1` key three TOTP generates on the device clock (no `time`) about 31 s apart, one per 30-s step — each `step` equal to floor(host now / 30) exactly (59903765, 59903766, 59903767), each code verified on the device clock (window 1) at that step; the key deleted — as the OAS. The 409 of an unset clock is not exercised: on this unit (`trusted_ts` on) only a check-in sets the clock, and the four readable audit files (2026-12-07 … 11) each show an `RTC_SET` after their `STARTUP` (the current file is open and was not read); reaching it needs a call before the first check-in after a boot | The suite pins times and counters (REQ-OPS-012). A route 409 on a device-clock TOTP → `EHEM_ERR_STATE` with "… or the device clock is not set: run ehem_system_checkin or pass a time" — unit-proven, keyed on the route's own reply status (a login-challenge 409 keeps its own detail). |
| 2026-11-27 | `POST /api/crypto/hmac/otp` reply `step` for large counters / steps | 11848-11853, 11881-11886 | `step` is an integer (int64): the TOTP step T or the HOTP counter used; `counter` and `time` go up to 2^53 − 1 | `v1.3.1-sim` (a scratch probe through the SDK, 15:53Z, then `test_otp_large_steps`): HOTP at counters 2^31 − 1, 2^31, 2^32 + 5, 2^52 + 1, 2^53 − 2 and 2^53 − 1 and TOTP at T = 2^31 − 1 / 2^31 — compute and verify (window 0) return **exactly** the counter / T, every code byte-exact against the local RFC 4226 / 6238 value — as the OAS. Firmware source at tag 1.3.1 (source-level, not observed): the reply is built with `cJSON_AddNumberToObject(root, "step", (double)…)` (Firmware/src/api_crypto.c:3540, :3547) and printed by a cJSON compiled with `PRINT_ONLY_INTEGERS_NO_FLOAT_OR_DOUBLE` (Firmware/src/3rd/cJSON/cJSON.h:32): a number above INT_MAX is printed as `sprintf("%d", (int)d)` (cJSON.c:565-586) — an out-of-range conversion, undefined in C (ARM's run-time conversion saturates at 2147483647) — so a device built from that source answers a wrong step above 2^31 − 1; the sim does not share that print | 1.3.1 release PPA, 2026-12-11: HOTP counter 2^31 − 1 and TOTP T = 2^31 − 1 → code and `step` exact (generate and verify). At HOTP counters 2^31, 2^32 + 5 and 2^53 − 1 and at TOTP T = 2^31, generate replies with a `step` other than the requested one (→ `EHEM_ERR_PROTOCOL`, the SDK fails closed; the value is not logged). Verify of the locally computed code at window 0 answers `{"verified":true,"step":2147483647}` (the code matched, the step is saturated; → `EHEM_ERR_PROTOCOL`). This **differs** from the OAS and from `v1.3.1-sim`, and matches the source reading (cJSON prints the step as `%d` of `(int)d`, which saturates on ARM) | The SDK fails closed: a compute reply whose step is not the one the request names (the HOTP counter, the TOTP T of `time`) and a verify match outside the requested window (HOTP counter .. counter + window, TOTP T ± window, not below 0) are `EHEM_ERR_PROTOCOL`, never a wrong step (REQ-OPS-012, STEP-M14-210; unit-proven, and the live test accepts only the exact step or that refusal); a device-clock TOTP is not checked (the SDK does not know its T). Residual on such firmware: a verify window that straddles 2^31 can take a saturated step that falls inside it — crypto.h advises counter + window below 2^31. |
| 2026-11-27 | `POST /api/crypto/ecdh` raw Z length (no `alg`; baseline N4) | 12355-12356 | raw Z at the curve's length: P-256 / secp256k1 / X25519 32 B, P-384 48, P-521 66, X448 56; the digest algs 32 / 48 / 64 B of the full Z | `v1.3.1-sim` (STEP-M14-170, `test_ecdh_live`, keys created with mode `ECDH_RAW`): P-256 32, P-384 48, P-521 66 and X448 56 B, each pair equal in both `ext_kid` directions; a CURVE25519 key's raw Z for a local X25519 public key **byte-exact** against the local X25519, its `SHA2-256` the local SHA-256 of it; the P-384 `SHA2-384` the local SHA-384 of the 48-byte raw Z — as the OAS (1.2.2 truncated to 32 B) | 1.3.1 release PPA, 2026-12-11 (keys of mode `ECDH_RAW`): a CURVE25519 raw Z for a local X25519 key is byte-exact (32 B), and its `SHA2-256` is the local SHA-256 of it. P-256 32, P-384 48, P-521 66 and X448 56 B, equal in both `ext_kid` directions. The P-384 `SHA2-384` is the local SHA-384 of the 48-B Z. This matches the OAS and `v1.3.1-sim` | Matches the OAS. `ehem_ecdh` keeps the decoded length (no code change); crypto.h documents the full-length table and the 1.x truncation caution is gone; "Migrating from 1.x" row (REQ-OPS-004). |
| 2026-11-27 | `POST /api/crypto/ecdh` raw-secret rule (no `alg`): the device policy or an `ECDH_RAW` key, and its place in the check order | 380-384, 472-477, 6590-6599, 6632-6635, 6699-6703 | Z only with the policy `raw_ecdh_enabled` or a `kid` with the `ECDH_RAW` flag; otherwise 403 (audit `FAILED_SCOPE_CHECK`, data `raw_ecdh_enabled`), checked after a successful agreement — every 400, the lookup 404 and the 406 / 409 / 500 come first | `v1.3.1-sim`, policy 0x7 since the lead's re-initialisation (17:19Z; section below): keys with mode `ECDH_RAW` → 200 (N5); a plain mode-`ECDH` CURVE25519 key without `alg` → 200, 32 B equal to the local X25519 — the policy leg of the rule; an unknown kid without `alg` → 404 (as it must be with either policy). **Not observable on this module:** the 403 itself and its order (the 404 / 400 before it) — `raw_ecdh_enabled` is set, and the policy is set once at the init (no wipe in this run, L14). **Local hem-playground (f475f49, STEP-M14-280):** policy `[]`: a plain mode-`ECDH` CURVE25519 key without `alg` → 403 → `EHEM_ERR_SCOPE_DENIED` with the hint naming `raw_ecdh_enabled` and `ECDH_RAW` (`test_ecdh_live` 6 / 6, 19:26Z — the 403-with-hint leg ran and passed); on the same key without `alg` (scratch probe, 19:32Z, statuses only): the all-zero low-order peer → 400, an unknown `ext_kid` → 404, an unknown kid → 404 — every 400 / 404 before the 403, as the OAS orders them | 1.3.1 release PPA, 2026-12-11, policy 0x6 (no `raw_ecdh_enabled`): a plain mode-`ECDH` CURVE25519 key without `alg` → 403 → `EHEM_ERR_SCOPE_DENIED` with the `raw_ecdh_enabled` / `ECDH_RAW` hint, while `SHA2-256` on the same key → 200 and `ECDH_RAW` keys give raw Z. This matches the OAS, as on the policy-`[]` local playground; the policy-0x7 hosted sim could not show it. Not run: the 404-before-403 order for an unknown kid without `alg` | `ehem_ecdh`: a 403 of the route to a request without `alg` → `EHEM_ERR_SCOPE_DENIED`, `http_status` 403, the detail adding "raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW" (unit-proven, `test_ecdh`); the hashed 403 keeps the plain scope text; the live test asserts the outcome for the policy the module reports (REQ-OPS-004, D15). |
| 2026-11-27 | `POST /api/crypto/ecdh` HKDF: the single `hkdf_*` fields and `hkdf_args` (new in 1.3.1) | 439-441, 6594-6599, 6649-6684, 12250-12346, 12357-12362 | `HKDF-SHA2-256` / `-384` / `-512`: HKDF (RFC 5869) with IKM = Z, salt = `hkdf_salt`, info = `hkdf_ctx` as is (no internal label), L = `hkdf_len` 16..128 or 32 / 48 / 64; one value in `ecdh`, or with `hkdf_args` (1..8 items, each field optional) the array `hkdf` in item order, never Z; not gated by the raw-secret policy | `v1.3.1-sim` (STEP-M14-170 probe through the SDK's request path, 17:45-17:46Z, and `test_ecdh_live`): served; the single form {`hkdf_salt`, `hkdf_ctx`, `hkdf_len` 40} → `ecdh` of 40 B, **byte-equal** to the one-item `hkdf_args` form with the same inputs, to `ehem_ecdh_hkdf` and to the local HKDF-SHA256 over the local Z; `HKDF-SHA2-384` without `hkdf_*` → 48 B; 8 × `{}` → 8 × 32 B; on a plain-`ECDH` CURVE25519 key with a local X25519 peer: `HKDF-SHA2-256` with two items (salt + info + 32; info only + 64) and `HKDF-SHA2-512` with one `{}` item (64 B) **byte-exact** against the local HKDF over the local Z, on the wolfSSL and the OpenSSL reference; two plain `ECDH` SECP256R1 keys give equal `HKDF-SHA2-384` outputs (48 / 16 / 128 B) in both directions; `hkdf_len` 128 → 128 B — as the OAS. **Local hem-playground (f475f49, STEP-M14-280):** policy `[]` — no `raw_ecdh_enabled` (`test_ecdh_live` 6 / 6 alone at 19:26Z and in both local suites): on the plain mode-`ECDH` CURVE25519 key `HKDF-SHA2-256` with two items and `HKDF-SHA2-512` (64 B) **byte-exact** against the local HKDF over the local X25519 Z (wolfSSL reference), the two plain `ECDH` SECP256R1 keys' `HKDF-SHA2-384` 48 / 16 / 128 B symmetric — every HKDF request 200 while the raw request on the same kind of key is 403 (the raw-secret row above): HKDF is not gated by the raw-secret policy, as the OAS, the same outcome as on the policy-0x7 module | 1.3.1 release PPA, 2026-12-11: on plain-`ECDH` keys under a policy without `raw_ecdh_enabled`, X25519 `HKDF-SHA2-256` (two items) and `HKDF-SHA2-512` (default 64 B) are byte-exact against the local HKDF over Z. Two P-256 keys' `HKDF-SHA2-384` outputs (48 / 16 / 128 B) are symmetric. HKDF is not gated by the raw-secret policy. This matches the OAS and `v1.3.1-sim` | Matches the OAS. New `ehem_ecdh_hkdf` (REQ-OPS-013, D15): always `hkdf_args` (one derivation = one item, the device's identical `wc_HKDF` call), never the single fields; the reply accepted only as exactly `n_items` strict-base64 outputs of their lengths, never with `ecdh`. |
| 2026-11-27 | `POST /api/crypto/ecdh` `hkdf_args` refusals and the HKDF fields without an HKDF alg | 6626-6635, 6688-6691, 12250-12274, 12336-12346 | `hkdf_args` with a single `hkdf_*` field, without an `HKDF-*` alg (also with `alg` absent), not an array, 0 or more than 8 items, an item not an object or with an invalid field (a decoded `hkdf_ctx` starting `encedo-`, `hkdf_len` outside 16..128) → 400, validated before anything is derived; the single `hkdf_*` fields are not read at all without an `HKDF-*` alg | `v1.3.1-sim` (the probe above, statuses only): `hkdf_args` + `hkdf_len` → 400, + `hkdf_salt` → 400; with `alg` `SHA2-256` → 400; without `alg` → 400; `[]` → 400; 9 × `{}` → 400 (8 → 200); `[1]` → 400; an item `hkdf_ctx` `encedo-x` → 400 (`encedo` → 200); an item `hkdf_len` 15 / 129 → 400 (128 → 200); `alg` `SHA2-256` with an invalid `hkdf_salt` (`!!`) and a string `hkdf_len` → 200, 32 B (not read); `hkdf_ctx` without `alg` → raw 200 (ignored) — as the OAS | not exercised (no `hkdf_args` refusal reached the unit; the suite's only error leg is the unknown `ext_kid` 404. The STEP-M14-170 status probe run against the unit would cover it) | Matches the OAS. `ehem_ecdh_hkdf` refuses each of these locally (`EHEM_ERR_ARG`, `http_status` 0, nothing sent: the three alg literals, 1..8 items, per item salt / info ≤ 128 B, no NULL behind a length, the `encedo-` prefix, `len` 0 or 16..128); `ehem_ecdh` refuses every `HKDF-*` alg (it sends no HKDF inputs, which the device would not even read without one — the silent-drop class of D8). |
| 2026-11-27 | `POST /api/crypto/ecdh` peer and key errors, Ed25519 + ECDH | 6582-6588, 6685-6715, 11650-11660 | 400 for a `kid` that is not an ECDH private key, an `ext_kid` without ECDH or on another curve, a `pubkey` of the wrong length / not a point / a low-order X25519 / X448 point, and no peer; 404 for an unknown `kid` and EVERY `ext_kid` lookup failure; both peers → `ext_kid` wins; an X25519 or Ed25519 `kid` accepts an X25519 or Ed25519 + ECDH `ext_kid` | `v1.3.1-sim` (`test_ecdh_live` and the probe): P-256 × CURVE25519 `ext_kid` → 400 (raw and `SHA2-256`; baseline N6 — 1.2.2 said 406); CURVE448 × CURVE25519 → 400; an all-zero and a u = 1 X25519 `pubkey` → 400; a 31-byte X25519 `pubkey` → 400; an `ExDSA`-only P-256 key as `kid` or as `ext_kid` → 400; no peer → 400; an unknown `kid` (raw or `hkdf_args`) → 404; an unknown `ext_kid` (`ehem_ecdh`, `ehem_ecdh_hkdf`) → 404; `ext_kid` + `pubkey` → the `ext_kid` result; an Ed25519 key with mode `ECDH` as `kid` with an X25519 `pubkey` → 200, with a CURVE25519 `ext_kid` → 200, and the reverse direction gives the same raw Z — as the OAS | 1.3.1 release PPA, 2026-12-11: P-256 × a CURVE25519 `ext_kid` → 400 (raw and `SHA2-256`), an all-zero X25519 `pubkey` → 400, and an unknown `ext_kid` → 404 (`ehem_ecdh` and `ehem_ecdh_hkdf`). This matches the OAS and `v1.3.1-sim`. Not run on the unit (probe-only on the sim): CURVE448 × 25519, u = 1, 31 B, ExDSA-only keys, no peer, both peers, an unknown `kid`, Ed25519 + ECDH | Matches the OAS: 400 → `EHEM_ERR_ARG` (`http_status` 400), 404 → `EHEM_ERR_NOT_FOUND`, no binding remap (REQ-API-013's ECDH leg); the SDK stays stricter on both peers (`EHEM_ERR_ARG`, nothing sent) and caps `pubkey` at 67 B (the device decodes up to 70). |
| 2026-11-27 | `GET /api/keymgmt/list/{offset}/{limit}/pubkey` and `POST /api/keymgmt/search` `return_pubkey` — the policy gate (new in 1.3.1) | 404, 4335-4358, 4456-4460 | `pubkey` on asymmetric records only with the device policy `pubkey_in_list` (the `/pubkey` segment) resp. `pubkey_in_search` (`return_pubkey: true`, a token); without the policy the segment / flag is accepted and ignored; the literal is case-sensitive, any other third segment → 400 | hosted `v1.3.1-sim`, policy 0x7 (19:44Z): an ED25519 `EHEMTEST` key — plain list → no `pubkey`, `/pubkey` → `pubkey` present, `/PUBKEY` → 400, search `return_pubkey: false` → absent, `true` → present. **Local hem-playground (f475f49, STEP-M14-280):** policy `[]` (19:26Z): `/pubkey` → 200 without `pubkey`, `/PUBKEY` → 400, `return_pubkey: true` → 200 without `pubkey` — as the OAS on both policies (scratch probe through the internal request path; statuses and presence only; the key deleted) | 1.3.1 release PPA, 2026-12-11, policy 0x6 (both policies on): plain list → no `pubkey` on any entry, `/pubkey` → the public keys, and search `return_pubkey` → each match's `pubkey` equals get's. These are the policy-on legs, as the OAS says. Not exercised: `/PUBKEY` → 400 and the policy-off leg (needs a unit initialised without the policies) | No binding yet: STEP-M14-240 binds the `/pubkey` list and `return_pubkey` (REQ-KEY-010, REQ-KEY-012); its live criteria can run the policy-off branch on a self-hosted module (STEP-M14-290). |
| 2026-11-27 | `POST /api/crypto/hpke/seal` / `open` (new in 1.3.1): routes, every KEM, the defaults, the reply | 396, 4742-4760, 7333-7588, 11267, 12541-12701 | Base mode, single shot; KEM from the key type (`kid`, + `ext_kid` for X-Wing) or `kem`; per-KEM default KDF / AEAD (the MLS suites); reply `{mode "base", suite kkkk-dddd-aaaa, kem, kdf, aead, enc \| plaintext}`, `ct` = msg + 16, `enc` = Nenc; mode `HPKE` on create gives a type string with the `HPKE` token | `v1.3.1-sim` (`test_hpke_live`, wolfSSL 5.6.6 / OpenSSL 3.0.13 / OpenSSL 3.5.9 builds, 23:35-23:43Z): served; `EHEMTEST` keys created with mode `HPKE` list as `ATT,PKEY,HPKE,SECP256R1` / `…SECP384R1` / `…SECP521R1` / `…CURVE25519` / `…CURVE448` and `ATT,PKEY,PQC,HPKE,MLKEM512` / `768` / `1024`; a seal to each with the default suite → `0010-0001-0001`, `0011-0002-0002`, `0012-0003-0002`, `0020-0001-0001`, `0021-0003-0002`, `0040-0001-0001`, `0041-0001-0002`, `0042-0003-0002` with the OAS names, `enc` 65 / 97 / 133 / 32 / 56 / 768 / 1088 / 1568 B, `ct` msg + 16; the MLKEM768 + CURVE25519 `HPKE` pair → `X-Wing`, `647a-0001-0002`, a 1120-B `enc`; every open returns the message with the seal's suite; DHKEM-X25519 across the 3 KDF × 3 AEAD suites; msg 2048 + info 128 + aad 256 B together seal and open — as the OAS | 1.3.1 release PPA, 2026-12-11 (three crypto builds): HPKE-mode keys read back (get) as `ATT,PKEY,HPKE,SECP256R1` … `ATT,PKEY,PQC,HPKE,MLKEM1024`. Default suites: `0010-0001-0001`, `0011-0002-0002`, `0012-0003-0002`, `0020-0001-0001`, `0021-0003-0002`, `0040-0001-0001`, `0041-0001-0002` and `0042-0003-0002`, with `enc` 65 / 97 / 133 / 32 / 56 / 768 / 1088 / 1568 B and `ct` msg + 16. The X-Wing pair gives `647a-0001-0002` with a 1120-B `enc`. All 3 KDF × 3 AEAD suites work for DHKEM-X25519, and msg 2048 + info 128 + aad 256 B seal and open. This matches the OAS and `v1.3.1-sim` | Bound as REQ-OPS-015 / REQ-OPS-016 (STEP-M14-230): `ehem_hpke_seal` / `ehem_hpke_open`, the suite names as macros with the IANA ids in the outputs. |
| 2026-11-27 | HPKE interop: the device's suites against an RFC 9180 implementation | 7343-7345, 7361-7368, 12589-12598 | "The result opens in any RFC 9180 implementation with the same suite"; DHKEM shared secret = ExtractAndExpand(DH, enc ‖ pkR) with pkR uncompressed (firmware hem_hpke.c:508-511, 633-634 at `1.3.1`); ML-KEM / X-Wing: the KEM shared secret as it is; `pubkey` = SerializePublicKey, NIST uncompressed or compressed | `v1.3.1-sim`, against the SDK's backend-free RFC 9180 reference (tests/support/hpke_ref.c, proven first on RFC 9180 Appendix A.1 / A.2 / A.3 / A.6 Base and RFC 7748 §6.2 by `test_hpke_ref`): **interoperable both ways for every suite checked** — the device's seal to a local key given as `pubkey` (P-256 65 B and 33 B compressed, P-384 97, P-521 133, X25519 32, X448 56) and to the same key imported as an `EHEMTEST` key (public-only, no `HPKE` flag needed; NIST imported compressed) opens locally to the message, and a local seal to the `ehem_key_get` pubkey of a device `HPKE` key (NIST compressed 33 / 49 / 67 B, decompressed for the kem_context) opens on the device — DHKEM on all three builds, also X25519 with HKDF-SHA512 / ChaCha20-Poly1305; ML-KEM-512 / 768 / 1024 (800 / 1184 / 1568-B keys) and X-Wing (pk_M ‖ pk_X 1216 B; the imported MLKEM768 + CURVE25519 pair by `kid` + `ext_kid`) on the OpenSSL 3.5.9 build — the other two printed `SKIP … CRYPTO_REF_UNSUPPORTED` for them | 1.3.1 release PPA, 2026-12-11: interoperable both ways for every suite checked. DHKEM P-256 (65 B and 33 B compressed), P-384, P-521, X25519 and X448: the device's seal to a local key as `pubkey` and as an imported kid opens locally, and a local seal to the device key opens on the device, including X25519 / SHA512 / ChaCha20. ML-KEM-512 / 768 / 1024 and X-Wing (1216-B pk) work both ways on the OpenSSL 3.5.9 build. This matches the OAS and `v1.3.1-sim` | No SDK action: the SDK sends `pubkey` as given and returns `enc` / `ct` / the suite ids for any RFC 9180 receiver (crypto.h, HPKE section). |
| 2026-11-27 | `POST /api/crypto/hpke/seal` to a stored KEY PAIR of a type that is no HPKE KEM — the check order | 7390-7397, 7450-7460 (firmware `hpke_load`, hem_hpke.c:723-726 at `1.3.1`) | key lookup (404) → key type (400: secp256k1, Ed25519 / Ed448, ML-DSA, symmetric) → HPKE flag of a key pair (403): the type is checked first, so such a key is 400; `hpke/open` the same order | `v1.3.1-sim` (`test_hpke_live` and a probe through the SDK, 23:33Z): **403** for the key pairs — ED25519 (default and `ECDH` mode), ED448, SECP256K1 (`ECDH`), MLDSA44; 400 for an imported (public-only) ED25519 key and for symmetric keys (AES256, SHA2-256); `hpke/open` with the same key pairs → 400 (the OAS order). The simulator checks the flag of a key pair before the type on seal (hem-playground `server/sim/crypto.mjs`, `hpkeSeal`), the type first on open | 1.3.1 release PPA, 2026-12-11: seal to an ED25519 key pair → **400** and to a SECP256K1 key pair → **400**: the type is checked before the HPKE flag, as the OAS and the firmware order say. **The virtual HEM differs** (it answers 403). Open with an ED25519 pair → 400. Not in the suite: the ED448 / MLDSA44 / ED25519-`ECDH` pairs | Follows the OAS / firmware: the SDK maps both statuses through the device table, no client check. `test_hpke_live` accepts 400 or 403 for the two key-pair legs (prints which) and asserts 400 for the public-only and symmetric legs; REQ-OPS-015's "`EHEMTEST` ED25519 key → 400" stays for the physical device (STEP-M14-310). |
| 2026-11-27 | `POST /api/crypto/hpke/seal` / `open` — the HPKE-flag 403, the key rules, the 406 cases, the `pubkey` recipient's token | 252-257, 7374-7386, 7462-7486, 7500-7517, 7569-7588 | a key pair without the `HPKE` flag → 403 (seal and open); open with a public-only key or a non-HPKE type → 400, an `enc` that is not Nenc → 400 after the lookup; 404 for an unknown kid; 406 for any authentication failure (ct, info, aad, kdf / aead, key; ML-KEM implicit rejection); a `pubkey` seal needs any valid token (no scope) | `v1.3.1-sim` (`test_hpke_live`): a CURVE25519 key pair with the default mode (`ECDH`) → seal 403 and open 403; open with an imported CURVE25519 key → 400, with an ED25519 key pair → 400, a 33-byte `enc` on the CURVE25519 `HPKE` key → 400; seal and open with a deleted kid → 404; an MLKEM512 + CURVE25519 (`HPKE`) pair as kid + ext_kid → 400; open with another aad, another info, another aead (CHACHA20-POLY1305 for AES128-GCM) and one ct byte changed → 406, the restored ct → 200; the MLKEM768 `HPKE` key with one `enc` byte changed → 406; a `pubkey` seal from a session holding a `keymgmt:use:<kid>` bearer → 200 with no new login, from a context that never logged in (no `Authorization` header) → 401 — as the OAS (error bodies empty). The uninitialised-module 409 of a `pubkey` seal is not probed (no wipe in this session, decision L14) — seen since on fresh local modules (2026-11-29, the next row) | 1.3.1 release PPA, 2026-12-11: a CURVE25519 pair without the HPKE flag → seal 403 and open 403. Open with an imported CURVE25519 → 400, with an ED25519 pair → 400, and with a 33-B `enc` → 400. A deleted kid → 404 (seal and open), and an MLKEM512 + CURVE25519 pair → 400. Another aad, info or aead, or one changed ct byte → 406, and the restored ct → 200. A changed MLKEM768 `enc` byte → 406. A `pubkey` seal with a held bearer → 200 with 0 new acquisitions, and from a never-logged-in context → 401. This matches the OAS and `v1.3.1-sim` | Matches the OAS: the device table (400 ARG, 403 SCOPE_DENIED, 404 NOT_FOUND, 406 DEVICE, 409 STATE) with the binding's details — the seal 403 and the open 403 name both causes, the open 406 the authentication causes; the `pubkey` seal uses the any-token posture. |
| 2026-11-29 | `POST /api/crypto/hpke/seal` to a `pubkey` recipient on an UNINITIALISED module, no token | 7390, 7476-7477 | the handler's first check is 409 (FLS / not initialised / busy), before the 401 for a missing token: an uninitialised device answers 409, empty body | `v1.3.1-sim`, local hem-playground f475f49 (STEP-M14-290's `disposable` tests, a context that never logged in, after a classic and after a factory wipe, policy 0x0 and 0x7): a DHKEM-X25519 recipient (RFC 9180 A.1's pkRm) → 409 → `EHEM_ERR_STATE`, every run | not exercised (it needs a never-logged-in `pubkey` seal on the unit between the attended wipe and `ehem_device_init`: the tests/disposable wipe tests) | Matches the OAS: 409 → `EHEM_ERR_STATE` by the device table (REQ-OPS-015); live in the `disposable` label since 2026-11-29 (until then unit-only, `test_seal_pubkey_any_token`). |
| 2026-11-29 | `GET /api/system/status` over plain HTTP after a FACTORY wipe and after the re-initialisation — the `https` member | 2318-2329, 10017-10020 | `"factory"` formats a PPA's internal disk, the `/tmp` TLS files with it; on a plain-HTTP connection `https` is `false` while no TLS key / certificate is loaded (a PPA: until init, `ehem_tls_recover` and a reboot) | `v1.3.1-sim` (local, `test_wipe_factory_disposable`): after the factory wipe `https: false`, `inited: false`; right after the re-initialisation — no `ehem_tls_recover` — `https: true`; HTTPS through the playground's Caddy answered throughout (TLS ends at the front end — the TLS front-end row) | not exercised (it needs the attended factory wipe, the re-initialisation, `ehem_tls_recover` and a reboot on the unit: REQ-SYS-022's attended run) | The sim follows a PPA up to the re-init and then reports HTTPS running without the recovery. The SDK only reports the member (`has_https` / `https`); the disposable test prints it and never asserts it, so the difference changes no test. |

## Baseline 2026-11-26

The study run before any M14 change: HEAD ebbcce8 (SDK 1.2.1 code), gcc
Debug against the system wolfSSL 5.6.6 and libcurl 8.5.0,
`ctest -L integration -j1`, `EHEM_TEST_PACE_MS=150`, no until-pass repeat,
one run at a time on the module (a lock file); the disruptive label was not
run. Target: the virtual HEM, `hwv` `PPA rev 2.2`, `fwv`
`Encedo nGINE FW v1.3.1-sim`; before and after the run the key store held
only the module's two system records (the TLS key and certificate), and
every `EHEMTEST` key the run created was removed by the tests' own cleanup.
Unit suite 38/38.

**Result: 21 integration binaries — 8 pass, 13 fail** (37 cmocka functions:
16 pass, 21 fail; 250.9 s). The 2026-11-15 study (24 binaries on
`v1.3.2-sim`, the disruptive three included) had 11 pass / 13 fail with the
same root causes.

| Binary | 2026-11-26 | Root cause (below) | Owning step |
|---|---|---|---|
| test_system_live | pass | — (latent: `blv` asserted) | STEP-M14-010 (pin removed) |
| test_checkin_live | pass | — (latent: leaf CN pinned to `my.ence.do`) | STEP-M14-010 (pin removed) |
| test_config_live | fail | 5; then 9 (host name pin) | STEP-M14-080 (devid); STEP-M14-010 (pin) |
| test_keymgmt_live | pass | — (latent: TLS pair presumed) | STEP-M14-010 (pin removed) |
| test_keymgmt_mutate_live | pass | — | — |
| test_keymgmt_search_live | pass | — | — |
| test_keymgmt_get_live | fail | 8 | STEP-M14-100 |
| test_update_import_live | fail | N2; 7; 6; duplicate import 409 | STEP-M14-110, STEP-M14-030, STEP-M14-170, STEP-M14-100 |
| test_wrap_live | fail | N3; 2 | STEP-M14-070 |
| test_notify_session_live | pass | — (harness: double reboot with reboot-each) | STEP-M14-010 |
| test_ext_pair_live | fail | 8; then re-pair 409 (N6) | STEP-M14-150 |
| test_ext_login_live | fail | 5 (`devid` looked for in the config body) | STEP-M14-150 |
| test_logger_live | fail | N1 | STEP-M14-180 |
| test_derive_live | pass (vacuously) | 9 (derive redesign); 7 (409) | STEP-M14-120 |
| test_sign_live | fail | 3 | STEP-M14-050 |
| test_verify_live | fail | 1 | STEP-M14-040 |
| test_ecdh_live | fail | 6; then 7 (mismatch 400), N4 | STEP-M14-170 |
| test_hmac_live | fail | 1 | STEP-M14-040 |
| test_cipher_live | fail | 4; then N3, 2 | STEP-M14-060 |
| test_pqc_live | fail | 7 (bad input 400); 1 | STEP-M14-030, STEP-M14-040, STEP-M14-220 |
| test_auth_live | pass | — | — |

**The nine root causes** (first found 2026-11-15, all reproduced 2026-11-26):

| # | Finding | OAS | Owning step |
|---|---|---|---|
| 1 | `exdsa/verify`, `hmac/verify`, `pqc/mldsa/verify` answer 200 `{"verified": true\|false}`; the 1.x SDK returns `EHEM_OK` for any 200, so an invalid signature or MAC verifies | 339 | STEP-M14-040 |
| 2 | ECDH-derived cipher / wrap: the request field is `hkdf_ctx` (+ `hkdf_salt`); the SDK's `ctx` is ignored, the KDF is HKDF-SHA512 with info `encedo-encrypt:v1:<alg>:` / `encedo-wrap:v1:aes<bits>:` | 6008, 6314 | STEP-M14-060, STEP-M14-070 |
| 3 | ECDSA signatures are raw `r ‖ s` (64 / 96 / 132 / 64 B), not DER; verify refuses DER | 436 | STEP-M14-050 |
| 4 | AES-GCM IV is 12 bytes (the SDK fixes 16); AES-ECB is compiled out (400) | 5996, 6241, 11708 | STEP-M14-060 |
| 5 | `devid` is gone from `GET /api/system/config`; the SDK requires it, so `ehem_system_config` always fails | 437, 2062-2063 | STEP-M14-080 |
| 6 | raw ECDH (no `alg`) needs the device policy `raw_ecdh_enabled` or a key with mode `ECDH_RAW`; otherwise 403 (`EHEM_ERR_SCOPE_DENIED`) | 380-384, 472-475 | STEP-M14-170 (+ STEP-M14-140 for the policy) |
| 7 | status reform: not found 404, bad input 400, conflict / state 409; 406 now means a storage or operation failure | 349 | STEP-M14-030 |
| 8 | `keymgmt/get` returns the list-style record (flag-set type, label, descr, created / updated); label / descr limits 64 / 128 | 4588-4596, 11397-11404 | STEP-M14-100 |
| 9 | `keymgmt/derive` redesigned (HKDF-SHA512, `encedo-derive:v1:<type>`, externally reproducible) — `test_derive_live`'s "differs" pin passes vacuously; and the live tests pinned the host name `my.ence.do` | 5156-5157 | STEP-M14-120; the pins STEP-M14-010 |

**New findings of 2026-11-26** (live on `v1.3.1-sim`, cross-checked with
the OAS):

| # | Finding | OAS | Owning step |
|---|---|---|---|
| N1 | `logger/key` `nonce_signed` covers `encedo-logger-key:v1:` ‖ nonce (see the table above); `include/ehem/logger.h` documents the raw-nonce proof | 512, 8000-8003 | STEP-M14-180 |
| N2 | `keymgmt/update` is per field: an absent label or descr is kept, `descr: ""` removes it, a descr-only update is accepted, neither field → 400; the `EXTAID` descr prefix is reserved (400), a pairing record's descr → 409 | 478-483 | STEP-M14-110 |
| N3 | AES `alg` must equal the stored key size (else 400) in cipher encrypt / decrypt and wrap / unwrap mode 0; `ehem_random` (AES128-CBC IV harvest) fails on an AES-256 key | 497-499, 6244 | STEP-M14-060, STEP-M14-070, STEP-M14-200 |
| N4 | raw ECDH returns the full shared secret Z (P-384 48 B, P-521 66 B); 1.2.2 truncated it to 32 B | 12355 | STEP-M14-170 |
| N5 | key mode `ECDH_RAW` through `ehem_key_create`'s pass-through works today (raw ECDH on such a key: 200) — a route around root cause 6 without the device policy | 472-475 | STEP-M14-100, STEP-M14-170 |
| N6 | more 406 → 400 / 409 cases: duplicate import 409, derive of an existing key 409, re-pair 409, ECDH family mismatch 400, truncated ML-KEM ciphertext 400, wrap of 20 B 400; delete / get / update of an unknown kid 404 | 5116, 5170, 1220-1222, 6692-6693, 7147 | STEP-M14-030 (+ each binding's step) |
| N7 | response additions the 1.x SDK tolerates: `keymgmt/create` returns the full record, `keymgmt/list` carries `deleted` / `invalid`, `system/config` gains `instanceid`, `eid`, `eid_sign`, `genuine_id`, `policy`, `storage_*`, `spk`, `nonce`; `mlkem/decaps` echoes the real alg | — | STEP-M14-080, STEP-M14-100, STEP-M14-240 |
| N8 | key-store hygiene: the deleted-record counter grows by about 50 per suite run (316 at the start of the run, 368 at its end; 418 at the start of the 2026-11-27 record run; 510 free slots throughout); 1.3.x adds `defrag/check` / `start` | 3946-4060 | STEP-M14-250 |
| N9 | version strings: `fwv` `… v1.3.1-sim` (was `… v1.3.2-sim`); the integration label holds 21 binaries (the 2026-11-15 study counted 24 with the disruptive label) | 1666 | STEP-M14-010 (this log) |
| N10 | unchanged and passing: the derived-mode HMAC key is still the raw ECDH secret; the exact-scope rules still deny `keymgmt:get` for sign (403) | — | — |

## Record run 2026-11-27 (STEP-M14-010)

The harness of STEP-M14-010 (firmware gate, no identity pins, the
double reboot removed) on the same module, SDK 1.2.1 code otherwise:
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 261.7 s.

- **Firmware gate:** all 21 binaries logged `[firmware-gate] target firmware
  "Encedo nGINE FW v1.3.1-sim" (1.3.x) — OK` once and ran.
- **Result: 8 pass, 13 fail** — the same binaries and the same first
  failures as the baseline; none fails for a harness or identity-pin reason.
  `test_system_live`, `test_checkin_live`, `test_keymgmt_live` pass with
  their pins removed (`blv` printed: `Encedo Secure Bootloader v2.0.2`; the
  key store reported total 2, listed 2 — printed, not asserted).
  `test_checkin_live` also passed with `EHEM_TEST_HOSTNAME` set to the
  module's configured host name; the check-in delivered no `newcrt` chain on
  either run, so the leaf-identity comparison had nothing to compare (the
  rule itself is unit-tested, `test_live_gate`).

| Binary | 2026-11-27 (failing cmocka functions) | First failure (file:line) | Root cause | Owning step |
|---|---|---|---|---|
| test_system_live | pass | — | — | — |
| test_checkin_live | pass | — | — | — |
| test_config_live | fail (1 of 3 functions) | `test_config_live.c:48` — `ehem_system_config`: missing required field `devid` | 5 | STEP-M14-080 |
| test_keymgmt_live | pass | — | — | — |
| test_keymgmt_mutate_live | pass | — | — | — |
| test_keymgmt_search_live | pass | — | — | — |
| test_keymgmt_get_live | fail | `:116` type `ATT,PKEY,ExDSA,ED25519` ≠ `ED25519` | 8 | STEP-M14-100 |
| test_update_import_live | fail (4 of 5) | `:151` label-only update kept the descr; `:164` 404 ≠ 406; `:193` descr-only accepted; `:268` raw ECDH 403 | N2, 7, 6 | STEP-M14-110, STEP-M14-030, STEP-M14-170 |
| test_wrap_live | fail (2 of 3) | `:129` AES128 on an AES-256 KEK → 400; `:246` KEK cross-check mismatch | N3, 2 | STEP-M14-070 |
| test_notify_session_live | pass | — | — | — |
| test_ext_pair_live | fail | `:157` get returns the 38-byte `EXTAID` descr | 8 | STEP-M14-150 |
| test_ext_login_live | fail | `:270` no `devid` in the config body | 5 | STEP-M14-150 |
| test_logger_live | fail (1 of 2) | `:52` raw-nonce proof does not verify | N1 | STEP-M14-180 |
| test_derive_live | pass (vacuously) | — | 9, 7 hidden | STEP-M14-120 |
| test_sign_live | fail (1 of 3) | `:187` ECDSA signature not DER (raw `r ‖ s`) | 3 | STEP-M14-050 |
| test_verify_live | fail | `:94` tampered signature → `EHEM_OK` | 1 | STEP-M14-040 |
| test_ecdh_live | fail (3 of 3) | `:124`, `:161`, `:195` raw ECDH → 403 | 6 | STEP-M14-170 |
| test_hmac_live | fail (1 of 3) | `:105` tampered MAC → `EHEM_OK` | 1 | STEP-M14-040 |
| test_cipher_live | fail (3 of 3) | `:105` GCM IV 12 B (PROTOCOL); `:189` ECB 400; `:281` derived GCM | 4, N3, 2 | STEP-M14-060 |
| test_pqc_live | fail (2 of 2) | `:118` truncated ML-KEM ct 400 ≠ 406; `:167` tampered ML-DSA → `EHEM_OK` | 7, 1 | STEP-M14-030, STEP-M14-040, STEP-M14-220 |
| test_auth_live | pass | — | — | — |

## Run 2026-11-27 (STEP-M14-030, the 2.0 status table)

The same module and harness as the record run above, with the 2.0 device
status table, `EHEM_ERR_STATE` and the REQ-NET-007 pre-checks:
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 262.6 s.

- **Result: 8 pass, 13 fail — the same binaries as the record run.** No
  binary that passed there fails. `test_keymgmt_mutate_live` passes with
  its new asserts (second delete → `EHEM_ERR_NOT_FOUND` / 404; a get of
  the deleted kid → `EHEM_ERR_NOT_FOUND` / 404); `test_derive_live` passes
  with its dedup branch now reached and asserted (the second derive of
  ED25519 and of SECP521R1 → `EHEM_ERR_STATE` / 409 — under 1.x that 409
  read `EHEM_ERR_DEVICE`); `test_pqc_live`'s new function
  `test_mldsa87_long_verify_refused_locally` passes (`EHEM_ERR_ARG`,
  http 0, a 8965-B body refused before the device is contacted).
- **Changed inside failing binaries** (the 406-era pins the Notes of
  STEP-M14-030 leave with their owning steps):
  `test_wrap_live` `test_alignment_probes` now fails at `:153` — a wrap of
  20 B is the device's 400 → `EHEM_ERR_ARG` (was `EHEM_ERR_DEVICE`), the
  pin expects DEVICE (STEP-M14-070; the binary already failed, now 3 of 3
  functions); `test_pqc_live`'s first failure moves from `:118` to `:119` —
  the truncated ML-KEM ciphertext's 400 is now `EHEM_ERR_ARG`, so the rc
  pin fails before the 406 pin (STEP-M14-040 / -220). Every other first
  failure is the record run's, at the same line (`test_update_import_live`
  `:164`: the unknown-kid update is the device's 404 → `EHEM_ERR_NOT_FOUND`
  as before, its 406 pin is STEP-M14-110's).

## Run 2026-11-27 (STEP-M14-080, system status / version / config)

The same module and harness, with `devid` gone from `ehem_config_info`,
the 1.3.x status / version / config members, `ehem_system_check_firmware`
and the canonical install-cert chain: `EHEM_TEST_REPEAT=1 ./dev test it
--virtual` (gcc, wolfSSL 5.6.6, pace 150 ms, one run at a time), 265 s.

- **Result: 9 pass, 12 fail.** `test_config_live` now passes (3 of 3
  functions: config without `devid`, `has_policy` asserted, the policy
  printed; selftest; attestation, whose certificate is read through the
  strict chain check); every binary that passed in the STEP-M14-030 run
  passes, and every failing one fails first at the same line as there
  (`test_ext_login_live` `:270` is its own raw-body `devid` probe —
  STEP-M14-150).
- **Alone, under the lock:** `test_system_live` (2 functions — the
  status / version round-trip and `test_check_firmware_live`),
  `test_config_live` with `EHEM_TEST_HOSTNAME` unset and set to the
  module's configured host name (both green; a wrong name fails the
  comparison), `test_checkin_live` unset and set (green; no `newcrt` chain
  delivered either time, so the wrapped-chain inspection stays unit-proven).

## Run 2026-11-27 (STEP-M14-040, the verify calls read `verified`)

The same module and harness, with `ehem_verify`, `ehem_hmac_verify` and
`ehem_mldsa_verify` reading the boolean `verified` (fail closed):
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 280.8 s.

- **Result: 11 pass, 10 fail.** `test_verify_live`, `test_hmac_live` and
  `test_pqc_live` now pass with their negative legs (root cause 1 closed:
  the rows above); every binary that passed in the STEP-M14-030 run passes,
  and the ten failing binaries fail at exactly the lines they failed at
  there (`test_config_live:48`, `test_keymgmt_get_live:116`,
  `test_update_import_live:151/164/193/268`, `test_wrap_live:129/153/246`,
  `test_ext_pair_live:157`, `test_ext_login_live:270`,
  `test_logger_live:52`, `test_sign_live:187`,
  `test_ecdh_live:124/161/195`, `test_cipher_live:105/189/281`).
- `test_pqc_live`'s ML-KEM truncated-ciphertext pin now expects the
  device's 400 → `EHEM_ERR_ARG` (status reform, OAS 7147-7149; N6) and
  passes; the decaps probe printed `alg = "MLKEM768"` (N7).
- **One difference found:** `hmac/verify` mode 0 on an ED25519 key is 404
  on the virtual HEM, `verified: false` in the OAS and the 1.3.1 source
  (the row above); the live test accepts both and the physical validation
  settles it.
- **Re-run after the review fix** (the verify result now parsed strictly:
  exactly one JSON object, one `verified` member; 06:15-06:17Z, the three
  verify binaries alone): `test_verify_live` 1/1, `test_hmac_live` 4/4,
  `test_pqc_live` 3/3 with the same outcomes — every verify reply of the
  virtual HEM is a single JSON object with one `verified` (the strict parse
  took all of them, as the OAS literals `{"verified":true|false}` suggest);
  the ED25519 mode-0 leg answered 404 again.

## Run 2026-11-27 (STEP-M14-130, the scope grammar)

The same module and harness, with the client-side scope grammar in
`ehem_auth_ensure_token`, `ehem_ext_request` and `ehem_ext_confirm_begin`,
the payload decode sized from the segment and the 300 s seeded fallback:
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 275 s.

- **Result: 9 pass, 12 fail — the same binaries as the STEP-M14-080 run,**
  every failing one first failing at the same line as there. No binary
  meets the new check: every scope the suite requests is valid
  (`test_ext_login_live` reaches its `:270` `devid` probe after its
  `system:config` `ext/request`; `test_notify_session_live` passes with
  `keymgmt:list`).
- **Alone, under the lock (twice):** `test_auth_live` 3 of 3 functions —
  the checkin_on_login login, the scope-claim login (TTL 3598 / 3599 s;
  cache hit) and the new raw-login refusals (`storage:disk2` and a
  nine-value array → 400; the rows above, with the reply-padding timing).

## Run 2026-11-27 (STEP-M14-060, the 1.3.1 cipher)

The same module and harness, with `ehem_derive_args` (`hkdf_ctx` +
`hkdf_salt`), the 7-literal alg allowlist, the per-alg reply IV and the
decrypt IV / tag rules: `EHEM_TEST_REPEAT=1 ./dev test it --virtual`
(gcc, wolfSSL 5.6.6, pace 150 ms, one run at a time), 302.1 s, and the
same with `--openssl` (OpenSSL 3.0.13), 275.4 s.

- **Result: 13 pass, 8 fail on both backends.** `test_cipher_live` passes
  (3 of 3 functions) for the first time on 1.3.x — root cause 4 closed and
  root cause 2 closed for the cipher (the rows above); `test_config_live`
  passes as since STEP-M14-080; every binary that passed in the
  STEP-M14-040 run passes, and the eight failing binaries fail at exactly
  the lines they failed at there (`test_keymgmt_get_live:116`,
  `test_update_import_live:151/164/193/268`, `test_wrap_live:129/153/246`,
  `test_ext_pair_live:157`, `test_ext_login_live:270`,
  `test_logger_live:52`, `test_sign_live:187`,
  `test_ecdh_live:124/161/195`).
- **`test_cipher_live` alone, under the lock, once per backend:** the
  derived-mode cross-check printed 13 `MATCHES` lines on wolfSSL and on
  OpenSSL (AES256-GCM, AES128-CBC and CHACHA20-POLY1305 × {`hkdf_ctx` +
  `hkdf_salt`, neither, `hkdf_ctx` only, `hkdf_salt` only}, AES192-GCM ×
  both) and no `CRYPTO_REF_UNSUPPORTED` skip — both Linux backends have
  HKDF-SHA512 and ChaCha20-Poly1305 (MSYS2's wolfSSL stays unverified; the
  test prints `REQ-OPS-006 SKIP` there if it lacks one).

## Run 2026-11-27 (STEP-M14-150, ExtAuth pairing and tokens)

The same module and harness, with strict `epk` / `pid` checks, the
`ext/validate` 409 / 406 / 400 / 500 details, the `ext/request` byte limits
and the `ext/token` details; the two ExtAuth live tests re-pinned to 1.3.1
and extended with the `ctx`, lifetime and sealed-scope legs:
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 310 s.

- **Result: 14 pass, 7 fail.** `test_ext_pair_live` and
  `test_ext_login_live` now pass (the rows above); every binary that passed
  in the baseline run of this step's start commit (12 pass, 9 fail, 320 s)
  still passes, and the seven others fail at exactly the lines they failed
  at there (`test_keymgmt_get_live:116`,
  `test_update_import_live:151/164/193/268`, `test_wrap_live:129/153/246`,
  `test_logger_live:52`, `test_sign_live:187`,
  `test_ecdh_live:124/161/195`, `test_cipher_live:105/189/281`).
- **Alone, under the lock:** `test_ext_pair_live`, `test_ext_login_live`
  and `test_notify_session_live` 1/1 each (the `ctx`, lifetime, padding and
  sealed-scope timings in the rows above come from that run).
- **Captured:** a firmware-1.3.1 authreq with a two-value scope array, a
  `ctx` and a `note` (`EXT_FX131_*`, the row above); the module held no
  `EXTAID` record before the capture and none after it.
- **Probes (scratch, read-only):** on a never-logged-in context with no
  `Authorization` header, `ext/request` with zero pairings → 200 with
  `"scope": {}` and `ext/token` with a junk reply → 401 — both endpoints
  answer without a bearer, as the OAS (1309, 1414); the broker session
  `epk` is strict canonical base64 (the row above).
- **Residue:** no `EXTAID` record on the module after the suite (the
  dedup probe's 409 created no key; both tests delete their pairing in the
  teardown).

## Run 2026-11-27 (STEP-M14-050, ECDSA raw r || s and the sign flags)

The same module and harness, with ECDSA raw `r ‖ s` in every contract
(`ehem_key_type_info.sig_len`, the shim's raw-form `ehem_ecdsa_verify` on
both backends) and `ehem_sign(…, flags, out)` with
`EHEM_SIGN_DETERMINISTIC` and `EHEM_SIGN_ALG_ECDSA`:
`EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 372 s.

- **Result: 14 pass, 7 fail.** `test_sign_live` passes (6 of 6 functions)
  for the first time on 1.3.x — root cause 3 closed (the rows above);
  `test_verify_live` passes with its new ECDSA and prehash legs; every
  binary that passed in the STEP-M14-060 run passes, and the seven failing
  binaries fail at exactly the lines they failed at there
  (`test_keymgmt_get_live:116`, `test_update_import_live:151/164/193/268`,
  `test_wrap_live:129/153/246`, `test_ext_pair_live:157`,
  `test_ext_login_live:270`, `test_logger_live:52`,
  `test_ecdh_live:124/161/195`; compared by grep of both logs — the only
  difference is `test_sign_live:187`, gone).
- **`test_sign_live` and `test_verify_live` alone, under the lock, once
  per backend** (wolfSSL 07:55-07:57Z, OpenSSL 07:57-07:58Z): 6 / 6 and
  2 / 2 each — the raw lengths, `det` repeatability and the prehash path
  as in the rows above, on both shim backends.
- **The keygen matrix alone** (`test_keygen_matrix_live`, label
  `disruptive`, `EHEM_ALLOW_DISRUPTIVE=1`, 89 s, 07:58-08:00Z; the lead's
  note allows it on the virtual HEM): all 23 rows of its 1.2.2 table
  green; the six ExDSA rows signed 64 / 96 / 132 / 64 / 64 / 114 B, each
  equal to the classifier's `sig_len` and verified locally (Ed448 too —
  no `UNSUPPORTED`). Its list and get `type` strings are the flag-set form
  for every row and equal to each other (`ATT,PKEY,ECDH,ExDSA,SECP256R1`,
  `ATT,PKEY,ExDSA,ED448`, `ATT,SHA2-256`, `ATT,PKEY,PQC,MLKEM768`, …);
  the 24th type (`SHA1`) and the get-record leg are STEP-M14-100's. No
  other disruptive test ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-160, scope sets and ehem_auth_prefetch)

The same module and harness, with the cache keyed by scope set, the array
`scope` on the login eJWT and on `ext/request`, the set 401 retry and
`ehem_auth_prefetch`: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc,
wolfSSL 5.6.6, pace 150 ms, one run at a time), 345 s; the same command on
an export of the step's start commit first, 338 s.

- **Result: 15 pass, 6 fail — the same as the start commit** (15 / 6), the
  same six binaries failing at exactly the same lines
  (`test_keymgmt_get_live:116`, `test_update_import_live:151/164/193/268`,
  `test_wrap_live:129/153/246`, `test_logger_live:52`,
  `test_sign_live:187`, `test_ecdh_live:124/161/195`); no binary that
  passed before fails now.
- **Alone, under the lock:** `test_auth_live` 4/4 functions (the new
  prefetch leg: one login, the array scope claim, two bindings on it — the
  `auth/token` row above) and `test_ext_login_live` 1/1 (the new two-value
  leg — the `ext/request` set row above). Login and `ext/token` padding as
  in the earlier rows (token POST 807-838 ms; `ext/token` 810 ms, then
  ~1.8 s after the fourth failure).
- **Residue:** not listed separately after the suite; the new legs create
  nothing but the simulated pairing, which `test_ext_login_live` deletes in
  its teardown (the prefetch leg's `ehem_key_list` saw the module's two
  entries).

## Run 2026-11-27 (STEP-M14-100, keymgmt records, limits and vocabulary)

The same module and harness, with get's list-style record (`label`,
`created`), the list walk by the wire `listed` (`slots`, `deleted`,
`invalid`, `flags`), the search params struct without the 404 remap, the
label 64 / descr 128 / `EXTAID` / 2592-byte import checks and the SHA1 /
ECDH_RAW / HPKE / PQC vocabulary: `EHEM_TEST_REPEAT=1 ./dev test it
--virtual` (gcc, wolfSSL 5.6.6, pace 150 ms, one run at a time), 470 s
(10:33-10:41Z).

- **Result: 17 pass, 4 fail.** The baseline of this step — the same command
  on its start commit, exported read-only, 10:26-10:33Z, 413 s — was 16
  pass, 5 fail. `test_keymgmt_get_live` now passes (root cause 8 closed:
  the rows above); `test_update_import_live` keeps only its three update
  failures (`:165 / :178 / :207`, the start commit's `:151 / :164 / :193`
  — STEP-M14-110's), its `:268` raw-ECDH 403 is gone (the device key now
  has mode `ECDH_RAW`); `test_wrap_live:129/153/246`,
  `test_logger_live:52` and `test_ecdh_live:124/161/195` fail at the
  baseline's lines. Every binary green in the baseline is green.
- **Alone, under the lock:** `test_keymgmt_live`, `test_keymgmt_get_live`,
  `test_keymgmt_mutate_live`, `test_keymgmt_search_live`,
  `test_update_import_live` (its two import functions), `test_hmac_live`,
  `test_ext_pair_live`, `test_sign_live` (the rows above).
- **The keygen matrix alone** (`test_keygen_matrix_live`, label
  `disruptive`, `EHEM_ALLOW_DISRUPTIVE=1`, 10:23-10:24Z, 89 s): all 24 rows
  green (the row "create vocabulary — the 24 type strings"); a
  failure-injection run of a scratch copy (a wrong expected family on row
  3) failed there and its teardown removed the live key. No other
  disruptive binary ran; no wipe / init.
- **Residue:** a read-only list after the runs held the module's two
  system records only — no `EHEMTEST` and no `EXTAID` record; `deleted`
  1440 after the full run (1221 at this step's first run; N8).

## Run 2026-11-27 (STEP-M14-220, the PQC 1.3.1 contract and X-Wing)

The same module and harness, with the ML-KEM decaps length guard, the
ML-DSA `mode` argument and the two X-Wing bindings over the two-value scope
set: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6, pace
150 ms, one run at a time), 460 s (11:23-11:31Z).

- **Result: 17 pass, 5 fail** of 22 (the new `test_xwing_live` included).
  `test_pqc_live` and `test_xwing_live` pass; the five failing binaries
  fail at exactly lines of the STEP-M14-160 run
  (`test_keymgmt_get_live:116`, `test_update_import_live:151/164/193/268`,
  `test_wrap_live:129/153/246`, `test_logger_live:52`,
  `test_ecdh_live:124/161/195`); `test_sign_live`, whose line 187 failed in
  that run, passes here (this step does not touch it). No binary that
  passed before fails now.
- **Alone, under the lock, per build:** `test_xwing_live` 3/3 and
  `test_pqc_live` 6/6 on the gcc / wolfSSL 5.6.6 build, on the
  system-OpenSSL 3.0.13 build and on a scratch build against the
  repository's `deps-openssl` prefix (OpenSSL 3.5.9, static) — the X-Wing,
  ML-KEM and ML-DSA rows above. The external cross-checks ran on the
  OpenSSL 3.5.9 build only; the other two builds printed
  `SKIP … CRYPTO_REF_UNSUPPORTED` for them.
- **Raw probe of the body limit on `pqc/mldsa/verify`** (`curl`, no SDK,
  no bearer; the row above): 7299 / 7300 B → 401, 7301 / 8965 B → 413.
- **Residue:** every key the two binaries create is an `EHEMTEST` key,
  deleted by the test (the unknown-kid legs) or by the teardown cleanup;
  the imported keys likewise. No disruptive test ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-120, keymgmt/derive redesign)

The same module and harness, with `ehem_key_derive(ctx, const
ehem_key_derive_params *, kid_out)` (at most one peer — none = the HMAC
SHA2 parent —, `hkdf_salt`, the 2.0 status table) and a rewritten
`test_derive_live` that reproduces the device's HKDF-SHA512 locally
(crypto_ref `ref_hkdf` and the new `ref_sha1`): `EHEM_TEST_REPEAT=1 ./dev
test it --virtual` and `… --virtual --openssl`, one run at a time under
the lock, each also on the step's start commit (exported read-only):
start commit wolfSSL 11:41-11:49Z (479 s), this step wolfSSL 11:49-11:58Z
(540 s), start commit OpenSSL 11:58-12:05Z (437 s), this step OpenSSL
12:05-12:14Z (500 s).

- **Result: 17 pass, 4 fail on every one of the four runs**, the same four
  binaries failing at exactly the same lines on both backends and before /
  after (`test_update_import_live:165/178/207`,
  `test_wrap_live:129/153/246`, `test_logger_live:52`,
  `test_ecdh_live:124/161/195` — compared by grep of the four logs).
  `test_derive_live` passes with 8 functions instead of 4, now
  non-vacuously: root cause 9 closed (the three rows above).
- **Alone, under the lock:** `test_derive_live` on the wolfSSL build
  (11:33-11:35Z) and the OpenSSL build (11:36-11:38Z) — 8 / 8, fifteen
  `MATCHES` lines each (HMAC and KID checks); a failure-injection copy with
  the info label `…:v2:` (11:38-11:40Z) failed the five byte-exact
  functions and passed the three that do not depend on the KDF.
- **Residue:** a read-only list after the alone runs and after the four
  full runs held the module's two system records only — no `EHEMTEST`, no
  `EXTAID` record (`deleted` 1720, then 2102; N8). No disruptive binary
  ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-250, defrag check / start, wipe modes)

The same module and harness, with `ehem_system_defrag_check` (the typed
reclaim report), `ehem_system_defrag_start` (202 → started, the token
cache dropped; 200 → not started; 409 with the report → STATE) on the
internal empty-2xx request variant, and `ehem_system_wipeout(ctx, mode)`.

- **Alone, under the lock, 12:56Z:** `test_defrag_live` (read-only, the
  row above: 2141 deleted records, `reclaimable` true, a second call
  unchanged), then the disruptive `test_defrag_start_live` ONCE with
  `EHEM_ALLOW_DISRUPTIVE=1` — outcome **started**: 202, the module back
  from a new instance at the first probe, the reclaim done at boot
  (`deleted` 0), the `EHEMTEST` key with the same KID and label (the rows
  above).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc, wolfSSL 5.6.6,
  pace 150 ms, 13:16-13:25Z, 23 binaries — `test_defrag_live` added):
  **19 pass, 4 fail** — `test_defrag_live` green (`deleted` 1,
  `reclaimable` false at that point), and the four failing binaries fail
  at exactly the lines of the STEP-M14-120 runs
  (`test_update_import_live:165/178/207`, `test_wrap_live:129/153/246`,
  `test_logger_live:52`, `test_ecdh_live:124/161/195`): the shared
  request path's refactor (the empty-2xx variant) changed no outcome.
- **Read-only, after the suite (13:25Z):** `test_defrag_live` green again
  (`deleted` 127, the N8 row above); the attended script's two read-only
  phases (status / version / config; status over the https URL and over
  `http://`, where `https` reads true; `GET /api/auth/init` on the
  initialised module → 409, as OAS 863-864 — firmware 1.2.2 answered 406).
- **After the review fixes, alone, under the lock, 13:54Z** (the request
  core reports the route's own refusal status; the check on the variant):
  `test_defrag_live` green (`deleted` 233, `deleted_size` 136816,
  `reclaimable` true; `broken` / `broken_size` 0 asserted for the 1.3.1
  version the module reports), then `test_defrag_start_live` once more
  with `EHEM_ALLOW_DISRUPTIVE=1` — outcome **started** again: 202 with the
  report, the new instance at the first probe (~1 s, uptime 1), `deleted`
  233 → 0 (`used` 137340 → 524 B), the `EHEMTEST` key kept; a read-only
  check right after: `keys` 2, `deleted` 1, `reclaimable` false. The two
  disruptive runs are the only ones of the step. The suite again
  (`EHEM_TEST_REPEAT=1 ./dev test it --virtual`, 13:57-14:07Z): 19 pass,
  4 fail at the same lines as above, `test_defrag_live` green.
- **Wipes: not run** (attended-only, REQ-TEST-007; no user grant in this
  run, lead decision L14). The classic and factory wipe on the module stay
  open for an attended session or STEP-M14-310; no init.

## Run 2026-11-27 (STEP-M14-190, HTTP/1.1, one connection per request, wiped wire buffers)

The same module and harness, with `CURLOPT_HTTP_VERSION` pinned to 1.1,
the wiped request / response buffers and parsed trees of the secret-bearing
bindings (REQ-API-014) and the argument refusals that clear the last error
first: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc, wolfSSL 5.6.6,
pace 150 ms, one run at a time), 518 s (13:29-13:38Z).

- **Result: 18 pass, 4 fail** of 22. The four fail at exactly the lines of
  the STEP-M14-100 run (`test_update_import_live:165/178/207`,
  `test_wrap_live:129/153/246`, `test_logger_live:52`,
  `test_ecdh_live:124/161/195` — STEP-M14-110 / -070 / -180 / -170);
  `test_keymgmt_get_live`, `test_pqc_live` and `test_xwing_live` pass, as
  every binary green in the STEP-M14-100 and STEP-M14-220 runs. No binary
  that passed before fails now.
- **Wire logger** (an `LD_PRELOAD` shim over `curl_easy_setopt` /
  `curl_easy_perform` logging transport metadata only — no body, no host,
  no header value but `Connection`) over `test_system_live` and
  `test_keymgmt_live` alone, under the lock (13:25Z): 34 of 34 transfers set
  `CURLOPT_HTTP_VERSION` 1.1 and `CURLOPT_FORBID_REUSE` 1, report
  `CURLINFO_HTTP_VERSION` 1.1 and `CURLINFO_NUM_CONNECTS` 1, send an
  `HTTP/1.1` request line with no `Connection` header, offer only
  `http/1.1` by ALPN and close after the reply — consecutive requests on
  one context included. The same logger on a pre-change build (12:34Z,
  `test_system_live`): the SDK offered `h2,http/1.1`, the front end chose
  `http/1.1` (the row "HTTP version (ALPN) and connection lifetime").
- **Residue:** `test_keymgmt_live` alone right after the run (13:39Z)
  found `total=2` before its own nine keys — the module's two system
  records, no `EHEMTEST` key left — and removed its nine again. No
  disruptive test ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-110, keymgmt/update field by field)

The same module and harness, with `ehem_key_update(ctx, kid, label /* NULL
= keep */, ehem_key_descr_op, descr, descr_len)` (KEEP sends no descr, SET
its base64, REMOVE `""`; label NULL + KEEP refused locally; success read
from an empty 2xx of the route's own reply through the empty-2xx
variant).

- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc, wolfSSL 5.6.6,
  pace 150 ms, one run at a time under the lock): the step's start commit,
  exported read-only, 14:14-14:24Z — **19 pass, 4 fail**
  (`test_update_import_live:165/178/207`, `test_wrap_live:129/153/246`,
  `test_logger_live:52`, `test_ecdh_live:124/161/195`, the STEP-M14-250
  lines); this step's final tree, 14:44-14:54Z — **20 pass, 3 fail**:
  `test_update_import_live` green (five functions), `test_ext_pair_live`
  green with its pairing-record update leg, the three others failing at
  exactly the start commit's lines. Every binary green at the start commit
  is green.
- **Alone, under the lock:** `test_update_import_live` 5/5 (14:42-14:43Z)
  and `test_ext_pair_live` 1/1 (14:44Z) — the rows above; a probe with two
  `EHEMTEST` keys (14:40Z) — the list-position row above.
- **Residue:** a read-only list after the alone runs (14:44Z) and after the
  suite (14:55Z) held the module's two system records only — no
  `EHEMTEST`, no `EXTAID` record (`deleted` 447, then 575; N8). No
  disruptive binary ran; no wipe / init.
- **After the review fixes, alone, under the lock:** `test_update_import_live`
  5/5 (15:24-15:25Z) and `test_ext_pair_live` 1/1 (15:26Z) — the same
  outcomes as above (the label-only update kept the descr, `deleted` 844 →
  845, the position kept; the pairing record's rename OK, SET / REMOVE →
  409); a read-only list at 15:27Z held the two system records only
  (`deleted` 877). No new finding.

## Run 2026-11-27 (STEP-M14-195, empty-reply bindings read the route's own reply)

The same module and harness, with `ehem_key_delete`, `ehem_system_reboot`
/ `_shutdown` and the storage calls reading success from a 2xx of their
own route's reply (the empty-2xx variant), no longer from any
`EHEM_ERR_PROTOCOL` / 200 — which a token-less login 200 also produced.

- **Alone, under the lock** (gcc, wolfSSL 5.6.6, pace 150 ms):
  `test_keymgmt_mutate_live` 4/4 (15:43Z) — the delete of a created
  `EHEMTEST` key answered the empty 200 (OAS 4692-4693) and read
  `EHEM_OK`, the second delete 404 → `EHEM_ERR_NOT_FOUND`, a get of the
  deleted kid 404; `test_hmac_live` 5/5 (15:44Z), its keys removed through
  the shared cleanup helper.
- **Residue:** a read-only list at 15:45Z held the module's two system
  records only — no `EHEMTEST`, no `EXTAID` record (`deleted` 889).
- Reboot, shutdown and the storage calls were not sent (reboot and storage
  are `disruptive`, shutdown attended-only); their success rule is
  unit-proven. No disruptive binary ran; no wipe / init. No new finding.

## Run 2026-11-27 (STEP-M14-210, crypto/kdf and hmac/otp)

The same module and harness, with `ehem_kdf` (HKDF / SP800-108 into a
caller buffer) and `ehem_otp_generate` / `ehem_otp_verify` (HOTP / TOTP,
the window always sent), and two new live binaries that judge the device
against keys whose secrets the test knows (derived through `keymgmt/derive`
from a local X25519 agreement, STEP-M14-120).

- **Alone, under the lock:** `test_kdf_live` 4 / 4 on the gcc / wolfSSL
  5.6.6 build (14:54-14:55Z) and the OpenSSL 3.0.13 build (15:25-15:26Z) —
  fifteen `EQUALS` lines each, no `DIFFERS`; `test_otp_live` 3 / 3 on both
  (14:55-14:56Z, 15:26-15:27Z) — sixteen code / step matches each (the
  rows above).
- **Device clock (manual probe, 14:57Z):** a scratch program through the
  public API on a fresh `EHEMTEST` `SHA1` key: a TOTP generate without
  `time` → a 6-digit code with step = floor(local now / 30), its verify on
  the device clock (window 1) → match at that step; the key deleted (the
  row above).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc, wolfSSL,
  15:03-15:14Z) **and `… --virtual --openssl`** (15:14-15:24Z), 25
  binaries each: **21 pass, 4 fail** on both — `test_kdf_live` and
  `test_otp_live` green; the four failing binaries fail at exactly the
  lines of the STEP-M14-120 / -190 / -250 runs
  (`test_update_import_live:165/178/207`, `test_wrap_live:129/153/246`,
  `test_logger_live:52`, `test_ecdh_live:124/161/195` — STEP-M14-110 /
  -070 / -180 / -170). No binary that passed before fails now.
- **Large steps (fixer pass, 15:53Z and the re-runs below):** a scratch
  probe through the SDK on a derived `EHEMTEST` `SHA1` key — HOTP at
  counters 2^31 − 1 … 2^53 − 1 and TOTP at T = 2^31 − 1 / 2^31: the sim
  returns every step exactly and every code byte-exact (the row above); the
  firmware source at tag 1.3.1 would misprint steps above 2^31 − 1 (C-int
  cJSON print), so the SDK now refuses a reply step the request does not
  name. `test_otp_large_steps` keeps the check in the suite: green alone
  on the wolfSSL (16:03Z) and OpenSSL (16:05Z) builds and in a full
  wolfSSL leg (16:07-16:18Z, `test_kdf_live` / `test_otp_live` green; the
  four known failures plus one `test_ext_login_live` tamper-leg flake that
  passes alone — not a device change). Residue 16:22Z: no `EHEMTEST` key.
- **SDK finding, not a device one:** `ehem_json_add_int64` sends a value
  near 2^53 lossily (cJSON prints the double of 2^53 − 1 as
  `9.00719925474099e+15`); the OTP `time` / `counter` (0..2^53 − 1, OAS
  11841-11858) go out through a new exact integer builder instead (unit
  test only — no live run sends such a value).
- **Residue:** a read-only list after both legs (15:27Z): the module's two
  system records, no `EHEMTEST` key (`deleted` 877, N8). No disruptive
  test ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-140, ehem_device_init on 1.3.1)

**None: attended init deferred.** No live run: the device initialisation is
attended-only (REQ-TEST-007), and this run had no user grant to wipe and
re-initialise the virtual HEM (lead decision L14) — the attended proof is the
lead's (the attended wipe / init script after this step, with the user's
consent) or STEP-M14-310's. The 1.3.1 init behaviour the SDK now follows
(cfg.policy set once, cfg.cc_mode not sent, 409 for already initialised /
busy / FLS with one status probe naming the cause, 406 = a retryable flash
write failure, a commit 500 = possibly initialised, a 200 without `token` =
success, the silent string cuts at 63 / 63 / 55 / 127 bytes refused locally,
the `storage_mode` enum, `csr` base64 DER, `storage_disk0size` in sectors,
the post-init PPA disk format) comes from the OAS and the firmware source and
is unit-tested only (`tests/unit/test_init.c`). The only init fact already
observed on the module stays the STEP-M14-250 read-only probe (`GET
/api/auth/init` on the initialised module → 409, the run above). The
module's policy stays `[]` (the `system/config` row above): STEP-M14-170 and
STEP-M14-240 see an unchanged module until the attended re-initialisation
sets a policy — which must then be logged here.

→ The lead's attended run (the section "Run 2026-11-27 (lead, attended classic
wipe and re-initialisation)" below) initialised the module with all three
policy names.

## Run 2026-11-27 (STEP-M14-200, crypto/random and the any-token rule)

The same module and harness, with `ehem_random(ctx, buf, len)` reading
`GET /api/crypto/random/<n>` (at most 8192 B per request, exactly `n`
bytes or `EHEM_ERR_PROTOCOL`, `buf` zeroed on any failure) instead of the
AES128-CBC IV harvest, authenticated by the any-token rule (the newest
cached bearer, else one `keymgmt:search` login for a session, else no
header).

- **Alone, under the lock:** `test_random_live` 3 / 3 on the gcc /
  wolfSSL 5.6.6 build (16:31Z) and the OpenSSL 3.0.13 build (16:34Z) — 32,
  32, 8192 and 8193 bytes, the two 32-byte draws different, the key store's
  record count unchanged (2 / 2); 64 bytes on a `no_credential_retention`
  context whose only bearer is the `keymgmt:use:<kid>` of an `ehem_key_get`
  (a new acquisition there is `EHEM_ERR_AUTH_EXPIRED`); a never-logged-in
  context → 401 → `EHEM_ERR_AUTH_FAILED` "log in first" (the rows above).
- **Probe through the SDK's request path** (a scratch program, 16:32Z;
  statuses and lengths only): one `keymgmt:search` login served 32 and
  16384 bytes; `/8192` → 200, `/8193` → 400, the bare route → 32 B, `/1`
  → 1 B, `/007` → 7 B, `/0`, `/32x`, `/` → 400, `randomx` → 404; a
  well-formed invalid bearer → 401 (the rows above).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc, wolfSSL,
  16:35-16:46Z), 24 binaries: **21 pass, 3 fail** — `test_random_live` and
  the changed `test_cipher_live` green; the failing binaries fail at
  exactly the lines of the earlier runs (`test_wrap_live:129/153/246`,
  `test_logger_live:52`, `test_ecdh_live:124/161/195` — STEP-M14-070 /
  -180 / -170). No binary that passed before fails now.
- **Residue:** a read-only list at 16:46Z held the module's two system
  records only — no `EHEMTEST`, no `EXTAID` record (`deleted` 1189; N8).
- **After the review fixes** (a 1-byte draw added to `test_random_lengths`):
  `test_random_live` 3 / 3 again on both builds (17:10Z, 17:11Z) — 1, 32,
  32, 8192 and 8193 bytes, records 2 / 2; the other two cases as above.
  Since the module answers `/8193` with 400, the 8193-byte success also
  shows that no request asked for more than 8192 B; the exact split
  (8192 + 1) is unit-tested only.
- No disruptive binary ran; no wipe / init (lead decision L14) — the
  no-token success on an uninitialised module stays open (below). No other
  new finding.

## Run 2026-11-27 (lead, attended classic wipe and re-initialisation)

Attended by the lead under the user's grant for the M14 decomposition session
(D28; REQ-TEST-007 — no CTest wipes or initialises). Module `Encedo nGINE FW
v1.3.1-sim`, hwv `PPA rev 2.2`. Sequence and findings:

- **Classic wipe** (`ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC)`, 17:19:35Z)
  → 200 → `EHEM_OK`. The sim restarted faster than one 1-s status probe: no
  down gap was seen, the first answer already had uptime 1, `inited` false,
  **RTC unset**, no `format` member. A physical unit's reboot is expected to
  show a gap (STEP-M14-310).
- **`GET /api/auth/init` → 403 before the check-in** (RTC unset — the SDK's
  device-table "device RTC not set"), served after the check-in (the init's
  challenge leg). HTTPS answered before and after the re-initialisation (the
  sim's TLS is terminated off the module, so a PPA's "no HTTPS until
  re-initialisation" is not reproduced; `ehem_tls_recover` was not needed).
- **Uninitialised `crypto/random`:** a context that never logged in drew 32
  bytes twice (`EHEM_OK`, draws differ) — OAS: no token on an uninitialised
  device (REQ-OPS-010).
- **Re-initialisation** (`ehem_device_init`, 17:19:43Z, same passphrase, the
  saved personalisation, a new master mnemonic, `policy` all three names) →
  `EHEM_OK`; `reboot_required` false (the `storage_disk0size` read back from
  `system/config` round-trips unchanged — consistent with sectors on both
  sides), `instanceid` present, `genuine` present, `csr` absent (no
  `gen_csr`). `format` reached `done` ~4 s later (the busy-window row above:
  the 409s inside that window were not probed).
- **After:** passphrase login OK; `system/config` `policy` =
  `["raw_ecdh_enabled","pubkey_in_search","pubkey_in_list"]` (0x7); a second
  init → 409 at the challenge leg, "device already initialised"
  (`EHEM_ERR_STATE`).
- **Module state change for later runs:** the policy is no longer `[]` —
  STEP-M14-170 (raw ECDH without `ECDH_RAW` keys is now allowed) and
  STEP-M14-240 / the keymgmt pubkey criteria (pubkey in search and list) run
  against policy 0x7. The wipe emptied the key store (it held only the two
  system records and no EHEMTEST residue before the run).

## Run 2026-11-27 (STEP-M14-170, ECDH: the raw-secret rule, full-length Z, ehem_ecdh_hkdf)

The same module and harness — now with policy 0x7 (the lead's
re-initialisation above) — with `ehem_ecdh` refusing the `HKDF-*` algs and
adding the raw-secret hint to a raw request's 403, and the new
`ehem_ecdh_hkdf` (always `hkdf_args`, 1..8 items). `test_ecdh_live` creates
its raw-mode keys with mode `ECDH_RAW`, so its raw checks do not depend on
the policy.

- **Alone, under the lock:** `test_ecdh_live` 6 / 6 on the gcc / wolfSSL
  5.6.6 build (17:43Z) and the OpenSSL 3.0.13 build (18:15Z): raw Z 32 /
  48 / 66 / 56 B for P-256 / P-384 / P-521 / X448 `ECDH_RAW` pairs, equal
  both ways; X25519 raw Z and its SHA-256 equal to the local values; the
  P-384 `SHA2-384` equal to the local SHA-384 of the 48-byte Z (both
  references); the plain-`ECDH` key's raw Z with the policy set; the
  family mismatch, the all-zero peer and the unknown `ext_kid`; the HKDF
  outputs byte-exact against the local HKDF (both references) and
  symmetric on P-256 (the rows above).
- **Probe through the SDK's request path** (a scratch program, 17:45-17:46Z;
  statuses, lengths and equality only, five `EHEMTEST` keys created and
  deleted): the single HKDF fields, the `hkdf_args` refusals, the HKDF
  fields beside a non-HKDF alg, Ed25519 + ECDH, both peers, the peer and key
  400s, the unknown-kid / `ext_kid` 404s (the rows above). No deviation
  from the OAS.
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc, wolfSSL,
  17:50-18:02Z) **and `… --virtual --openssl`** (18:02-18:14Z), 26 binaries
  each: **24 pass, 2 fail** on both — `test_ecdh_live` green (its
  `:124/161/195` failures of the earlier runs are gone, and so is
  `test_update_import_live`'s since STEP-M14-110); the two failing binaries
  fail at exactly the known lines (`test_wrap_live:129/153/246`,
  `test_logger_live:52` — STEP-M14-070 / -180). No binary that passed
  before fails now.
- **Not observable on this module:** the raw-secret 403 and its place in
  the check order (the `raw_ecdh_enabled` policy is set and is set once at
  the init; no wipe in this run, L14) — the row above names STEP-M14-280 /
  -310; the HKDF path "without the policy" likewise. *Closed for the
  virtual HEM by STEP-M14-280 (its run section below):* on the local
  hem-playground module with policy `[]` the raw request on a plain `ECDH`
  key → 403 with the hint, the probed 400 / 404 cases before it, and the
  HKDF outputs on plain `ECDH` keys → 200, byte-exact (the raw-secret and
  HKDF rows above); the physical leg stays with STEP-M14-310.
- **Residue:** a read-only list (scratch program, 18:38Z — queued behind another step's suite on the lock, so it also covers that run) held the module's two system records and no `EHEMTEST` key (`deleted` 757, N8).
- No disruptive binary ran; no wipe / init.

## Run 2026-11-27 (STEP-M14-180, logger and storage 1.3.1)

The same module (`Encedo nGINE FW v1.3.1-sim`, after the lead's 17:19Z
wipe and re-initialisation), every run under the hem.lock with the
VIRTUAL_* credentials mapped; raw logs in the developer's scratch space.
The runs that prove the final tree (after the step's review fixes) come
first; the earlier ones follow as history.

- **Final tree, `test_logger_live` alone** — 2 / 2 on the gcc / wolfSSL
  5.6.6 build (19:04:09Z) and on the OpenSSL 3.0.13 build (19:04:17Z),
  the same observations as the runs below (total 4, the 575-byte oldest
  file of the `v1.3.2-sim` build with its v2 header, `current` → 409).
- **Final tree, `test_storage_live` once more** (`EHEM_ALLOW_DISRUPTIVE=1`,
  gcc / wolfSSL, 19:04:25-19:04:32Z) — 2 / 2, as below.
- **Final tree, `EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc /
  wolfSSL, 19:04:48-19:16:25Z): **23 pass, 3 fail** — `test_logger_live`,
  `test_ext_pair_live` and `test_sign_live` green; `test_wrap_live` and
  `test_ecdh_live` at the lines below (other steps'); `test_ext_login_live`
  `:331` — its tamper leg (one character of the authreply signature
  flipped) got a token instead of 401: the tamper-leg flake already
  recorded in the STEP-M14-210 run above. Alone twice right after
  (19:18-19:19Z) it passed, the tampered reply → 401 both times. Not
  counted as a device change.
- **Before the review fixes, `test_logger_live` alone** — 2 / 2 on the
  gcc / wolfSSL 5.6.6 build (18:02Z, before the full-listing check was
  added; 18:14:35Z — both on a library built before the step's last
  Ed25519 shim edit, rebuilt at 18:15:18Z) and on the
  OpenSSL 3.0.13 build (18:14:42Z): the `logger/key` triple verifies with
  `ehem_logger_key_verify` (label ‖ device nonce), a copy with one nonce
  bit flipped → `EHEM_ERR_VERIFY_FAILED`; `list/0/1` → offset 0, listed 1,
  total 4, oldest / newest / current present; the oldest file (575 B)
  starts `# Encedo nGINE FW v1.3.2-sim` and its second line is a v2
  header; `list/4/1` → an empty page; the full default-page listing holds
  the 4 ids, not `current`; the `current` file → 409 → `EHEM_ERR_STATE`
  (the rows above). Baseline N1 (`test_logger_live.c:52`) is closed.
- **Before the review fixes, `test_storage_live`, once**
  (`EHEM_ALLOW_DISRUPTIVE=1`, gcc / wolfSSL, 18:14:50-18:14:57Z; the
  storage code was final, only the unrelated Ed25519 shim object older) —
  2 / 2: unlock disk 0 read-only, status mid-unlock,
  lock; the `:rw` variant and its re-lock (the storage row above). No other
  disruptive binary ran in either pass.
- **Before the review fixes, `EHEM_TEST_REPEAT=1 ./dev test it
  --virtual`** (gcc / wolfSSL, 18:15:40-18:27:26Z — already the final
  Ed25519 shim), 26 binaries: **24 pass, 2 fail** — `test_logger_live`
  green; the failing binaries are other steps': `test_wrap_live:129/153/246`
  (STEP-M14-070, as in every earlier run) and `test_ecdh_live:171/207`
  (STEP-M14-170 — its lines moved from 124/161/195 since the module now
  carries policy 0x7, the lead's re-initialisation; raw ECDH in progress in
  that step). `test_sign_live` (it verifies Ed25519 device signatures with
  the shim the step touched) green.
- **Before the review fixes, `EHEM_TEST_REPEAT=1 ./dev test it --virtual --openssl`** (OpenSSL 3.0.13, 18:27:26-18:38:21Z): **24 pass, 2 fail** — the same two
  binaries at the same lines; `test_logger_live` and `test_sign_live` green.
  No binary that passed before fails now.
- No wipe / init (lead decision L14). The 128-id cap of a limit over 128 and
  the storage 403 / 409 refusals were not provoked (too few files; no FLS
  state or role-M token on demand) — unit-proven only.

## Run 2026-11-27 (STEP-M14-070, wrap / unwrap 1.3.1)

The same module (`Encedo nGINE FW v1.3.1-sim`, policy 0x7 since the lead's
17:19Z re-initialisation), every run under the hem.lock with the VIRTUAL_*
credentials mapped; raw logs in the developer's scratch space. The binding
takes `ehem_derive_args`, sends `hkdf_ctx` + `hkdf_salt` and caps unwrap
at `EHEM_UNWRAP_MSG_MAX` 2064; `test_wrap_live` was rewritten for 1.3.1.

- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc / wolfSSL 5.6.6,
  19:45:11-19:57:53Z, 762.6 s) and **`… --openssl`** (OpenSSL 3.0.13,
  19:57:53-20:09:43Z, 707.6 s): **26 pass, 0 fail on both backends** — the
  first fully green suite on 1.3.x. `test_wrap_live` passes for the first
  time on 1.3.x (root cause 2 closed for wrap, baseline N3 for wrap — the
  rows above); every binary green in the STEP-M14-180 runs is green;
  `test_ecdh_live` (STEP-M14-170) green too; the `test_ext_login_live`
  tamper-leg flake did not show.
- **`test_wrap_live` alone, the final file** (one probe added after the
  full runs: the 2064-byte unwrap) — gcc / wolfSSL 20:09:45-20:10:24Z and
  OpenSSL 20:10:24-20:11:00Z, 3 / 3 each: the stored-KEK round trips
  (AES256 with `alg` NULL 32 → 40 B; AES128 with `AES128` 16 → 24 B; 2048
  → 2056 B), the tamper 406, the exact-size 400s, the deleted-kid 404s,
  the alignment 400 / 406 split, the 2064-byte unwrap 406, and the mode-2
  KEK cross-check **5 of 5 BYTE-EXACT** per backend (AES128 × `hkdf_ctx`
  only / `hkdf_salt` only / both, AES192 and `alg` NULL with both; the
  HKDF-SHA256 `"encedo-kek"` and size-less-label controls differ) with no
  `CRYPTO_REF_UNSUPPORTED` skip — both Linux backends have HKDF-SHA512 and
  the AES key wrap (MSYS2's wolfSSL stays unverified; the test prints
  `REQ-OPS-009 SKIP` there). A read-only key listing after each run: no
  `EHEMTEST` key left (REQ-TEST-003).
- No disruptive test, no wipe / init (lead decision L14).

## Run 2026-11-27 (STEP-M14-280, a self-hosted hem-playground module on the dev host)

The experiment of ARCHITECTURE §11 M14 phase 6: hem-playground **f475f49**
(the hosted module's commit) cloned outside this repository and started with
Docker Compose on the dev host — `app` (`node:24-alpine` + OpenSSL 3.5, the
simulator), `redis:7.4-alpine`, `caddy:2.10-alpine` (TLS with its local CA,
published on 127.0.0.1:80/443 only). Untracked local files in the clone: a
`.env` (random `SESSION_SECRET` and `PG_DATA_KEY`; later a locally generated
attestation key pair, below), and a Caddyfile / compose override that adds
one loopback door, `https://localhost`, to the same module, because the
attended driver accepts only a loopback host name. The SDK at this step's
start commit (gcc, wolfSSL 5.6.6, pace 150 ms, `EHEM_TEST_REPEAT=1`); the
module reached as `https://test.localhost` with Caddy's root as
`EHEM_TEST_CACERT`. Init and wipe only through the attended driver
(`step-m14-250/attended_wipe.sh`, `ATTENDED_LOCAL=1`, policy `[]`) under the
user's grant of 2026-11-27 for this disposable local module — never the
hosted module, never the physical device. The hosted module was used only for
the same-commit comparison run (under the lock).

- **Arrival:** the module `test.localhost` (`SEED_HEM=test`) came **unseeded**
  — `inited` false, RTC unset, `GET /api/auth/init` 403 (OAS 903-905),
  `GET /api/auth/token` 409 (the firmware, by its source, answers 403
  first on a wiped device: the 403 / 409 row above), `crypto/random`
  without a token 200. `fwv`
  `Encedo nGINE FW v1.3.1-sim`, `hwv` `PPA rev 2.2`: the firmware gate passes.
- **Init (19:17Z, 10 s):** check-in (the SDK relays it to `api.encedo.com`;
  `status` OK, RTC set, ~1 s) → never-logged-in `ehem_random` 32 B twice
  (draws differ) → `ehem_device_init` with policy 0 (personalisation as the
  hosted module's non-identifying settings: storage mode 81, disk0 8388608
  sectors, `trusted_ts` / `trusted_backend` / `allow_keysearch` on) →
  `format` `done` ~4 s → login, `policy` `[]`, a second init 409
  (`EHEM_ERR_STATE`).
- **Suite 1 (19:17-19:26Z, 508.9 s): 26 binaries, 23 pass / 3 fail** —
  `test_config_live:173` (attestation without `crt` or CSR: the playground's
  attestation pair is not configured, the row above), `test_wrap_live:129/153/246`
  and `test_logger_live:52` (STEP-M14-070 / -180, the hosted module's lines).
  With a P-256 attestation key and a self-signed certificate in the `.env`
  (19:27Z; the `app` container recreated, the module kept in Redis — still
  initialised, RTC set, uptime running on) `test_config_live` 3 / 3
  (provisioned shape).
- **Policy-off branches (policy `[]`):** `test_ecdh_live` 6 / 6 with its
  403-with-hint leg run (19:26Z) and its HKDF legs on plain `ECDH` keys
  (200, byte-exact against the local HKDF — HKDF is not gated by the
  raw-secret policy); the ECDH check order and the `/pubkey` /
  `return_pubkey` gate (scratch probes, the rows above).
- **Wipe and re-init, automatable (the driver's `run`):** classic wipe →
  observe → check-in → init → verify **13.7 s** (19:30:06-19:30:19Z); factory
  wipe the same **14 s** (19:30:30-19:30:44Z) — after the factory wipe the
  status over `http://` read `https: false` until the re-init while HTTPS kept
  answering (the proxy); no restart gap seen (back after one 1-s probe), RTC
  unset after each wipe. No step needed a human, apart from the grant.
- **Suite 2 (19:44-19:53Z, 503.2 s): 24 pass / 2 fail** on the factory-wiped
  and re-initialised module (attestation pair set) — only `test_wrap_live`
  and `test_logger_live`, at the same lines.
- **Hosted, same commit (19:31-19:43Z, under the lock, 755.7 s): 24 pass /
  2 fail** — `test_wrap_live:129/153/246`, `test_logger_live:52`; every other
  binary passed on both modules. Per binary the local run took 0.43-0.79 of
  the hosted time (0.67 overall): the modules' own delays (the 500 ms sign-in
  throttle, the pace) dominate, not the network.
- **Disruptive (local module only, 19:53-19:54Z, 75 s): 4 / 4** —
  `test_storage_live`, `test_notify_register_live` (a broker registration at
  `api.encedo.com`, left dangling by design), `test_defrag_start_live` (202,
  the module back after ~1 s, deleted 147 → 0, the `EHEMTEST` key kept its
  KID), `test_keygen_matrix_live`. `./dev test it -d` runs the disruptive
  label only when the integration label is green (`set -e`); it was run with
  `EHEM_ALLOW_DISRUPTIVE=1 ctest -L disruptive`.
- **Clock after a power cycle:** a container restart is **not** one (the boot
  record lives in Redis: uptime runs on, the RTC stays set); the reboot
  endpoint, a wipe or a defrag start is. After `ehem_system_reboot` with
  `trusted_ts` on (19:55Z): RTC unset, the login challenge 403; a login with
  the automatic check-in recovery off → `EHEM_ERR_DEVICE` "device RTC not
  set", with it on → `EHEM_OK` (one check-in to `api.encedo.com`), RTC set.
  With `trusted_ts` off (the module re-initialised so — classic wipe,
  check-in, init, verify, 20:11Z — then rebooted): RTC unset, `tts` false,
  the challenge 200 — but with `exp` = the host's epoch time + 60, not the
  uptime + 60 of the OAS (the row above); a login with the recovery off →
  `EHEM_OK` and the RTC set from its `iat`, no check-in. So after the init a
  `trusted_ts`-off module needs `api.encedo.com` no more; the init itself
  always does (the RTC rule of `auth/init`).
- **Costs (dev host):** cold — app image build 5.8 s, pull of redis + caddy
  2.6 s, `up -d` 0.9 s, first answer 0.2 s later; warm start on fresh volumes
  1.0-1.1 s to the first answer (3 runs); `docker compose restart` 10.4 s
  (the Node server, PID 1, ignores SIGTERM: Docker's 10 s stop timeout).
  Images: app 256 MB (66 MB content), redis 58.5 MB (16.9 MB), caddy 83.2 MB
  (22.9 MB).
- **The hem.lock:** the attended driver serialises every phase on the shared
  lock, also for the local module: phases waited 7.2, 2.3 and 13.1 min
  behind another step's hosted suites.
- **Residue:** read-only lists — the local module at 20:12Z (after its last
  re-initialisation) held its two system records; the hosted module at
  20:12Z (under the lock, after this step's suite and probe and another
  step's runs) its two system records, no `EHEMTEST` key (`deleted` 1368,
  N8). The local module was stopped (`compose down`) at the end, the images
  kept.

## Run 2026-11-27 (STEP-M14-240, keymgmt extras: list / search public keys, the search filters, the create / derive record)

The same module (`Encedo nGINE FW v1.3.1-sim`, policy 0x7 since the lead's
17:19Z re-initialisation — `pubkey_in_list` and `pubkey_in_search` on),
every run under the hem.lock with the VIRTUAL_* credentials mapped; raw
logs in the developer's scratch space. The bindings add
`EHEM_KEY_LIST_PUBKEY` (`/list/{offset}/{limit or 15}/pubkey`, entry
`pubkey`), the search `type` / `mode` / `with_pubkey` filters and the
create / derive `record_out` + `return_pubkey`. The new
`test_keymgmt_list_pubkey_live` and the new `test_search_filters` of
`test_keymgmt_search_live` read the policy with `ehem_system_config`,
print it and assert the branch the module is in (here: policy on). The
new create / derive record functions of `test_keymgmt_mutate_live` and
`test_derive_live` do not depend on the policy (the create / derive
`return_pubkey` is not policy-gated, OAS 4822-4838, 5225-5239) and do
not read it.

- **Alone, under the lock, both backends** (wolfSSL 5.6.6 20:56-20:59Z,
  OpenSSL 3.0.13 20:59-21:02Z): `test_keymgmt_list_pubkey_live` 1 / 1,
  `test_keymgmt_search_live` 2 / 2, `test_keymgmt_mutate_live` 5 / 5,
  `test_derive_live` 9 / 9 — the four rows above. The module's two system
  records list as `ATT,PKEY,GENERIC_DER` and `CERT,GENERIC_DER`, neither
  with a public key on the `/pubkey` form.
- **After the review fix** (the single-page cut check of
  `test_keymgmt_list_pubkey_live` takes its offset from the `/pubkey`
  walk instead of assuming offset 0): the binary alone, 1 / 1 on wolfSSL
  (21:55Z) and OpenSSL (22:11Z), the page at offset 0 here (8 entries);
  a scratch variant with 12 `EHEMTEST` AES128 records created ahead of
  the test's keys (21:57Z) → `/list/6/15/pubkey`, 14 entries of 21 ending
  on the third ML-KEM key, while the old offset-0 page held 15 records
  and no PQC key. The device cuts the page wherever the third PQC public
  key falls, not only at the start of the storage.
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc / wolfSSL,
  21:05:43-21:19:53Z): **26 pass, 1 fail of 27** (the new
  `test_keymgmt_list_pubkey_live` is the 27th binary): `test_ext_login_live`
  failed in its tamper leg (`:331` — the authreply with its last signature
  character flipped answered 200 / `EHEM_OK` in 832 ms where a refusal is
  401); the known watch item, not this step's (it touches no ExtAuth code):
  the same binary alone right after, twice (21:33-21:35Z), passed with
  401 / `EHEM_ERR_AUTH_FAILED` in 1660-1674 ms. The cause is the
  padding-bit tamper of STEP-M14-285's row (the last character of the
  43-character HS256 tag carries 2 unused bits the device ignores);
  STEP-M14-285 fixed the test on `development` after this worktree was
  cut, so this run still had the old tamper.
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual --openssl`** (OpenSSL,
  21:19:53-21:33:35Z): **27 pass, 0 fail.** Every binary green in the
  STEP-M14-070 runs is green on this backend; on wolfSSL every one but the
  flake above.
- **Not observable here:** the policy-off legs of REQ-KEY-010 / -011 (the
  `/pubkey` segment and `return_pubkey` accepted and ignored) — this module
  has the policies on and no wipe / re-initialisation is allowed in this
  run (L14); the tests take the off branch by themselves on a module
  without the policy (the STEP-M14-280 playground module, policy `[]`, or
  the physical device at STEP-M14-310). The create / derive kid-only reply
  (the device's failed read-back) is not reproducible on demand — unit
  tests only.
- **Residue:** a read-only `/pubkey` walk after the runs (21:37Z, and
  again at 22:11Z after the review-fix runs) held the module's two system
  records only (`ATT,PKEY,GENERIC_DER`,
  `CERT,GENERIC_DER`, no public key listed) — no `EHEMTEST` and no `EXTAID`
  record; `deleted` 1845, then 2051 (N8).
- No disruptive test, no wipe / init (lead decision L14).

## Run 2026-11-27 (STEP-M14-260, attestation 1.3.1 and the logger-key challenge)

The same module (`Encedo nGINE FW v1.3.1-sim`, `hwv` `PPA rev 2.2`, policy
0x7 since the lead's 17:19Z re-initialisation), every run under the hem.lock
with the VIRTUAL_* credentials mapped; raw logs in the developer's scratch
space (host redacted). The bindings: `ehem_system_attestation` (`csr_b64`,
the 1.3.1 statuses), the new `ehem_system_attestation_nonce`,
`ehem_system_attest` and `ehem_logger_key_challenge`; the live tests
`test_config_live` (+ `test_attestation_nonce_live`), the new
`test_attest_live` (the 28th binary) and `test_logger_live`
(+ `test_logger_key_challenge_live`).

- **Alone, under the lock, both backends** — wolfSSL 5.6.6
  (22:56:48-22:58:11Z) and OpenSSL 3.0.13 (22:58:22-22:59:00Z):
  `test_config_live` 4 / 4, `test_attest_live` 2 / 2, `test_logger_live`
  3 / 3 — the five rows above. GET attestation: `{crt, genuine}`, the
  certificate parsed, `genuine` three segments with a 64-byte SIG; the
  nonce form for random 32 / 64-byte challenges bound as sent, the same
  SKID and `crt`. POST attestation: the device-only token's ES256 signature
  verifies with its `jwk`, the header `kid` = SHA-1 of the `jwk` point = the
  GET SKID, `exp` − `iat` 300, `assurance` `hard`, the `auth` block of the
  passphrase session; the `EHEMTEST` P-256 key's token carries the key block
  and a signature PoP that verifies over the canonical input; the unknown
  kid → 400 with the PoP, a key-less token without. The logger challenge:
  echoed, verified, the same key as the plain route.
- **The attestation certificate issuer, re-checked** (23:31Z, a scratch
  probe through the public API writing `crt_b64`, read with `openssl
  x509`): issuer `C=UK, O=Encedo Limited, CN=Encedo EPA Custody CA`, subject
  `C=UK, O=Encedo Ltd, CN=#<serial hex>` (the PPA form of OAS 2585), valid
  2026-11-08 .. 2029-11-07 — the PPA identity with an EPA-custody issuer of
  the STEP-M14-010 row, unchanged by the 17:19Z re-initialisation.
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc / wolfSSL,
  23:00:19-23:15:37Z): **28 / 28** (the new `test_attest_live` is the 28th
  binary); **`--openssl`** (OpenSSL 3.0.13, 23:15:37-23:29:44Z): **28 / 28**.
  No binary that passed before fails now.
- **Residue:** a read-only key list after the runs (23:31Z) held the
  module's two system records only — no `EHEMTEST` record.
- **Not observable here:** the POST without `kid` and without a token on
  an uninitialised module (no wipe / init in this run, lead decision L14;
  unit-proven: no Authorization header before a login —
  `test_attest_device_only`, `test_attest_any_token`). The GET forms have
  no tokenless SDK path to observe: they request `system:config` (D11), so
  without a session they return `EHEM_ERR_AUTH_EXPIRED` and send nothing,
  on an uninitialised device too (the device itself would answer them
  without a token). Further: the 409 states
  (busy, FLS, an EPA without its attestation key) and the `atecc_N` 500
  tags (no such state on demand — unit-proven); the ECDH / KEM / HPKE PoP
  methods (open probe below).
- No disruptive test, no wipe / init (L14).

## Run 2026-11-28 (lead, the policy-off branches on a fresh local module)

A fresh local hem-playground module (f475f49, loopback only; the user's grant
for local init / wipe in this session), initialised with policy `[]` (0x0) by
the in-job helper of the STEP-M14-280 replay; the development tree at 6ec6723.
The full `integration` label: **27 / 27** (22:14-22:24Z, 570 s). Verbose
alone (22:25Z), the branches the hosted module (policy 0x7) cannot take:

- `test_keymgmt_list_pubkey_live` — policy read 0x0: the `/pubkey` walk lists
  the same 9 records as the plain walk, every pubkey absent, the page of 15
  not cut (no PQC public key on it) — the `/pubkey` segment accepted and
  ignored without `pubkey_in_list` (the row above).
- `test_keymgmt_search_live` — policy 0x0: `with_pubkey` → the same 5 matches,
  no pubkey on any; four ML-DSA-44 matches on one page of 15.
- `test_ecdh_live` — policy 0x0: raw ECDH on a plain mode-`ECDH` key → 403 →
  `EHEM_ERR_SCOPE_DENIED` with the SDK's hint; `SHA2-256` and the
  `ehem_ecdh_hkdf` functions work without the policy.

## Run 2026-11-27 (STEP-M14-090, self-test 1.3.1 fields, check-in `cert_updated`, the recovery detail)

The same module (`Encedo nGINE FW v1.3.1-sim`, policy 0x7 since the lead's
17:19Z re-initialisation), every run under the hem.lock with the VIRTUAL_*
credentials mapped; raw logs in the developer's scratch space. The SDK
parses the 1.3.1 self-test members (`cc_mode`, `fls_raw`, `selftests`),
derives `cert_updated` from `newcrt` "OK" only, names the failed leg of an
explicit check-in, and words the expired-certificate recovery's detail by
the check-in's `newcrt` (no reboot).

- **Alone (gcc / wolfSSL 5.6.6):** `test_config_live` 3 / 3 (21:55:43-21:55:51Z)
  — self-test `fls_state` 0, `cc_mode` 0, `fls_raw` 0, `selftests` all
  `true`, `kat_busy` absent, `se_state` 0, about 4 s; `test_checkin_live`
  1 / 1 (21:57:04-21:57:06Z) — `status` OK, no `newcrt`, `cert_updated`
  false (consistent), `newuis` echoed, no `csn` in the challenge (the rows
  above).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc / wolfSSL,
  21:57:34-22:10:55Z, 801.3 s): **26 pass, 0 fail** — every binary green
  in the STEP-M14-070 runs is green, `test_ext_login_live` included (its
  tamper leg deterministic since STEP-M14-285). Same run: self-test
  `deleted` 1897, `fragmented` 0, `freeslots` 510; `defrag/check` `used`
  1007324 B, `deleted_size` 1006960 B (the `repo_stats` row above).
- **Concurrent self-tests** (the final build, 22:12:15-22:12:32Z): two
  `test_config_live` started together, both 3 / 3 — one self-test met the
  module's 409 (another on-demand run in progress), `EHEM_ERR_STATE`, and
  passed on its one retry after the paced pause (about 9 s for the retried
  call, the 2 s pace included).
- **OpenSSL 3.0.13 build, alone** (22:12:51-22:13:00Z): `test_checkin_live`
  1 / 1 and `test_config_live` 3 / 3, the same values.
- Not observable on the virtual HEM: a delivered certificate (`newcrt` OK /
  ERROR) and the expired-certificate recovery (the module's TLS is the
  front end's) — unit-proven, physical in STEP-M14-310. No disruptive
  test, no reboot, no wipe / init (lead decision L14).

## Run 2026-11-27 (STEP-M14-230, HPKE seal / open)

The same module (`Encedo nGINE FW v1.3.1-sim`, policy 0x7 since the lead's
17:19Z re-initialisation), every run under the hem.lock with the VIRTUAL_*
credentials mapped; raw logs in the developer's scratch space. The SDK binds
`hpke/seal` and `hpke/open` (`ehem_hpke_seal` / `ehem_hpke_open`), and the
test support gains a backend-free RFC 9180 reference, proven first on the
RFC 9180 Appendix A.1 / A.2 / A.3 / A.6 Base vectors and RFC 7748 §6.2
(`test_hpke_ref`, every build).

- **`test_hpke_live` alone, 8 / 8, on four builds:** gcc / wolfSSL 5.6.6
  (23:35:01-23:36:46Z), the deps-openssl OpenSSL 3.5.9 scratch build
  (23:37:08-23:39:02Z — the ML-KEM-512 / 768 / 1024 and X-Wing external
  checks run), the system OpenSSL 3.0.13 build (23:39:09-23:40:45Z) and the
  ASan build (23:40:57-23:42:47Z, no sanitizer report); the wolfSSL and
  OpenSSL 3.0.13 builds printed `SKIP … CRYPTO_REF_UNSUPPORTED` for the four
  PQC external checks (the rows above). A first run (23:29Z) failed at the
  ED25519 key-pair leg (403, not 400) — the check-order row above; the test
  now accepts either for the two key-pair legs and asserts 400 for an
  imported ED25519 key and an AES256 key.
- **A probe through the SDK** (a scratch program, 23:33Z): seal and open to
  `EHEMTEST` key pairs without the `HPKE` flag of ten types (the
  check-order row).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual`** (gcc / wolfSSL,
  23:43:00Z-00:00:47Z): **28 pass, 0 fail** — every binary green since
  STEP-M14-240 green, and the new `test_hpke_live` (150 s).
- **`EHEM_TEST_REPEAT=1 ./dev test it --virtual --openssl`** (system
  OpenSSL 3.0.13, 00:01:01-00:18:02Z): **28 pass, 0 fail** (`test_hpke_live`
  143 s).
- **Residue:** every key the binary creates or imports is an `EHEMTEST` key,
  deleted by the test (each test function cleans up after itself) or the
  teardown. No disruptive test ran; no reboot, no wipe / init (decision
  L14) — the uninitialised-module 409 of a `pubkey` seal is unit-proven
  only.

## Run 2026-11-29 (STEP-M14-290, the live CI job replayed on fresh local modules; the disposable class)

Local hem-playground modules only — f475f49 in Docker Compose on the dev
host (`127.0.0.1:443`, `https://test.localhost`, Caddy's local root as the
trust anchor, a fresh clone, `.env`, module and passphrase per policy); the
SDK tree of STEP-M14-290 (gcc, wolfSSL 5.6.6, libcurl 8.5.0, pace 150 ms, one
attempt per test). The job's own steps were executed from `ci.yml` by a
scratch replay; the hosted virtual HEM and the physical device were not
contacted. Images: `node:24-alpine@sha256:116b800c…` (the plain build log's
`FROM` line), `redis:7.4-alpine@sha256:7f7d30b7…`, `caddy:2.10-alpine@sha256:4c6e91c6…`;
the app image's `openssl` package `3.5.9-r1`.

- **The fresh module** (both policies): `fwv` `Encedo nGINE FW v1.3.1-sim`,
  `inited` false, RTC unset; the init helper's check-in (`api.encedo.com`)
  ~1 s, `ehem_device_init` ~1 s, `format` `done` ~4 s, the policy read back
  — 0x0 as `[]`, 0x7 as the three names.
- **Final replay 10:06:40-10:33:03Z, both legs green:** policy 0x0 —
  `integration` 29 / 29 (671 s), `disruptive` 4 / 4 (77 s), `disposable`
  2 / 2 (25 s), the leg 794 s; policy 0x7 — 29 / 29 (667 s), 4 / 4 (75 s),
  2 / 2 (25 s), 789 s. (A first replay of the same job, 09:37-10:03Z, and an
  ASan run of the init helper and the `disposable` label on a third fresh
  module, 10:04Z, policy 0x7: the same results.) On policy 0x0 the
  policy-off branches ran in the suite — `test_keymgmt_list_pubkey_live`,
  `test_keymgmt_search_live`, `test_ecdh_live` (the 2026-11-28 section
  above).
- **Re-run after the review fixes 11:05:26-11:31:56Z** (two fresh modules,
  the same images and `openssl` package): both legs green again — policy
  0x0 29 / 29, 4 / 4, 2 / 2 in 798 s, policy 0x7 the same in 793 s, no test
  skipped; the same module behaviour as below (nothing new about the
  virtual HEM vs the OAS).
- **Wipe → uninitialised** (each `disposable` test, classic and factory,
  both policies): `ehem_system_wipeout` → 200 → `EHEM_OK`; the next status
  probe (1 s later) already reported `inited` false with the RTC unset — no
  down gap seen, as on 2026-11-27.
- **The uninitialised module**, contexts that never logged in:
  `ehem_random(32)` twice → `EHEM_OK`, the draws differ (no token needed,
  as the OAS); the `pubkey` HPKE seal → 409 (the row above, as the OAS);
  `ehem_device_init` before the check-in → the challenge 403 →
  `EHEM_ERR_DEVICE` "device RTC not set - run a check-in first" (OAS
  903-905); the check-in → OK; the re-init with the saved personalisation
  and policy → `EHEM_OK`, format done ~4-5 s; the policy, user and host name
  read back unchanged; a second init → challenge 409 →
  `EHEM_ERR_STATE` "device already initialised".
- **Factory wipe, status over `http://`:** `https` false and `inited` false
  after the wipe, `https` true right after the re-initialisation (the row
  above).
- **Residue:** each module removed with `docker compose down -v` at the end
  of its leg (no container or volume of the replay's project left); the
  broker registrations of `test_notify_register_live` (one per leg) stay
  dangling at `api.encedo.com` by design.

## Run 2026-12-13 (STEP-M14-320, the live CI job replayed at the 2.0.0 pin)

The virtual HEM of the 2.0.0 release: hem-playground **c740331**
(`c740331faca2835cb5ce883f5ea39add7b1c1330`, its `main` of 2026-12-13,
`v1.0.1-22-gc740331`; the user's decision of 2026-12-13), fixed in ci.yml's
`live` job (REQ-BUILD-012 rev 7; docs/RELEASING.md, "The virtual HEM pin").
Against f475f49 the simulator (`server/` but `server/web/pg.css`) is
unchanged; the Manager and its SDK, the Dockerfile and `deploy/deploy.sh` (an
optional `MANAGER_COMMIT` build argument), `server/web/pg.css`, the README,
the unused top-level `sdk` submodule and the playground's own tests moved. The hosted
module ran the same commit that day (its pages: `v1.0.1 (c740331)`).

- **The firmware string:** `Encedo nGINE FW v1.3.1-sim`, as at f475f49 —
  on the fresh local modules and on the hosted module.
- **The replay** (10:25-10:34Z, the job's own steps on the dev host, one
  fresh module per policy, the SDK at 5c2a84d, unpaced, KDF count 1000):
  policy 0x0 and 0x7 each `integration` 30/30 (222 s), `disruptive` 4/4,
  `disposable` 2/2, none skipped, no passphrase in the logs. Images:
  `node:24-alpine@sha256:0b019592…`, `redis:7.4-alpine@sha256:7f7d30b7…`,
  `caddy:2.10-alpine@sha256:4c6e91c6…`; the app image's `openssl`
  `3.5.10-r0`.
- **Nothing new** about the virtual HEM vs the OAS: no row above changes.
  The `v2.0.0` tag run's job summary is the release's record of the
  floating images.

## Open probes

Behaviour the 1.3.1 contract states but no run has checked on the virtual
HEM yet — each is probed by the step that binds it, and its result becomes a
row above. **State at the RC gate (STEP-M14-300, 2026-12-02, for
`v2.0.0-rc1`):** every row above has its virtual-HEM column filled; what is
still open is listed at the end of this section.

- ~~**Plain HTTP and 418**, the **7300 B JSON body limit → 413**~~ —
  probed 2026-11-27 (STEP-M14-030): plain HTTP is served and both rules
  hold as the OAS says (the rows above).
- ~~**HTTP/2 via ALPN at the front end**~~ — the firmware answers HTTP/1.x
  only (OAS 50); a TLS front end may offer `h2`. Probed 2026-11-27
  (STEP-M14-190; a first look with `openssl s_client` the same day): offered
  `h2,http/1.1`, the front end accepts `http/1.1`; the pinned SDK offers
  `http/1.1` only and opens one connection per request (REQ-NET-002; the
  row above).
- ~~**The defrag routes** — `GET /api/system/defrag/check` and `/start`
  (OAS 3946-4060) on the module, with the deleted-record growth of N8~~ —
  probed 2026-11-27 (STEP-M14-250): both routes are served as the OAS
  says, the 202 restarted the module and the reclaim ran at boot (the rows
  above).
- ~~**The wipe modes on the module**~~ (attended-only on hosted modules,
  REQ-TEST-007) — the classic wipe on the hosted module by the lead's
  attended run (2026-11-27, 17:19Z), classic and factory on the local
  module of STEP-M14-280 (19:30Z), and both in every run of the
  `disposable` tests on fresh local modules since 2026-11-29 (STEP-M14-290;
  the sections above, the factory-wipe status row). The physical device's
  wipe was not run (the user skipped the remaining physical tests on
  2026-12-13, STEP-M14-310).
- ~~**`GET /api/crypto/random` without a token on an UNINITIALISED
  module**~~ (OAS 252-257, 6886-6888) — 200 with the bytes and no
  `Authorization` header on the wire (REQ-OPS-010). Seen on the virtual HEM
  by the lead's attended run (17:19Z) and on the local hem-playground
  module of STEP-M14-280 on arrival and after its classic and factory
  wipes (19:17Z, 19:30Z; the driver's `uninit-random`: 32 B twice, the
  draws differ — not run after its 19:57Z wipe); automated since
  2026-11-29: the `disposable` tests run it after every wipe of a local
  module (STEP-M14-290, the section above). The wire-level "no
  `Authorization` header" stays unit-proven; the physical device's run
  was not made (it sits between the SDK wipe and `ehem_device_init`, which
  the user skipped on 2026-12-13, STEP-M14-310).
- **The ECDH-MAC, KEM-MAC and HPKE proofs of possession of
  `POST /api/system/config/attestation`** (OAS 2734-2775) — `ehem_system_attest`
  passes `verifier_eph_pub` / `ciphertext` / `enc` through (unit-tested bodies
  only); checking a `pop.mac` / `pop.export` needs verifier-side ECDH, ML-KEM
  encapsulation and HPKE `SetupBaseS` with the export-only AEAD — not in the
  test support yet (verification helpers: BACKLOG item 13). STEP-M14-260 proved
  the signature PoP only.
- **Device states no run has put a module in** (the SDK's mapping of each
  is unit-proven through the device table, REQ-API-013; each needs a live
  run on a module in that state, so the virtual-HEM cells of these rows
  say so: "not provoked", "not probed", "not provokable"): the 409s inside the post-init busy window (the row
  "busy window after `auth/init`"); the 403 / 409 of `ext/request` and
  `ext/token` and the busy 409 (the row "403 / 409 of the auth
  endpoints"); the device-clock TOTP 409 (`hmac/otp` without `time` on
  a module whose clock is not set); the storage 403 / 409 refusals (an FLS
  state, a role-M token); the defrag `start` 200 (nothing to reclaim), its
  409 with a report (a CRC-failed record) and a repeated 202 while a
  reclaim is pending; the self-test 403 of another scope (the public
  binding always asks for `system:config`).
