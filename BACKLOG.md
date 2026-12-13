# Backlog

Unscheduled work. Nothing in this file has a milestone, a requirement or a
step, and the SDK does not promise any of it. An item leaves this file only
by user decision into a numbered milestone of [ARCHITECTURE.md](ARCHITECTURE.md)
§11, after which it is decomposed per
[REQUIREMENTS-MANAGEMENT.md](REQUIREMENTS-MANAGEMENT.md) §5.3.

Created 2026-10-07 from the former M10/M11 scope (user decision 2026-10-07:
M10 keeps device initialisation only; M11 retired). The dated decisions
inside each item are carried over unchanged.

## Items

### 1. `system/upgrade` family

Firmware 1.3.1 has **11 paths** here (OAS 3082-3857; the OAS lines are of
`requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml`): the firmware
upload / check / install triad (`POST upload_fw`, `GET check_fw`,
`GET install_fw`, PPA), the UI triad (`POST upload_ui`, `GET check_ui`,
`GET install_ui`, PPA), `GET usbmode` (all builds), and four DIAG-build-only
routes — the bootloader upload (`POST upload_bootldr`, `GET install_bl`,
PPA) and `GET erase_cut/{us}`, `GET res_stat` — which fall under item 4's
constraint. The bare `GET /api/system/upgrade` found auth-gated on fw
v1.2.2 at the M9 firmware scan is the prefix route `/api/system/upgrade*`
(OAS 66): its handler parses what follows. Changed in 1.3.x: 409 while an
install, a check or (PPA) the post-init disk format runs; the uploads take
`system:config` as well as `system:upgrade`; strict upload names
(`firmware.bin` / `firmware.hex` under 3 MiB, `webroot.tar`) answered 400 /
413 instead of no reply (OAS 108-110, 431-433, 507-511). Deferred since M7;
the dispositions are in `docs/COVERAGE.md` (the system table, against the
OAS since 2.0.0). Everything here is disruptive on the device side
(ARCHITECTURE.md §9 test policy applies).

### 2. `hem-tool fw-upgrade`

CLI orchestrator over item 1 (user decision 2026-07-17). A hem-tool item:
since the split (M13, 2026-10-27) it belongs to
[encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool) and would
follow item 1 there.

### 3. `POST /api/system/config/provisioning`

Factory ATECC certificate write (OAS 2968-3080; PPA only, EPA 404 — its
equivalent is the bootstrap `att.crt` of `POST /api/system/config`):
one-shot per ATECC608, only on a device that is not initialised and holds
no certificate yet, no token. Re-dispositioned from "deliberately unbound" on
2026-08-07 (user decision: every unimplemented firmware feature gets a
milestone — it was last in line in M11). REQ-SYS-011 keeps the
factory-context caveats.

### 4. `diag/*` family

**17 DIAG-build-only paths** in firmware 1.3.1 (OAS 8342-8948; the 1.2.2
doc listed nine) — liveness, TRNG draw and test, base64 test, fault
injection (`hang`, `fault`, `break_kat` / `_temp` / `_trng` / `_tls`,
`disable_selftest`, `policy_corrupt`), configuration and key-storage
corruption aids (`wipe_config`, `corrupt_repo`, `tear_delete`,
`chain_break`, `cfg_tear`) and `memdump`; unauthenticated and destructive;
release firmware builds answer 404. The four DIAG-only `system/upgrade`
routes of item 1 belong with them. **Reserved design constraint (user note
2026-08-07):** diag support must NOT enter the production SDK. Candidate
shapes: (a) hem-tool-only implementation (the tool talks to `diag/*`
directly, no library surface), or (b) a separate diagnostic SDK/library
beside the production one. The production `libencedo-hem` stays diag-free
either way.

### 5. Friendly message when `libwolfssl.dll` is missing (Windows)

**Moved to M12** (user decision 2026-10-12, ARCHITECTURE.md §11 M12
part A); kept here, with its number, for provenance.

Added by user decision 2026-10-10, from the first Windows test of the
release binary. hem-tool links wolfSSL dynamically (REQ-BUILD-005), and
today Windows refuses to start `hem-tool.exe` without `libwolfssl.dll`
before any of its code runs — depending on the console a system dialog or
no message at all, exit code -1073741515 (`0xC0000135`,
STATUS_DLL_NOT_FOUND); the release README.txt documents it. A friendly
message would need the DLL to be loaded on demand instead of at startup
(e.g. a delay-load import), so hem-tool itself could report what is
missing and where to put it.

### 6. `init-wizard` explains the fields it asks for

**Moved to encedo-hem-tool** with hem-tool (M13, user decision 2026-10-27);
kept here, with its number, for provenance. User note 2026-10-19 (from the
1.2.0-rc1 test): the wizard should explain some of the fields — what
`origin` or `dnsd` is, why it is needed and how it affects the HEM.

### 7. `init-wizard` readability

**Moved to encedo-hem-tool** (M13); kept for provenance. User note
2026-10-19: the wizard should be more readable — colours, maybe a simple
GUI.

### 8. Backup words: scrollback and a file

**Moved to encedo-hem-tool** (M13); kept for provenance. User note
2026-10-19: the backup words stay visible in the terminal history
(scrolling up); there should be an option to save them to a file.

### 9. A safer way to pass the passphrase

**Moved to encedo-hem-tool** (M13); kept for provenance. User note
2026-10-19: the passphrase lands in the console history; consider sessions
— a `hem-tool login` that takes the passphrase safely from the user —
though how to store it is open. `--passphrase` is deprecated since 1.2.0
(REQ-TOOL-020 rev 2, now encedo-hem-tool's). The SDK side has nothing to
add: `ehem_login()` takes the passphrase from the caller and never from
the environment.

### 10. [Important] Split hem-tool from the SDK

**Done — M13 (SDK 1.2.1) and encedo-hem-tool T1 (`c-v1.3.0`, released
2026-10-28).** User note 2026-10-19; user decisions 2026-10-27 (ARCHITECTURE.md
§11 M13; the split plan is recorded in encedo-hem-tool's ARCHITECTURE §1
and §7): hem-tool is a separate deliverable with its own repository and
version, built on the SDK's published static package; the SDK releases the
libraries only from 1.2.1 on. Kept here, with its number, for provenance.

### 11. `hem-tool random` is slow

**Moved to encedo-hem-tool** (M13); kept for provenance. User note
2026-10-19: `hem-tool random` takes a long time — investigate; update the
help text or the algorithm; perhaps keep its key instead of removing it
every time. (The SDK's 1.x `ehem_random` harvested random bytes through AES
encrypt IVs — REQ-OPS-002 — and was what the command drove. **2.0.0
replaces the harvest:** `ehem_random(ctx, buf, len)` reads
`GET /api/crypto/random/<n>`, up to 8192 bytes per request, with no key —
REQ-OPS-010, superseding REQ-OPS-002 — so the tool's command can drop its
key handling at its 2.x pin bump.)

### 12. hem-tool on Windows: device strings in the console's OEM code page

**Moved to encedo-hem-tool** (M13); kept for provenance. Found 2026-10-20
while fixing the `ext pair` QR display (STEP-M12-137): hem-tool writes
UTF-8 to stdout, and a Windows console decodes it in its OEM code page — a
non-ASCII key label, user name or hostname from the device shows as
mojibake there, and what the wizard reads from the console comes back in
that code page. The QR fix bypassed the code page for the QR rows only.

### 13. Firmware 1.3.1 features kept out of 2.0.0

User decision 2026-11-26 (M14 decomposition): 2.0.0 binds firmware 1.3.1
with every feature of the bound endpoints except these, which wait here.
OAS lines are of `requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml`.
Re-checked against the 2.0.0 surface at STEP-M14-270 (2026-11-28): none of
these shipped — no public symbol, `ehem_options` field or helper covers
them; the SDK sends no `X-Request-ID` and no `Connection: keep-alive`.

- **Anonymous key search** — `POST /api/keymgmt/search` without a token
  (`^pattern` of at least 6 bytes, device option `allow_keysearch`); the SDK
  always authenticates (REQ-KEY-002).
- **`X-Request-ID`** — an optional request id the device echoes (OAS 111,
  331); a per-context counter for log correlation would be the shape.
- **Keep-alive opt-in** — 1.3.1 keeps a connection open only when the
  request carries `Connection: keep-alive` (OAS 298-319); 2.0.0 keeps one
  connection per request (REQ-NET-002). Measured on the physical 1.3.1
  device (STEP-M14-310, 2026-12-12, a PPA rev 2.2 with the release image,
  from the development host): a new TCP + TLS 1.3 connection costs 66-89
  ms (median 78 ms of 10), the request itself ~3 ms on a new connection
  (median of 10) and 2-3 ms on a kept one; a kept connection is reused up to 1.9 s idle and closed by
  the device from 2.1 s — so keep-alive would save ~75 ms per request that
  follows within 2 s (a 150 ms pace included), nothing after a longer
  pause. Pacing on the same unit: the integration suite
  took 554 s / 574 s unpaced against 830 s at 150 ms on wolfSSL
  (2026-12-12; 2026-12-11: 483 s unpaced on static OpenSSL 3.5, 814 s /
  742 s paced on wolfSSL / OpenSSL 3.0), all green
  (docs/FW-1.3.1-DIFFERENCES.md, row "HTTP version (ALPN) and connection
  lifetime"). Not measured: concurrency across the three HTTPS workers.
- **A token-lifetime option** — the SDK requests one hour; the firmware
  caps at 12 h (OAS 231). An append-only `ehem_options` field if a consumer
  (disk unlock, VPN sessions) needs longer bearers.
- **Attestation verification helpers** — checking the `POST
  /api/system/config/attestation` JWT (ES256 against the device
  certificate, the SKID, the proof-of-possession for signature / ECDH /
  KEM / HPKE keys). 2.0.0 returns the token verbatim (REQ-SYS-019).
- **An offline audit-log v2 verifier** — header certification, per-line
  signatures, sequence continuity (OAS 8239-8268). 2.0.0 documents the
  format and returns the file verbatim (REQ-SYS-009).
- **Passphrase change** — `POST /api/system/config` `userkey` with a user
  token needs a proof of the current password since 1.3.1 (OAS 490-496);
  see also the `userkey*` candidate below.
- **Host-side helpers** — computing an ML-DSA `mu` (SHAKE256) and
  assembling the 1216-byte X-Wing public key from two `ehem_key_get` calls.

## Candidates (no decision taken)

- General config/administration writes other than `wipeout` and `tls` —
  `user`, `email`, `origin`, the option booleans, `storage_*`, `gen_csr` —
  deliberately unbound since 1.0 (REQ-SYS-004; `docs/COVERAGE.md`, the
  `POST /api/system/config` note): no HEM-SDK-1..9 consumer needs them.
  Listed here only so the "candidate if ever wanted" notes have a target.
  (`wipeout` itself became M10 scope by user decision 2026-10-07; the 1.3.1
  factory mode is bound in 2.0.0, REQ-SYS-022.) The `userkey*` write — the
  passphrase change — is item 13 since firmware 1.3.1 asks a user token for
  a proof of the current password: `userkey_hmac` keyed with X25519(new,
  `spk`) followed by X25519(current, `spk`) over the config `nonce` (OAS
  490-496). The device policy is not a candidate: firmware 1.3.x sets it
  once at `auth/init` (`ehem_init_params.policy`, REQ-AUTH-011).
- macOS builds (arm64 / x86_64) — kept out of M12 (user decision
  2026-10-12): no consumer needs them yet.
- An MSVC-ABI Windows library package — kept out of M12 (user decision
  2026-10-12); ARCHITECTURE.md §1 adds MSVC when a consumer needs
  MSVC-ABI artifacts.
- `ehem_error.tls_expired` on CLOUD requests — found in the STEP-M14-090
  review (2026-11-27, pre-existing since 1.x). The flag means "the DEVICE's
  certificate is expired; ehem_tls_recover / the automatic recovery can
  help". The shared request path (src/proto_common.c, the `if (rc !=
  EHEM_OK)` block after the transport call) sets it for an expired
  certificate on ANY connection, so a cloud request through
  `ehem_proto_request_raw` with `EHEM_TLS_REQ_VERIFY` (e.g. inside
  `ehem_tls_recover`) can report `tls_expired` 1 for api.encedo.com's
  certificate. STEP-M14-090 fixed the one public path the review hit
  (`ehem_system_checkin` leg 2 now stores 0). A general fix sets the flag
  only for the device's origin.
- `./dev playground up|down` — a local hem-playground module per developer
  or agent worktree (an extension of REQ-BUILD-004's `./dev`): Docker
  Compose with its own project name and `.env`, the module initialised
  through the REQ-TEST-010 guard, `EHEM_TEST_URL` / `EHEM_TEST_CACERT`
  written for that worktree only. It would end the `hem.lock` contention
  between parallel steps on the shared hosted module (phases of
  STEP-M14-280 waited up to 13 min behind another step's suites). Left out
  of STEP-M14-290 by the §6.2 report the user approved on 2026-11-29; the
  live CI job (REQ-BUILD-012) does the same thing inside a job.
- The reboot-each hook gets the uptime fallback — from STEP-M14-300
  (2026-12-03). `ehem_test_reboot_if_requested()` (REQ-TEST-005,
  tests/support/integration_env.h) declares the device back only after a
  status probe has FAILED; the virtual HEM swaps in the new boot inside
  the reboot request and never shows that gap, so `./dev test it
  --reboot-each` there aborts every binary after the 180 s bound
  (KNOWN-ISSUES, "`--reboot-each` aborts every binary on the virtual
  HEM"). The fix: read the uptime before the reboot and also accept a
  status answer with a lower uptime as the new instance — the wait of
  `tests/disruptive/test_reboot_live.c` and `test_defrag_start_live.c`
  (test_reboot_live also waits, before the reboot, until the module's
  uptime is at least 10 s, so the fallback has room). A change to the
  shared harness: encedo-hem-tool's live suites include integration_env.h
  from their SDK submodule, so it is checked against the tool at its pin
  bump.
- A pool of hosted virtual HEM modules — for CI or shared use. Not needed
  since the user's decision of 2026-11-29 (each live CI job starts its own
  module, REQ-BUILD-012; the hosted module stays the developers' target).
  If it is ever wanted (for example when the self-hosted job hits Docker
  Hub or `api.encedo.com` limits): run-namespaced `EHEMTEST` labels, a CTest
  `RESOURCE_LOCK` per module, an `exclusive` label for rebooting tests, a
  manifest of modules with their init profiles, a slot per run, and a wipe
  by API (not available on the hosted modules in 2026-11) — ARCHITECTURE.md
  §11 M14 phase 6.
- Test hooks out of the shipped static library; cJSON's global error record
  gone — from STEP-M14-300 (2026-12-03). The user's decision on
  REQ-API-002 that day named the hooks and cJSON's write-only error record
  as sanctioned exceptions and kept the code unchanged for 2.0.0; this
  item is the follow-up. (1) Build the test hooks
  `ehem_auth_test_set_clock`, `ehem_auth_test_set_kdf_iters`
  (src/proto_auth.c), `ehem_crypto_test_force_mismatch`
  (src/crypto_shim_common.c) and `ehem_ext_test_set_poll_interval`
  (src/proto_ext.c), with the file-scope values they set and the
  test-only reader `ehem_auth_test_acquisitions`, only into a
  test-support variant of the static library (a separate target with a
  definition that compiles them in, linked by tests/unit, the live
  harness in tests/support, tests/disposable and tests/consumer), so the
  shipped static package carries none. Today the shared library hides
  them, but in libencedo-hem.a they are global (hidden-visibility)
  symbols that any program linking the package can call. (2) Patch the
  vendored cJSON 1.7.18 so `cJSON_ParseWithLengthOpts` no longer writes
  its file-scope `global_error` (src/vendor/cjson/cJSON.c:1110-1111,
  :1177). The SDK never calls `cJSON_GetErrorPtr`, and two contexts that
  parse on two threads at once race on the record today. Record the patch,
  its rationale and the new SHA-256 in src/vendor/cjson/VENDORED.md
  ("Local modifications"; REQ-BUILD-003's evidence cites those hashes and
  "no local modifications"). After both, REQ-API-002's exceptions shrink
  to the global-init guard and cJSON's allocator hooks and version buffer,
  which only cJSON functions the SDK never calls write (the same patch
  can remove them too). (3) The same static-package concern applies to cJSON's
  own functions (`cJSON_Parse*`, `cJSON_InitHooks`, `cJSON_Version`, …):
  hidden-visibility globals in libencedo-hem.a, so a static consumer that
  links its own cJSON can hit duplicate-symbol clashes; prefix or localise
  them in the same change (REQ-API-006 / REQ-BUILD-003).

## Provenance

Items 1–2 were M10 scope (user decisions 2026-08-06/07), items 3–4 were M11
scope (user decision 2026-08-07). Moved here by user decision 2026-10-07;
M11 retired the same day (its number is not reused). Firmware-pending
surface — documented or shipped dormant but missing from the running
firmware — is NOT backlog: it stays in milestone MFW (ARCHITECTURE.md §11).
