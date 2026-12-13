# Known issues

Three parts: what a user of **SDK 2.0.0** should know, what holds for
**firmware 1.3.x** — the firmware SDK 2.0.0 supports — and the **history**
of firmware 1.2.2 and SDK ≤ 1.2.1, each entry with its outcome on 1.3.1.
Swept for 2.0.0 by STEP-M14-270 (2026-11-28): every 1.2.2 entry re-checked
against the OpenAPI file of firmware 1.3.1
(`requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml`, cited
`OAS <line>`) and the firmware source at tag `1.3.1`; every current entry
re-checked against the final code for `v2.0.0-rc1` at the RC gate
(STEP-M14-300, 2026-12-02), against the physical units at STEP-M14-310
(2026-12-05 … 13) and for `v2.0.0` at the release gate (STEP-M14-320,
2026-12-13; `src/` unchanged since `v2.0.0-rc1`).

Where the virtual HEM the 2.0.0 development ran on, the OpenAPI file and
the physical device disagree, the finding is a row of
[docs/FW-1.3.1-DIFFERENCES.md](docs/FW-1.3.1-DIFFERENCES.md) with the SDK's
disposition — that log, not this file, is the record of those differences;
its "Open probes" list what no run could provoke yet.

## SDK 2.0.0

### OPEN — 2.0.0: the attended paths were not run on a physical 1.3.x device

**Status:** open (STEP-M14-310 closed on 2026-12-13 without them: the
remaining physical tests were skipped). **Affected:** the calls below,
used with a physical firmware 1.3.x device.

**What the physical runs covered (STEP-M14-310):** `v2.0.0-rc1` — the
code of 2.0.0 — ran the integration suite on two physical PPAs, rev 2.2:
on the 1.3.1 DIAG image (2026-12-05) and on the 1.3.1 release image
(2026-12-11 / 12), green on the wolfSSL, OpenSSL 3.0 and static OpenSSL
3.5 builds, the `disruptive` label 5/5 included, plus read-only probes of
the device's TLS, plain HTTP, request limits and clock. The physical
column of [docs/FW-1.3.1-DIFFERENCES.md](docs/FW-1.3.1-DIFFERENCES.md)
has a cell in every row: 91 rows agree with the OAS, one differs (an OTP
`step` above 2^31: the device answers with a wrong step, which the SDK
refuses as `EHEM_ERR_PROTOCOL` — keep HOTP counters below 2^31) and seven
were not exercised. Both units were upgraded, wiped and initialised with the
owner's own tooling, not with the SDK.

**Not run on a physical device:**

- the SDK's own wipe (`ehem_system_wipeout`) and initialisation
  (`ehem_device_init`) over `http://`, the factory wipe, and the
  initialisation with a device policy;
- `ehem_tls_recover` (a full key + certificate bundle from the
  provisioning cloud), a certificate delivered by the check-in (`newcrt`)
  and its install, and the automatic recovery from an expired device
  certificate;
- the phone flows: mobile login, the confirmation wait, and
  `ehem_auth_prefetch` of a scope set in mobile mode.

The SDK's wipe (classic and factory) and initialisation ran on the
virtual HEM — in attended runs and in every CI `live` run's disposable
tests; `ehem_tls_recover`, a delivered certificate, the
expired-certificate recovery and the phone flows are proven by unit tests
only on firmware 1.3.x. The first use of one of these on hardware is the
first time it meets a physical 1.3.x device: run it on a unit you can
re-provision another way, and report what you see. One expectation from
the firmware source: a login to a wiped unit whose clock is not set meets
the challenge's RTC 403 first — the SDK answers it with one check-in and a
retry (REQ-AUTH-003) — and then the 409 of an uninitialised device
(`EHEM_ERR_STATE`); the virtual HEM answers the 409 at once.

**Seen on hardware and not on the virtual HEM:**

- **Reboots take time.** The units were unreachable for about 12 s after
  a reboot and about 20 s after `ehem_system_defrag_start()`'s restart
  (`EHEM_ERR_NETWORK` until they answer again); the virtual HEM answers
  again within about a second, with no down gap.
- **Refusals as the OAS.** `ehem_hmac_verify` in mode 0 on an asymmetric
  key → `{"verified": false}` (`EHEM_ERR_VERIFY_FAILED`) and
  `ehem_hpke_seal` to an Ed25519 / secp256k1 key pair → 400
  (`EHEM_ERR_ARG`), where the virtual HEM answers 404 and 403.

**What the virtual HEM cannot show** (for developers testing on it): the
device's own TLS 1.3 listener (the playground's front end terminates TLS
— the entry "TLS 1.3 only" below), a drifting or uptime-only clock (the
entry "Device clock drift" below), the USB exposure of
`ehem_storage_unlock()`, and the 1.2.2 load stall (history). **What it
shows differently:** the self-test's `repo_stats` `fragmented` /
`freeslots` are constant there (decide a reclaim with
`ehem_system_defrag_check()`); a key keeps its list position after
`ehem_key_update()`, where the OAS and the source move it to the end —
do not rely on the list order.

### OPEN — `--reboot-each` aborts every binary on the virtual HEM

**Status:** open (test harness; BACKLOG candidate "The reboot-each hook
gets the uptime fallback"). **Affected:** `./dev test it|all
--reboot-each` (`EHEM_TEST_REBOOT_EACH=1`, REQ-TEST-005) against a
virtual HEM — not the CI `live` job, which never sets the variable.

The per-test reboot hook (`ehem_test_reboot_if_requested()`,
tests/support/integration_env.h) reboots the module, then declares it
back only when a status probe has **failed** first (a down gap) and a
later one answers. The virtual HEM shows no gap: hem-playground swaps in
the new boot inside the reboot request itself (`server/sim/index.mjs:184`
at the commit the CI job pins, c740331 — unchanged since f475f49; the
"Reboots take time" bullet above), so every probe answers and the hook
gives up at its bound —
`[reboot-each] device did not return within the bound (180 s / 180
status probes; …) — aborting`, exit 1 — in every live binary it runs in,
the `disruptive` ones included, after rebooting the module each time;
`./dev`'s `EHEM_TEST_REPEAT` (3 attempts by default) triples that. Shown
offline on 2026-12-03 (STEP-M14-300) against a 127.0.0.1 stand-in that
answers like the playground (the new boot inside the reboot request):
the hook aborted after 180 probes in ~180 s while every probe answered
from the new boot (uptime 1 … 180 s); against a stand-in with a 5 s down
gap it returned after ~7 s. Not run against a virtual HEM itself.

**Workaround:** no `--reboot-each` on the virtual HEM — a fresh local
module or the CI `live` job gives the clean state it is for, and a shared
module must never be rebooted anyway; keep it for a physical device
(attended). The live reboot proof on the virtual HEM is the
disruptive `test_reboot_live` (REQ-SYS-005), whose wait also accepts an
uptime below the one read before the reboot.

## Firmware 1.3.x (current)

### OPEN — Upgrading a device from firmware 1.2.2: keys and TLS unreadable, wipe and init mandatory

**Status:** open (firmware design, no migration). **Affected:** every
device upgraded to 1.3.1 from an earlier firmware.

Firmware 1.3.1 cannot read a key storage written by an earlier firmware —
the storage has its own master key, a 32-bit type field and a CRC32 record
check (DEV-519, DEV-520, DEV-524). After the upgrade the stored keys, the
TLS key and certificate included, are unreadable, so the device serves no
HTTPS (OAS 452-463). The configuration (the user key) still reads, and
`auth/token` and `POST /api/system/config` work over plain HTTP, so the way
back is a wipe over `http://` and a new initialisation: docs/API-GUIDE.md
"Upgrading a device to firmware 1.3.1" gives the SDK calls (REQ-SYS-014,
REQ-AUTH-011, REQ-SYS-013). Every key on the device is lost — keys that must
survive need a backup outside the device before the upgrade (the device
exports no private key). The SDK's procedure has not run on a physical
unit: STEP-M14-310's units were upgraded, wiped and initialised with the
owner's own tooling (the entry "SDK 2.0.0" above).

### OPEN — The key store is append-only until a reclaim (`defrag/start`)

**Status:** open (firmware design). **Affected:** long-lived devices and
test modules that create and delete many keys.

A key delete marks the record deleted and keeps its first 16 B until the
next reclaim; new keys are always appended, so the space of deleted
records is not reused until `GET /api/system/defrag/start` rewrites the
store at the next boot (OAS 528-530, 3946-4120). A full store answers 409
on create / import / derive (`EHEM_ERR_STATE`). The virtual HEM counted
2141 deleted records after a day of M14 live runs (every run creates and
deletes `EHEMTEST` keys); one reclaim brought it to 0 (difference log, "Run
2026-11-27 (STEP-M14-250 …)"). **SDK:** `ehem_system_defrag_check()` reads
the dry-run report (`deleted`, `reclaimable`, …) and
`ehem_system_defrag_start()` requests the reclaim — the device reboots,
which ends every token (next entry); the live test of the start is in the
`disruptive` label (REQ-SYS-016, REQ-SYS-017). The list / search envelope
shows the count too (`ehem_key_page.deleted`), and `ehem_system_selftest()`
the deleted space as `repo_stats` `fragmented` (the virtual HEM always
reports 0 there — difference log; read the reclaim report instead).

### OPEN — Every reboot invalidates every token

**Status:** open (firmware design). **Affected:** every bearer of every
user of the module.

Bearer tokens are signed with the per-boot session key, so a reboot — or a
remote lock (check-in action `L`) — makes every issued token invalid
(OAS 216-221). Reboots come from `ehem_system_reboot()`, the reclaim
(`ehem_system_defrag_start()`), a wipe, the 1.3.1 watchdog and fault
handlers (the stall entry in the history) and power cycles. **SDK:** the
calls that reboot drop their context's token cache; any other context
meets a 401 on its next request and re-acquires once (REQ-AUTH-003) — a
passphrase session silently, a mobile session with one new phone push. A
bearer the caller holds itself (the one `ehem_ext_token()` returns) is
simply dead, and a cache entry seeded without a login session (the
`ehem_device_init()` token) has nothing to re-acquire with — the call
fails. The SDK never reboots the device on its own (REQ-NET-005: a renewed
certificate waits for the caller's reboot).

### OPEN — The ML-DSA lock (30 s) and the default request timeout (30 s)

**Status:** open (by design on both sides; documented). **Affected:**
`ehem_mldsa_sign()` / `ehem_mldsa_verify()` from several sessions at once.

The device runs all ML-DSA work under one lock with a 30 s wait, and a key
stored in the seed format can wait up to another 30 s for it first (OAS
502, 7780-7786); the SDK's default `total_timeout_ms` is 30 s too. A
contended lock therefore shows up as the SDK's own timeout
(`EHEM_ERR_NETWORK`) or as the device's 409 (`EHEM_ERR_STATE`) / 404,
depending on the race. **SDK:** documented in docs/API-GUIDE.md "The
ML-DSA lock and the request timeout" — an application that runs ML-DSA
from several sessions sets `total_timeout_ms` to at least 65000; the SDK
does not extend the timeout per call (REQ-OPS-008, REQ-NET-004). Not
provoked live (no route holds the lock long enough on the virtual HEM).

### OPEN — Device clock drift (firmware 1.2.2: +8 %; firmware 1.3.1 PPA: about −60 ppm)

**Status:** open (physical-device issue; client recoveries shipped).
**Affected:** the login and the mobile flow on a device whose clock drifts
away from the client's.

On firmware 1.2.2 the development unit's RTC **gained ~8 %
continuously** — measured twice via the challenge `exp` (= device time +
60 s): ~77 min ahead after ~15.4 h of uptime, and ~380 s ahead after ~80
min of uptime after a power cycle (2026-07-17). The SDK requests a bearer
`exp` of local time + 3600 s; once the device clock is further ahead, the
eJWT is already expired for the device and the login fails with 401 —
roughly 12 h after the last resync. A check-in resyncs the clock
(`ehem_system_checkin()`, verified twice that day).

What firmware 1.3.1 changes (OAS 231, 716-718, 741-768, 1951-1962):

- with `trusted_ts` **off**, every successful login whose `iat` is in range
  and later than the initialisation time sets the RTC from `iat`, so the
  login heals the clock itself; with `trusted_ts` **on** only a check-in
  sets it (and the login challenge is 403 until then);
- the issued token's `exp` is capped at 12 h, counted from the clock before
  the login — the "clamp instead of reject" idea of 1.2.2 is half done: the
  eJWT's own `exp` is still checked first, so a clock more than 3600 s ahead
  still gives 401;
- a check-in that moves the clock by more than 60 s writes an `RTC_SET`
  audit line with the old and the new time — a drift measurement readable
  from the audit log.

**SDK (shipped since 1.x, kept in 2.0.0):** the drift-gated check-in and
retry on a login 401 / RTC 403 / stale mobile authreq (REQ-AUTH-004,
REQ-AUTH-009), the opt-in `checkin_on_login` (REQ-AUTH-005 — the
"check-in at session start" recommended for encedo-pkcs11 in 2026-07); a
device whose clock is still its uptime (challenge `exp` below 1631050000)
is no drift evidence, so its 401 is `EHEM_ERR_AUTH_FAILED` at once. The
virtual HEM takes its clock from its host and shows no drift.

**Firmware 1.3.1, measured (STEP-M14-310, 2026-12-12, a PPA rev 2.2 with
the release image, `trusted_ts` on):** the clock ran **slow by about 60
ppm** — 6.7-7.5 s behind the NTP-synchronised host (nine reads,
21:25-21:29Z) 32.9 h (118 300 s) after the check-in that set it right
after a reboot (2026-12-11 12:33Z), read from the status `ts` (whole
seconds): about 55-62 ppm, some 5 s a day — assuming no check-in in
between (none by these runs; a later one moving the clock by less than 60
s writes no audit line, so a faster drift is not ruled out), far inside the SDK's 3600 s bearer `exp`. The 1.2.2 unit's +8 % is not
seen on this hardware. The integration run that started at 21:29Z checks
in, and the next read (21:30:38Z) was within a second of the host. Three
more check-ins followed (the integration runs from 21:38Z and 21:52Z, the
TOTP probe at about 22:03Z); after the last, the clock ran free for the
25 reads from 22:05Z to 00:04Z (about 2 h, every 300 s but one gap of
224 s) and read between −1.0 and +0.2 s of the host, inside the `ts`
field's one-second resolution (60 ppm is about 0.43 s over 2 h, too
little to see). The sampler was stopped there: the user skipped the
remaining physical tests on 2026-12-13. Every boot starts with the clock unset (the audit
log has a "first set" `RTC_SET` after each of the unit's four readable
boots since 2026-12-07; the OAS: "before the first RTC set `time()` is the
device uptime"), so with `trusted_ts` on the clock comes back only with
the next check-in — the SDK's one check-in on the login's RTC 403
(REQ-AUTH-003) is what makes a re-login after a reboot work (test_reboot_live:
the transparent re-login ~1 s after the unit was back). No `RTC_SET` of a
later move (over 60 s) in the readable audit files, none expected at this
rate. **Upstream:** none needed at this rate; the 1.2.2 hardware's
calibration remains unexplained.

### OPEN — ExtAuth / broker findings that still hold (cloud and app, from M8)

**Status:** open (cloud service and phone app behaviour, not firmware).
The items of the 2026-08 M8 record (history below) that firmware 1.3.1
does not change:

1. **The broker rejects drifted authreqs.** `POST
   api.encedo.com/notify/event/new` checks the authreq's `iat` against the
   broker's clock with almost no tolerance for the future (401 "Cannot
   handle token prior to …"), so a device clock ahead of real time breaks
   the mobile login within minutes of a resync. **SDK:**
   `ehem_ext_confirm_begin()` runs one drift-gated check-in and re-fires the
   push (REQ-AUTH-009; the 2 s forward gate). Depends on the device clock
   (previous entry); not re-checked on 1.3.1 hardware — the phone flows
   were not run at STEP-M14-310 ("SDK 2.0.0" above); the 1.3.1 PPA's clock
   ran about −60 ppm, slow rather than ahead.
2. **`ext/request` ignores a request-body `exp`.** The authreq lifetime is
   fixed: `iat` + 3600 s, or `iat` + 900 s when the first `keymgmt:use:<kid>`
   value names an existing key (OAS 1328-1336). A tester / doc note.
3. **The broker geolocates callers.** `event/new` replies and completed
   events carry `ipinfo_you` / `ipinfo_aid` / `ipinfo_eid` (IP, host name,
   city, organisation, coordinates of the caller) for the phone's approval
   screen; consumers should know this leaves the machine.
4. **The Encedo app caps mobile bearers at 15 minutes.** The phone stamps
   its authreply with `exp` = `iat` + 900; firmware 1.3.1 takes that `exp`,
   capped at 12 h, and gives a bearer of 5 min when the authreply has none
   (OAS 231, 484-489; REQ-AUTH-007). Mobile-mode consumers re-push at that
   cadence; the simulated authenticator of the tests copies the authreq
   `exp`.

### NOTE — TLS 1.3 only

The device's HTTPS listener speaks **TLS 1.3 only** with the suites
`TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_256_GCM_SHA384` (OAS 46). A
libcurl built on a TLS library without TLS 1.3 cannot connect; the SDK's
release packages (wolfSSL 5.7.2, OpenSSL 3.5) and the distributions'
current libraries all speak it. The listener starts only after the
power-up self-test and only when a certificate and key are available (OAS
46-47): an initialised device whose key storage cannot be read (the
upgrade entry above) serves plain HTTP only.

### Tracked elsewhere

- **The OpenAPI file vs the virtual HEM** — every difference found during
  M14 is a row of [docs/FW-1.3.1-DIFFERENCES.md](docs/FW-1.3.1-DIFFERENCES.md)
  (lead decision L16 for the rows where both answers are non-OK), checked
  against the physical device at STEP-M14-310.
- **The 1.2.2 load stall** — the firmware 1.3.1 watchdog and fault hooks
  change the failure mode (history below); the re-test on the physical
  unit (STEP-M14-310) found no stall — the paced and unpaced suites and
  the unpaced keygen matrix green, no watchdog reset (the history entry's
  re-test paragraph). So on 2026-12-13 (the user's decision, STEP-M14-311)
  `./dev test it` stopped pacing by default (`EHEM_TEST_PACE_MS` set by
  hand still paces) and the keygen matrix moved to `integration`
  (REQ-TEST-004 rev 6). `EHEM_TEST_REPEAT` (3 attempts) and the opt-in
  `--reboot-each` diagnostic (REQ-TEST-005) stay. The CI `live` job,
  against a fresh virtual module that does not emulate the stall, runs
  unpaced with one attempt per test (tests/README.md, "Live tests in CI").

## History: firmware 1.2.2 / SDK ≤ 1.2.1

Entries of the 1.x era, kept for the record. Each heading says what it
became on firmware 1.3.1; the text below the status line is the 1.x
record as it was.

### HISTORY (fw 1.2.2) — Device stalls/hangs under sustained load (dev HEM, fw v1.2.2) — not reproduced on 1.3.1

**On firmware 1.3.1 (STEP-M14-270, 2026-11-28):** two of the three upstream
fixes below are in. The RSWDT watchdog is armed at 16 s (DEV-464; firmware
`Firmware/src/main.c:331-338`, fed by the main loop at `:1820`), so a hang
now resets the device instead of needing a power cycle. A stack overflow
sets FLS `0x20` and resets (`main.c:2611-2622`); a malloc failure sets FLS
`0x10` and does not reset (`main.c:2624-2636`) — an FLS state answers most
endpoints with 409 (OAS 349); a failed assert still spins in a critical
section, which the watchdog then resets (`main.c:2809` on — inferred, not
observed); a fault reset is audited as `FAULT_RESET` at the next boot (OAS
517); the servers start only after the power-up self-test (OAS 47). Every
reset ends every token (the current part, "Every reboot invalidates every
token"). Whether the stall itself is gone is not known — the virtual HEM is
not representative — so the physical unit re-runs the full live and
disruptive suites at STEP-M14-310. The client mitigations below stay,
relabelled: `EHEM_TEST_REPEAT` (3 attempts) and `EHEM_TEST_PACE_MS` (150 ms)
are `./dev test it`'s defaults for any target, `--reboot-each`
(REQ-TEST-005) is a diagnostic for ruling out accumulated device state, and
the keygen matrix keeps its `disruptive` label until the physical 1.3.1
device has run it (REQ-TEST-004).

**Re-test on firmware 1.3.1 (STEP-M14-310):** no stall. Two physical PPAs,
rev 2.2: on the DIAG image (2026-12-05) three integration runs and the
`disruptive` label; on the release image (2026-12-11) the integration
suite paced 150 ms on wolfSSL (814 s) and OpenSSL 3.0 (742 s), unpaced on
the static OpenSSL 3.5 build (483 s, plain `ctest`), and the `disruptive`
label; then (2026-12-12) back to back over 33 min: the integration suite unpaced (`EHEM_TEST_PACE_MS=0`, 554 s), paced
150 ms (830 s), unpaced again (574 s) and the keygen matrix unpaced (24
types, 49 s) — every run green with one attempt per test
(`EHEM_TEST_REPEAT=1`). The unit's uptime ran on without a reset through
the 2026-12-12 runs (118 556 s → 120 563 s, `fls` 0), and its readable
audit files since 2026-12-07 have no `FAULT_RESET` (the current session's
file, open since 2026-12-11 12:33Z, is readable only after the next
boot). On 2026-12-13 the user dropped `./dev`'s 150 ms default pace and
moved the matrix to `integration` (REQ-TEST-004 rev 6, STEP-M14-311);
`EHEM_TEST_REPEAT`'s 3 attempts stay.

**Status (1.x record):** open (device/firmware issue; client-side mitigation shipped
2026-07-17). **Affected:** all `integration`-labeled tests; surfaced running
the M5 suite.

#### Symptom

The development HEM (my.ence.do, fw v1.2.2-DIAG) intermittently stops
responding. Two grades were observed: **transient stalls** — an operation
freezes for tens of seconds (one `SECP521R1` sign froze ~45 s) then recovers on
its own — and **hard hangs** — the device stops answering entirely and only a
physical power-cycle brings it back. The hard hang appeared after the full
integration suite; a single test rarely triggers it.

#### What it is NOT (ruled out by reproduction, 2026-07-17)

Per-operation probes (create → list → get → sign → delete for all 23 firmware
key types, run twice; plus 60 back-to-back signs ≈ 240 TLS connections) all
completed with the device alive after every operation. So it is **not** PQC key
generation, **not** any single crypto operation, **not** SECP521R1 signing, and
**not** raw connection volume. It is an **intermittent stall under sustained
load** whose probability rises with total operation count / run length — which
is why it looked like "the matrix test" (the longest test = the most chances to
hit a non-recovering stall).

#### Why a hang needs a physical reboot

- The **watchdog is disabled** in firmware (`user_board.c:342`,
  `WDT->WDT_MR = WDT_MR_WDDIS`), so nothing on-device recovers a hang.
- A real crash would self-recover: the fault handlers software-reset
  (`exceptions_sam.c`, HardFault → `rstc_start_software_reset(RSTC)`). Since the
  device instead stays dead, these are **hangs (spin/deadlock), not crashes** —
  the fault path is never reached.
- `configUSE_MALLOC_FAILED_HOOK`/`configCHECK_FOR_STACK_OVERFLOW` are enabled
  and `configASSERT` is active, but the application defines no
  `vApplicationMallocFailedHook` / `vApplicationStackOverflowHook` /
  `vAssertCalled` — so a malloc failure, stack overflow, or failed assert under
  load resolves to a spin instead of the self-resetting fault path.

The exact exhausted resource (heap fragmentation, a blocking flash/audit-log
write, a task stall) could not be pinned from the client — it needs the
device's debug UART captured during a hang.

#### Update (M7, 2026-07-18 → 22): repo debris NOT the cause

Two more data points weaken the "sustained load / heap fragmentation" reading:

- **2026-07-18:** a full `--reboot-each` sweep (device rebooted before every
  test binary) still wedged — per-binary reboots reset the firmware state yet
  the hang recurred. At that point the key repo was heavily churned (repo_stats:
  ~1560 logically-deleted slots, 99 fragmented), so "repo debris" was the
  leading hypothesis.
- **2026-07-22:** after a full device **wipe + re-init** (repo pristine: 0 keys,
  0 deleted, 0 fragmented) the device *still* wedged once, with near-zero
  traffic. That **rules repo debris out** as the primary driver. The remaining
  suspects are firmware-internal (the disabled watchdog + missing FreeRTOS hooks
  still turn any internal fault into a spin) and possibly plain-HTTP operation /
  missing TLS material during recovery windows. Root cause still needs the
  device UART.

#### Mitigation (client-side, shipped)

- **Stall-retry:** `./dev test it` runs the integration suite with
  `ctest --repeat until-pass:${EHEM_TEST_REPEAT:-3}`; a test that hits a
  transient stall is re-run after the device recovers (the live tests self-clean
  via setup sweep + teardown cleanup, so re-runs are safe).
- **Pacing:** `ehem_options.request_pace_ms` (REQ-NET-006) throttles requests;
  the test harness sets it from `EHEM_TEST_PACE_MS`, defaulted to 150 ms for
  `./dev test it`. `EHEM_TEST_PACE_MS=0` disables it.
- **Per-test reboot (opt-in, M7 / REQ-TEST-005):** `EHEM_TEST_REBOOT_EACH=1`
  (or `./dev test it --reboot-each`) reboots the device before each test binary.
  A heavier hammer than pacing; it did NOT defeat the 2026-07-18 hang (see
  above), so it is a diagnostic aid, not a fix.

Neither prevents a rare hard hang (only the firmware can), but together they let
the suite pass reliably on the flaky device instead of failing on the first
stall.

#### Upstream (firmware) fixes to file

- Re-enable the watchdog so a stall self-recovers via reset.
- Give `vApplicationMallocFailedHook` / `vApplicationStackOverflowHook` /
  `vAssertCalled` real bodies (log + reset, not spin).
- Investigate the stall itself under sustained API load.

#### 2026-08-06 update: the keygen matrix is now a reliable trigger — quarantined

The M5-era conclusion "not any single crypto op / not any single test"
is FALSIFIED on the current device state: during the M8 gate,
`test_keygen_matrix_live` hard-stalled the device **4 out of 4 runs** in
one day — twice as the first casualty of a full sweep, once mid-suite,
and once ALONE on a freshly power-cycled, orphan-free, otherwise idle
device (dead 84 s in, during the FIRST family's sign; `test_sign_live`,
doing near-identical create+sign, passed minutes earlier). Each
recurrence began earlier than the last. The per-test reboot mitigation
(REQ-TEST-005) does not help — the kill happens WITHIN the test, from a
clean boot. Deltas vs the clean M7 gate sweep (2026-07-22, 21/21, no
stall): two weeks of accumulated device state and the resident ExtAuth
phone pairing; a pairing-removal experiment was offered and declined in
favor of quarantine (user decision 2026-08-06).

**Mitigation:** the matrix now carries the `disruptive` CTest label
(REQ-TEST-004 rev 3) — the default `./dev test it` suite no longer
kills the device; run the matrix deliberately via `./dev test it -d`
with a power-cycle on standby. Root cause still needs device UART +
firmware work (watchdog re-enable) upstream.

#### 2026-08-06 (M9 gate): the intermittent variant persists without the matrix

At the M9/1.0 gate, a matrix-FREE `./dev test it` sweep stalled the
device hard at test 15 of 23 (`test_sign_live` onward all UNREACHABLE),
after a full day of heavy M9 traffic at ~12 h uptime — confirming the
quarantine removed the reliable trigger but not the underlying
sustained-load hang. Post-power-cycle the identical sweep ran **23/23
green (337 s)** on the first try (the established recovery pattern).

### FIXED in fw 1.3.1 — PQC endpoint response bugs (fw v1.2.2): decaps `alg` leak, mldsa-verify raw status

**On firmware 1.3.1 (STEP-M14-270, 2026-11-28): both fixed — closed.**

1. `mlkem/decaps` passes the KEM's `alg_used` (firmware
   `Firmware/src/api_crypto.c:3884`, DEV-481) and the reply's `alg` is a
   required enum (OAS 12486-12491). The SDK 2.0 handling inverts: the live
   test asserts the decaps `alg` equal to the key's set, and
   `EHEM_PQC_ALG_SIZE` is reliable in every reply (REQ-OPS-007 rev 3,
   STEP-M14-220).
2. `mldsa/verify` answers 200 `{"verified": false}` for an invalid
   signature (OAS 339) and 409 when the ML-DSA lock is busy (OAS 502,
   7786). `ehem_mldsa_verify` reads `verified` — `EHEM_OK` /
   `EHEM_ERR_VERIFY_FAILED` / `EHEM_ERR_PROTOCOL` — and maps the 409 to
   `EHEM_ERR_STATE` (REQ-OPS-008 rev 3, STEP-M14-040 / STEP-M14-220).

**Status (1.x record):** open (firmware bugs; the SDK ships defensive handling for both).
**Affected:** `/api/crypto/pqc/mlkem/decaps` and `/api/crypto/pqc/mldsa/verify`.
Both found at STEP-M6-050 from firmware source and confirmed live 2026-07-17.

#### 1. `mlkem/decaps` echoes an unwritten buffer as `alg`

`CRYPTO_MLKEM_Decaps` takes no `alg_used` parameter (crypto.h:27), but the
handler passes its scratch buffer anyway and serializes it into the response
(api_crypto.c:2177, 2195). The buffer last held the request's scope string,
so a live decaps answers with `"alg":"keymgmt:use:<kid-prefix>…"` — stale
stack content in a response field (the leaked value is the caller's own
scope today, but it is uninitialized-buffer serialization all the same).
**SDK handling:** `ehem_mlkem_decaps` treats `alg` as informational,
truncated, never interpreted (REQ-OPS-007).
**Upstream fix:** thread `alg_used` through decaps like encaps, or drop the
field from the decaps response.

#### 2. `mldsa/verify` reports failure with a raw error code as the HTTP status

Every other crypto handler maps a failed operation to 406; the mldsa-verify
handler returns `CRYPTO_MLDSA_Verify`'s raw failure code straight into the
HTTP status line (api_crypto.c:2545 — no `ret = 406` mapping). An invalid
signature produced **`HTTP/1.1 795`** live (the doc's crypto/pqc/
mldsa-verify.md promises 406). **SDK handling:** `ehem_mldsa_verify` maps
ANY completed non-200/non-auth status — including out-of-range ones — to
`EHEM_ERR_DEVICE` with the raw status retrievable (REQ-OPS-008; unit tests
pin 65307/−229/100). **Upstream fix:** add the missing 406 mapping.

### RESOLVED by fw 1.3.x — M7 firmware/doc divergences (fw v1.2.2): keymgmt + wrap + storage + logger

**On firmware 1.3.1 (STEP-M14-270, 2026-11-28): all six moved to history.**

1. `keymgmt/update` — **fixed:** each field on its own, an absent field
   kept, `descr: ""` removes it, neither field 400 (OAS 478-483,
   4891-4897). `ehem_key_update(ctx, kid, label, descr_op, descr,
   descr_len)` with `EHEM_KEY_DESCR_KEEP` / `_SET` / `_REMOVE`
   (REQ-KEY-007 rev 3, STEP-M14-110); encedo-hem-tool's re-send of the
   stored descr becomes unnecessary at its pin bump.
2. `keymgmt/derive` — **redesigned:** HKDF-SHA512 with `hkdf_salt` and
   info `"encedo-derive:v1:<type>"`, reproducible off the device; a repeat
   is 409; an HMAC parent without a peer is new (OAS 5136-5170;
   REQ-KEY-009, STEP-M14-120 — `test_derive_live` now asserts the local
   reconstruction instead of pinning the mismatch).
3. `keymgmt/import` — **fixed:** an exact length per type, at most 2592 B,
   full point checks and an X25519 public-key check; a duplicate is 409 →
   `EHEM_ERR_STATE` (OAS 5009-5025, 5101-5117; REQ-KEY-008, STEP-M14-100).
   Whether the dedup index survives a delete is not stated by the OAS (a
   deleted record keeps 16 B until the reclaim, OAS 528-530); the tests keep
   per-run-unique material.
4. `cipher/wrap` `"encedo-kek"` — **obsolete:** the derived KEK is
   HKDF-SHA512 with `hkdf_ctx` + `hkdf_salt` and the label
   `"encedo-wrap:v1:aes<bits>:"` (OAS 497-501); a caller context starting
   with `encedo-` is refused (OAS 385-387). `ehem_wrap` / `ehem_unwrap` take
   `const ehem_derive_args *` (REQ-OPS-009 rev 3, STEP-M14-070).
5. `storage` uninitialised `sub` — **fixed** (firmware
   `Firmware/src/api_storage.c:54`, `:166`, DEV-463). The disruptive label
   of `test_storage_live` stays for its other reason, the USB exposure of the
   disk (REQ-SYS-010 rev 3, STEP-M14-180).
6. `logger/{id}` format — **documented:** audit-log format v2 (a header
   line, per-file signing key, `KEY_INIT` header record, every line signed,
   `LOGGER_KEY_ROTATE`; OAS 8239-8268); the open session file is 409 →
   `EHEM_ERR_STATE` (was 406, OAS 8235-8237). `ehem_logger_get` still returns
   the body verbatim (REQ-SYS-009 rev 3, STEP-M14-180; an offline v2
   verifier is BACKLOG item 13).

**Status (1.x record):** open (firmware/doc bugs; the SDK ships correct behavior grounded in
the real device). **Affected:** the M7 keymgmt, cipher-wrap, storage, and logger
groups. All found + confirmed live 2026-07-18; upstream-doc / firmware filings.

#### 1. `keymgmt/update` is a whole-record rewrite — an omitted `descr` CLEARS it

`api_post_keymgmt_update` rewrites the key's entire metadata record, so a body
with `label` but no `descr` wipes any stored DESCR — NOT "left unchanged" as
`keymgmt/update.md` claims. **SDK/tool handling:** the binding passes the
semantics through verbatim (documented in `ehem_key_update`); hem-tool's `keys
update` (encedo-hem-tool, its REQ-TOOL-011 rev 2) re-sends the stored descr
when `--descr` is omitted so the CLI is least-surprise (REQ-KEY-007 rev2). **Fix:** correct the doc,
or make the firmware merge omitted fields.

#### 2. `keymgmt/derive` output is not externally reproducible

The derived key is NOT `HKDF-SHA256(ECDH-secret, "encedo-<type>")` as
`keymgmt/derive.md` describes: the repo's key-generation step applies an
undisclosed extra transformation to the seed (source `REPO_GenKey_*` absent from
the checkout). 85 candidate local reconstructions — including the doc-exact RFC
5869 pipeline over the raw wolfCrypt X25519 secret `CRYPTO_DeriveKey` provably
outputs — all mismatched the device MAC. Derivation IS deterministic on-device
(a repeat derive dedup-406s), so device↔device agreement holds; external
implementations cannot converge. Also: the doc's `keymgmt:derive` scope works,
but so does `keymgmt:gen` (the SDK uses gen for token sharing); and a
short-secret→long-key derive (e.g. X25519→SECP521R1) is rejected 406, so the
stale-stack HKDF-input quirk noted in the REQ is unreachable for cross-family
derives. **SDK handling:** `ehem_key_derive` documents "device-side agreement
only"; `test_derive_live` pins the mismatch so a doc-conformant firmware change
surfaces (REQ-KEY-009 rev2). **Fix:** document the real derivation, or make it
match the spec.

#### 3. `keymgmt/import` — the 70-byte pubkey cap is dead code

The handler validates `pubkey` with `isvalid_base64(.., 66+4)`, nominally
capping decoded length at 70 bytes — but that length check never fires (the
misc.c `isvalid_base64` counter bug, same one that lets an over-long DESCR
through, STEP-M5-010). Live, an **800-byte MLKEM512** pubkey imported fine, and
the repo did not validate the ML-KEM material either. **SDK handling:**
`ehem_key_import` imposes no client-side pubkey cap; the device arbitrates
(REQ-KEY-008 rev3). Also observed: import dedup (406 on a duplicate pubkey)
appears to match material from keys that were imported AND DELETED once the
device reboots in between — the boot-time repo scan seems to index
non-compacted deleted slots. Recorded as a REQ-KEY-008 open criterion (the tests
now use per-run-unique material); confirm at leisure. **Fix:** repair the
length check; make delete+compaction drop the dedup index entry.

#### 4. `cipher/wrap` HKDF info string is `"encedo-kek"`, not the documented `"encedo"`

`CRYPTO_Wrap`'s ECDH-derived-KEK HKDF uses info = `"encedo-kek"` ‖ ctx
(crypto.c:57 `CRYPTO_HKDF_CONTEXT_KEK`) — a THIRD literal, distinct from both
the doc/handler-comment's `"encedo"` and encrypt's `"encedo-aes"`. Proven by a
byte-exact match between the device wrap and a local `wc_AesKeyWrap` under
HKDF(shim ECDH secret) with that info. Unlike derive, this HKDF uses the
secret's real length, so wrap IS externally reproducible. **SDK handling:** the
`ehem_wrap` header documents `"encedo-kek"`; `test_wrap_live` pins it
(REQ-OPS-009 rev2). **Fix:** correct the doc.

#### 5. `storage/unlock` + `storage/lock` read an uninitialized `sub` pointer

Both handlers evaluate `strcmp(sub, "M")` before `sub` is assigned (it is only
set inside the audit-log branch — api_storage.c:44-46 / :132-134): undefined
behavior on the scope-prefix-match path. It happened to be benign on this build
(two clean attended runs), but UB can shift with any firmware change. **SDK
handling:** the live test stays `disruptive`-labeled (UB + the unlock exposes
the microSD to the USB host) — REQ-SYS-010 rev2. **Fix:** assign `sub` before
the scope check.

#### 6. `logger/{id}` files are pipe-delimited, not "JSON-like"

Downloaded audit-log files are a `# Encedo nGINE FW <ver>` header line followed
by pipe-delimited records (`seq|ts|type|result|…|sig|chain`, base64url fields),
not the "one JSON-like record per line" `logger/get.md` states. **SDK
handling:** `ehem_logger_get` returns the body verbatim (never parses it); the
header documents the real shape (REQ-SYS-009). **Fix:** correct the doc.

### PARTLY FIXED in fw 1.3.1 — M8 ExtAuth/broker findings (fw v1.2.2 + api.encedo.com, 2026-08-05/06)

**On firmware 1.3.1 (STEP-M14-270, 2026-11-28):** (2) the `ext/token`
anti-bruteforce delay is **fixed** — every reply after the JSON parse is
padded to ≥ 500 ms, ≥ 1500 ms after more than three failures, a device-wide
counter (firmware `Firmware/src/api_auth.c:90-139`; OAS 1440-1444; measured
on the virtual HEM, difference log); (4) `keymgmt/get` **returns the
list-style record** with `label`, `created` and the `EXTAID` `descr` of a
pairing (OAS 4546-4600; REQ-KEY-003, REQ-TEST-006). Items (1), (3), (5) and
(6) are not firmware matters and still hold — the current part,
"ExtAuth / broker findings that still hold".

Discovered while building and attending the M8 mobile-auth milestone
(details in REQ-AUTH-006..010 / REQ-TOOL-016; every item live-verified).

1. **Broker rejects drifted authreqs — mobile login breaks within minutes
   of a clock sync.** `POST api.encedo.com/notify/event/new` validates the
   authreq's `iat` against the BROKER's clock (~zero tolerance for the
   future): 401 `{"err":"Cannot handle token prior to (iat …) <time>"}`.
   With the device RTC running ~8% fast (see the clock entry above), the
   attended run reproduced it minutes after a check-in (+51 s drift).
   **SDK mitigation shipped:** `ehem_ext_confirm_begin` runs ONE
   drift-gated check-in and re-fires the push with a fresh authreq
   (REQ-AUTH-009). Evidence gate narrowed 2026-08-06 (rev 3) after a
   live 401 at only +14 s: any authreq `iat` more than 2 s AHEAD of the
   local clock now counts (the rev-2 15 s gate left an unhealable
   (0,15] s window that reopened ~3 min after every resync); the
   backward gate stays 15 s.
   Root fix is the RTC (upstream).

2. **Anti-bruteforce delay on `/api/auth/ext/token` is dead code.**
   `auth_delay_response_remote` (api_auth.c:71) early-returns whenever
   `start_ts < ts` — true for any request taking ≥1 ms tick — so the
   documented failure delay never fires. Upstream filing candidate.

3. **`/api/auth/ext/request` ignores a request-body `exp`.** The
   hem-api-tester sends one (test_6.php) to no effect: lifetime is fixed
   60 min (15 min for rewritten `keymgmt:use:` scopes). Doc/tester fix.

4. **`/api/keymgmt/get` omits `descr` for ext-paired CURVE25519 keys**
   (and reports the bare type `CURVE25519` where list shows
   `ECDH,CURVE25519`); list and search return the full `"EXTAID"+pid`
   descriptor. REPO_* source is absent from the fw checkout — pinned from
   device behavior (test_ext_pair_live). Inspect pairings via
   list/search, never get.

5. **The broker geolocates callers and forwards it to phones.**
   `event/new` responses (and completed events) carry `ipinfo_you` /
   `ipinfo_aid` / `ipinfo_eid` — ip, hostname, city, org, coordinates of
   the API caller — presumably for the phone's approval UI. Consumers
   should know this leaves the machine. (The SDK's `ext pair` renders the
   QR locally for the same reason — no third-party QR service.)

6. **The Encedo app caps mobile bearers at 15 minutes.** The phone stamps
   its authreply with `exp = iat + 900` regardless of the authreq's
   60-minute lifetime, and the device copies the authreply `exp` verbatim
   into the bearer (REQ-AUTH-007) — so real-phone tokens live ≤15 min and
   mobile-mode consumers re-push at that cadence. The simulated
   authenticator (tests) copies the authreq `exp` instead, so tests see
   the full lifetime.

### RESOLVED in fw 1.3.1 — A wipe does not always remove the TLS material (fw v1.2.2)

**On firmware 1.3.1 (STEP-M14-270, 2026-11-28): resolved — the behaviour is
deterministic and documented.** A PPA classic wipe keeps `/tmp/tls.json`
and `/tmp/tls.crt`, so HTTPS starts again after it while the device is
uninitialised (DEV-519; OAS 46, 540-543); the factory wipe
(`EHEM_WIPE_FACTORY`) formats the internal disk and removes them; an EPA
unit without an initialisation serves its bootstrap TLS. After a new
initialisation the device loads its TLS material from the (empty) key
storage, so `ehem_tls_recover()` restores HTTPS. `include/ehem/system.h`
(`ehem_system_wipeout`) and docs/API-GUIDE.md state it (REQ-SYS-014 rev 3,
REQ-SYS-022, STEP-M14-250). The 1.2.2 observations below remain unexplained
and are history.

**Status (1.x record):** open (observation, cause unknown). **Affected:** REQ-SYS-014
(and encedo-hem-tool's REQ-TOOL-022) texts; no functional failure.

The 2026-07-22 wipe of the test device (fw v1.2.2-DIAG) left it serving
HTTP only, and `tls-recover` had to re-provision HTTPS. The two 2026-10-10
wipes of a second unit (fw v1.2.2) left it uninitialised but still serving
HTTPS with a certificate that verifies under system trust (`status`:
`inited: no`, `https: yes`). The `wipe-device` warning and the
`ehem_system_wipeout` documentation (include/ehem/system.h) still say the
TLS key and certificate are erased, and the tool still suggests an
`http://` URL afterwards — that works either way. Whether the firmware
build (DIAG vs production) or the unit's provisioning state makes the
difference is not known. hem-tool (encedo-hem-tool) no longer suggests
`recovery` after init or wipe (its REQ-TOOL-021 rev 3, REQ-TOOL-022 rev 2);
run it only if HTTPS does not verify.

### SDK history (firmware-independent)

The four entries below are SDK / tool records of the 1.x line with no
firmware part; they hold unchanged for 2.0.0.

#### FIXED in 1.2.0 — 1.1.0 `ext pair`: the new Encedo Auth app rejects the QR

**Status:** fixed in 1.2.0 (STEP-M12-137; found by the user on
`v1.2.0-rc2`, 2026-10-20). **Affected:** `hem-tool ext pair` in 1.0.0 and
1.1.0, and any consumer that composed the QR payload itself from the
broker's `link` with a placeholder `hash`.

*hem-tool is [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool)'s
since the SDK's 1.2.1; this record stays for the SDK half
(`ehem_ext_qr_payload`) and for the tool as released with the SDK up to
1.2.0.*

**Symptom.** The new Encedo Auth app scans the terminal QR and refuses:
"the pairing link served a different request than the code promised".
The Manager's QR pairs. The older app paired from hem-tool's QR
(2026-08-05).

**Cause.** The payload's `hash` is a commitment the app verifies: it
fetches `link`, hashes the `request` JWT the broker serves and compares.
The Manager puts standard base64 of SHA-256 over the `request` string
from `/api/auth/ext/init` there (`assets/build.js`, `pairdeviceNow`);
hem-tool sent the literal `"not_implemented_yet"` from hem-api-tester's
`test_5.php`, which the old app never checked.

**Fix.** The SDK composes the payload — `ehem_ext_qr_payload()`
(REQ-AUTH-008 rev 5), byte-identical to the Manager's: keys `link, hash,
user, email, hostname` in that order, compact JSON — and `ext pair` uses
it (REQ-TOOL-016 rev 3). 1.0/1.1 users pair from the Manager or upgrade
hem-tool; SDK consumers that built the payload themselves call the new
function.

#### FIXED in 1.2.0 — 1.1.0 `ext pair` on Windows: the terminal QR is "a mess of chars"

**Status:** fixed in 1.2.0 (STEP-M12-137; found by the user on
`v1.2.0-rc3`, 2026-10-20). **Affected:** `hem-tool.exe ext pair` in 1.0.0,
1.1.0 and the 1.2.0 candidates up to rc3, in every Windows console whose
output code page is the default OEM one.

A hem-tool issue with no SDK part: the render wrote UTF-8 half-block
characters through stdio and the console decoded them in its OEM code page;
the fix writes the rows as UTF-16 through the console API when stdout is a
console (REQ-TOOL-016 rev 4). hem-tool is
[encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool)'s since the
SDK's 1.2.1 — the full record, the 1.1.0 workaround (`chcp 65001`) and the
follow-up about other device strings in the console's code page (this
repository's BACKLOG item 12, moved) live there.

#### FIXED in 1.2.0 — 1.1.0 release hem-tool: a foreign libwolfssl crashes it, a missing libwolfssl.dll stops it before `main`

**Status:** fixed in 1.2.0 (M12). **Affected:** the 1.1.0 release
binaries (REQ-BUILD-005), and any consumer of the SDK built against one
wolfSSL and run with another.

*The SDK half — the refusal at `ehem_global_init()` — is this repository's.
The hem-tool halves (the message and exit 12, the Windows delay-load import)
are [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool)'s since
the SDK's 1.2.1, where the one-file binary has no companion library to miss;
the SDK's own release carries no executable from 1.2.1 on.*

- **Foreign library** — `ehem_global_init()` refuses a wolfSSL other than
  the one the SDK was built against with `EHEM_ERR_BACKEND_MISMATCH`: the
  exact version plus a guard-banded self-test of the six structs the SDK
  allocates (REQ-API-010); the implicit init paths return the same code
  instead of `EHEM_ERR_NOMEM`. hem-tool runs that check before any command
  and answers a refusal with one message — the version built against, the
  one loaded and the remedy — and exit 12 (REQ-TOOL-024); `hem-tool
  --version` prints both versions (REQ-TOOL-025).
- **Missing DLL on Windows** — 1.1.0's `hem-tool.exe` without
  `libwolfssl.dll` beside it (or on `PATH`) never started: Windows ended
  it with `0xC0000135` (STATUS_DLL_NOT_FOUND) before any of its code ran.
  The 1.2.0 binary loads the DLL on first use (a delay-load import) and
  reports what is missing and where to put it, exit 12 (REQ-TOOL-026).
- **No companion at all** — the one-file hem-tool (OpenSSL and libcurl
  linked in) needs no wolfSSL library; from 1.2.0 it is the plain
  `hem-tool-<version>-<os>-x86_64` asset and the wolfSSL build is the
  `-shared` one (REQ-BUILD-009).

The 1.1.0 binaries keep the old behaviour; the workaround for them is the
companion asset: put the library from the release's
`wolfssl-<version>-<os>-x86_64` asset next to the binary. A system wolfSSL
works only with the same soname AND build configuration
(`BUILD-CONFIG.txt`) — which 1.2.0 now checks instead of crashing.

##### Symptom (1.1.0)

2026-10-10, v1.1.0-rc4 Linux archive: `hem-tool init-device` printed its
first lines and aborted with `*** stack smashing detected ***`. The same
binary works when the companion `libwolfssl.so.42` sits next to it.

##### Cause (1.1.0)

hem-tool looks for `libwolfssl.so.42` in its own directory first (RUNPATH
`$ORIGIN`), then in the system library path. Without the companion file it
loaded the host's Ubuntu wolfSSL 5.6.6, which has the same soname but a
different version and build configuration. The SDK allocates wolfCrypt
structs itself (`crypto_shim.c`), and their sizes depend on both: `Hmac`
is 784 bytes in the 5.7.2 release build and 896 in 5.6.6 (`DecodedCert`
1528 vs 2576, `Aes` 880 vs 1104, `ed25519_key` 112 vs 384, `ed448_key` 184
vs 632). `wc_HmacInit` overran the stack `Hmac`. Reproduced offline: the
release-built `test_crypto` passes 8/8 with the bundled library and aborts
in `test_hmac_sha256` against the system one. A same-version library built
with other options is just as unsafe. On Windows the same applies to a
different `libwolfssl.dll` found on `PATH` (e.g. MSYS2's) when the
companion DLL is not next to `hem-tool.exe`.

#### RESOLVED — Windows (MinGW) X25519 crash: missing wolfCrypt_Init()

**Status:** resolved 2026-07-16 (same day it was shelved). **Affected:**
REQ-AUTH-001 (auth crypto), REQ-BUILD-002 (CI on Windows). The `windows-mingw`
CI job is **re-enabled**; 12/12 unit tests pass on Windows (MSYS2 MINGW64).

##### Symptom (historical)

On Windows, the M2 crypto unit tests (`test_crypto`, `test_ejwt`) crashed with
`EXCEPTION_ACCESS_VIOLATION` the moment any X25519 operation ran. PBKDF2 and
HMAC-SHA256 (also wolfCrypt) worked fine; only curve25519 crashed. Two earlier
theories (curve25519_key struct-ABI mismatch, then "miscompiled SP-math in the
packaged DLL") did not survive debugging.

##### Actual root cause

The SDK never called `wolfCrypt_Init()`. gdb named the full crash chain:

    wc_curve25519_generic → wc_InitRng → wc_LockMutex
      → ntdll!RtlEnterCriticalSection → fault (uninitialized CRITICAL_SECTION)

- The MSYS2 wolfSSL 5.9.2 DLL is built with **curve25519 blinding**
  (`WOLFSSL_CURVE25519_BLINDING`, upstream default since 5.8.2 for the C
  implementation), so **every** X25519 call runs the wolfCrypt RNG.
- The RNG's global mutex is a Windows `CRITICAL_SECTION`, which has no static
  initializer — it exists only after `wolfCrypt_Init()`. Entering it
  uninitialized dereferences a NULL `DebugInfo` → access violation.
- On Linux (pthreads) wolfSSL initializes its global mutexes statically, so
  skipping `wolfCrypt_Init()` went unnoticed there; Debian's 5.6.6 also
  predates blinding entirely. PBKDF2/HMAC never touch global mutexes, which is
  why only X25519 crashed.
- Proof: a 20-line standalone repro against the unmodified MSYS2 DLL crashes
  identically without `wolfCrypt_Init()` and reproduces the RFC 7748 §6.1
  vectors byte-for-byte with it. **The packaged wolfSSL is fine.**

##### Fix (2026-07-16)

- `ehem_crypto_backend_global_init/cleanup` (`wolfCrypt_Init/Cleanup`) in
  `src/crypto_shim.{h,c}`, orchestrated by `ehem_global_init/cleanup`
  (REQ-API-002, same pattern as the curl transport backend).
- `acquire_token` (src/proto_auth.c) calls the idempotent `ehem_global_init()`
  before deriving credentials, so logins over a caller-supplied transport are
  covered too (the default curl transport factory already ran it).
- `test_crypto` / `test_ejwt` call `ehem_global_init()` in `main`.

##### Residual notes

- The struct-free `wc_curve25519_generic` shim is **kept**: the MSYS2 package's
  installed `options.h` does NOT define `WOLFSSL_CURVE25519_BLINDING` even
  though the DLL was built with it, so consumer-visible wolfSSL struct layouts
  (`curve25519_key`: 128 bytes in-DLL vs 112 per headers) diverge from the
  DLL's. Caller-allocated wolfSSL structs remain an ABI hazard with prebuilt
  packages. That hazard is why 1.2.0's `ehem_global_init()` self-tests
  the structs the SDK allocates (REQ-API-010; see the entry above).
- That header/DLL config divergence is a reportable packaging/upstream issue
  (wolfSSL's CMake build enables blinding by default but omits the define from
  the generated `options.h`; MSYS2 ships the result).
