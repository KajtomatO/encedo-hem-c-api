# Tests

CTest labels partition the suites (ARCHITECTURE.md §9):

| Label | What | When it runs |
|-------|------|--------------|
| `unit` | Offline, fake transport, no network | Every build, both platforms, CI |
| `integration` | Real HEM device (firmware 1.3.x) over HTTPS | Only when `EHEM_TEST_URL` is set (REQ-TEST-002); a target not on 1.3.x fails the firmware gate (REQ-TEST-008) |
| `disruptive` | Mutates device availability/state (reboot / firmware) | Never automatically against a real device; needs `EHEM_TEST_URL` **and** `EHEM_ALLOW_DISRUPTIVE=1`; in CI only in the live job, against its own module ([Live tests in CI](#live-tests-in-ci)) |
| `disposable` | Live device wipe and initialisation (`ehem_system_wipeout`, `ehem_device_init`) on a module the run itself created (`tests/disposable/`, REQ-TEST-007 rev 3) | Only with `EHEM_TEST_DISPOSABLE=1` **and** a loopback `EHEM_TEST_URL` (REQ-TEST-010, [the guard](#running-disposable-tests)); in CI last in the live job |
| *(none — attended-only)* | Device wipe and initialisation of a **hosted or physical** module (the developers' virtual HEM, a real device; encedo-hem-tool's commands over them likewise) | **No CTest reaches them**, whatever the label (REQ-TEST-007, user decision 2026-10-07, narrowed 2026-11-29): attended runs only, recorded in the owning REQ and step; the fake-transport unit tests still run under `unit` |

## Running unit tests

```sh
cmake -B build -G Ninja
cmake --build build
ctest --test-dir build -L unit --output-on-failure
```

### Two crypto backends

The SDK builds on wolfSSL (default) or OpenSSL 3 (`-DEHEM_CRYPTO_BACKEND=openssl`,
REQ-BUILD-007); every suite runs on both — `./dev test <suite> --openssl` and
`./dev ci --openssl` build in their own `-openssl` directories, and CI has an
OpenSSL leg per platform. No test knows the backend: where a live test checks
the device's crypto locally (HKDF-SHA256 / -384 / -512, AES-GCM, AES-CBC,
ChaCha20-Poly1305, AES key wrap, SHA-256, SHA-1 — the device's KID), it calls
`tests/support/crypto_ref.h`, implemented once per backend
(`crypto_ref_wolfssl.c` / `crypto_ref_openssl.c`) — the only test sources that
include a crypto library header. The `tests_backend_free` gate (label `unit`)
enforces that. A primitive a backend build lacks answers
`CRYPTO_REF_UNSUPPORTED` and the live test skips that check with a message:
MSYS2's wolfSSL has no AES key wrap, so `test_wrap_live`'s byte-exact local
cross-check is skipped there; `test_cipher_live` skips its ChaCha20-Poly1305
(or HKDF-SHA512) cross-check the same way on a library built without it.

### Build switches and the backend check

CI runs the unit suite on ten legs: Linux gcc and clang, each on wolfSSL and
OpenSSL; Windows (MSYS2 UCRT64) on wolfSSL and OpenSSL; and on each platform
the two switch legs of REQ-BUILD-006 — static SDK only
(`-DEHEM_BUILD_SHARED=OFF`) and shared SDK only (`-DEHEM_BUILD_STATIC=OFF`;
the unit tests then link a private, never-installed static build of the
SDK objects). The switch and OpenSSL legs then install the build and assert
what it links (`ci.yml`, "Assert the link result"). `./dev build
--static-only|--shared-only|--deps …|--openssl` builds the same sets
locally, each in its own directory. Every leg also compiles `examples/`
(REQ-API-007), `tests/release/tls-probe` and the live job's init helper
`tests/disposable/playground_init`, and runs the `ci_workflow` check of the
workflow files ([Live tests in CI](#live-tests-in-ci)). The Linux legs run on
`ubuntu-latest` and the Windows legs on MSYS2's current packages, so a new
compiler reaches the matrix before the dev host has it: MSYS2's GCC 16
(2026-10-13, `-Wunterminated-string-initialization`) and Ubuntu 26.04's
clang (2026-11-09, `-Wuninitialized-const-pointer`, new in clang 21) each
failed a leg on code the host compilers accepted — fixed at the source both
times, never by relaxing `-Werror` or pinning the image. Only the release
build jobs pin a runner (`ubuntu-22.04`, the glibc floor).

The refusal of a foreign crypto library (REQ-API-010) cannot be produced on
demand with a real library, so a test seam forces it: `test_backend_compat`
covers the refusal, its propagation through the implicit init paths and
idempotency across it. hem-tool's message and remedy — and the real cases
the release job used to run against its binaries — are encedo-hem-tool's
since the SDK's 1.2.1, together with the tool's tests.

### The consumer gate

`consumer_interface` (label `unit`, REQ-BUILD-008) checks the SDK as a user
gets it: it `cmake --install`s the build into `<build>/tests/consumer-gate/`,
checks the installed package config, export and `encedo-hem.pc`, then builds
and runs `tests/consumer/` (a few public calls, no traffic) against that
install — via `find_package` and via pkg-config, for the shared and the static
library, whichever the build carries. The static pkg-config consumer uses the
`pkg-config --static` closure where every library of it can be linked; on
Ubuntu, libcurl's private libraries have no linkable files, so there it links
the archive with the shared libcurl and wolfSSL instead and says so in the
test's log (`ctest -R consumer_interface -V`). On MinGW the shared consumers
link with `-Wl,--disable-auto-import`, so the DLL must be reachable without
the linker's auto-import. Native builds only. The release job runs the same
script against each unpacked SDK library package (`-DEHEM_PACKAGE=<dir>`,
`scripts/release/package-lib.sh`, REQ-BUILD-010): the `-shared` one with the
wolfSSL companion library, and the plain-named static one, whose OpenSSL and
libcurl archives make the full `pkg-config --static` closure linkable — there
the gate requires it.

### The subdirectory consumer gate and `ehem::test-support`

`tests/support/CMakeLists.txt` builds the test support — the fake transport,
the simulated ExtAuth authenticator, `crypto_ref` (behind
`EHEM_TEST_SUPPORT_CRYPTO_REF`) and the header-only fixtures — as the target
`ehem_test_support`, alias **`ehem::test-support`**, whenever
`EHEM_BUILD_TEST_SUPPORT` is on (default: `BUILD_TESTING`). It PUBLIC-includes
`tests/support` and `src/` (the hidden seams: `ehem_auth_test_set_clock`,
`ehem_auth_test_set_kdf_iters`, `ehem_ext_test_set_poll_interval`,
`ehem_crypto_test_force_mismatch`) and PUBLIC-links the static SDK, so a test
that lists it alone reaches the hidden symbols. A project that adds this
repository with `add_subdirectory` (encedo-hem-tool does, for its tests) sets
`BUILD_TESTING OFF`, `EHEM_BUILD_SHARED OFF` and `EHEM_BUILD_TEST_SUPPORT ON`
as normal variables first (REQ-BUILD-011).

`subdir_consumer` (label `unit`, `tests/consumer/check_subdir_consumer.cmake`)
proves that shape on every leg: it configures `tests/consumer/subdir/` — a
scratch project doing exactly that, with `EXCLUDE_FROM_ALL` — with the
build's generator, compiler, backend and prefix path, checks that the SDK
brought no test and no program target along, builds the consumer (it links
`encedo-hem::encedo-hem-static` + `ehem::test-support`, calls a seam and drives
one request through the fake transport) and runs it.

### Release-job helpers

`tests/release/tls-probe` (built with `BUILD_TESTING`, not a CTest) makes one
request to a URL under a given CA file and prints the SDK's verdict —
`rc=… tls_expired=… detail=…`. `scripts/release/check-expired-classifier.sh`
drives it against local endpoints serving an expired and a not-yet-valid
leaf, under both TLS backends of the release builds (REQ-NET-005,
REQ-BUILD-010).

## Running integration tests

Integration tests talk to a real Encedo HEM on firmware **1.3.x** — from
SDK 2.0.0 a virtual HEM during development, a physical one for the final
validation. They are **skipped** (reported by CTest as *Skipped*, not failed)
whenever `EHEM_TEST_URL` is unset — so a plain `ctest` stays green on machines
and CI without a device.

### Against the virtual HEM (the M14 default)

```sh
./dev test it --virtual          # integration label
./dev test all --virtual         # unit + integration
```

`--virtual` takes `VIRTUAL_EHEM_URL` and `VIRTUAL_EHEM_PASSPHRASE` from the
environment, else from the git-ignored `./hem.env` (each one: `./hem.env` is
sourced when either is missing, and a value already in the environment wins),
and exports them as `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` for the run —
overriding values already set, with a warning. It names the target on stderr
(`target: virtual HEM <url>`), never the passphrase, and refuses to run when
`VIRTUAL_EHEM_URL` is in neither place. Every other `EHEM_TEST_*` variable
passes through unchanged, so `./dev` warns when `EHEM_TEST_CACERT`,
`EHEM_TEST_INSECURE` or `EHEM_TEST_HOSTNAME` is set (from the environment or
`./hem.env`): it then applies to the virtual HEM too — unset it when it
describes another target. It combines with `-d`,
`--reboot-each` and `--openssl`; `./dev test ut --virtual` is a usage error.
Without `--virtual`, `./dev test it` uses `EHEM_TEST_URL` from the
environment or `./hem.env` as before — the firmware gate below refuses a
target that is not on 1.3.x.

`./dev` retries a failed test (`EHEM_TEST_REPEAT`, the number of attempts per
failing test, default 3 — ctest `--repeat until-pass:<n>`). It paces requests
only when `EHEM_TEST_PACE_MS` is set (milliseconds before each request); the
150 ms default that answered the fw 1.2.2 load stall was dropped on 2026-12-13
(STEP-M14-311: the physical 1.3.1 device ran the suite unpaced without a
stall). `EHEM_TEST_REPEAT=1`
shows flakes instead of hiding them; record runs use it. The live tests sweep
and create `EHEMTEST` keys on the module, so never run two live suites against
one module at the same time.

### Against any device

```sh
export EHEM_TEST_URL="https://<device-host>"     # required — enables the suite
export EHEM_TEST_PASSPHRASE="..."                 # the authenticated tests

# TLS trust for the device certificate (pick one; default is system trust):
export EHEM_TEST_INSECURE=1                       # skip verification (lab only)
# or
export EHEM_TEST_CACERT=/path/to/device-ca.pem    # verify against this CA/cert

ctest --test-dir build -L integration --output-on-failure
```

| Variable | Meaning |
|---|---|
| `EHEM_TEST_URL` | device base URL; unset → every live test skips (exit 77), no request |
| `EHEM_TEST_PASSPHRASE` | login passphrase; unset → the authenticated tests skip |
| `EHEM_TEST_INSECURE=1` / `EHEM_TEST_CACERT` | TLS trust (also used by the firmware gate's probe) |
| `EHEM_TEST_PACE_MS` | client-side request pacing (REQ-NET-006) |
| `EHEM_TEST_HOSTNAME` | the host name the device is configured with, when the run wants it checked (REQ-TEST-009) |
| `EHEM_TEST_ANY_FIRMWARE=1` | disable the firmware gate (REQ-TEST-008) |
| `EHEM_TEST_REBOOT_EACH=1` | reboot the device before each test binary (REQ-TEST-005; `./dev test it --reboot-each`) |
| `EHEM_ALLOW_DISRUPTIVE=1` | run the `disruptive` tests (below) |
| `EHEM_TEST_DISPOSABLE=1` | run the `disposable` tests — exactly `1`, and only against a loopback module the run created (REQ-TEST-010, below) |
| `EHEM_TEST_KDF_ITERS` | the client-side PBKDF2 count of every init and sign-in of the SDK's own live tests and of `playground_init`, instead of REQ-AUTH-001's 600 000 (REQ-BUILD-012 rev 4) — only for a virtual HEM **initialised at the same count** (the module keeps only the public key its init derived): the live CI job sets `1000`; `./dev`, the `unit` legs and release.yml never set it. ASCII decimal digits, 1..4294967295, else exit 1 before any request; when set, the firmware gate also requires a `-sim` firmware (exit 1, nothing signed in) unless `EHEM_TEST_ANY_FIRMWARE=1` switches the gate off. encedo-hem-tool's suites ignore it (below) |

The gating and device-context setup live in
`tests/support/integration_env.h` (one helper, not copy-pasted per test;
encedo-hem-tool's live suites include it from their SDK submodule):
`ehem_require_test_url()` performs the skip, the firmware gate and the
optional reboot, in that order; `ehem_test_ctx()` builds a context from the
environment. Its KDF hook (`EHEM_TEST_KDF_ITERS`) is compiled only where the
build defines `EHEM_TEST_KDF_SEAM` — every target of `tests/integration`,
`tests/disruptive` and `tests/disposable`, which therefore link the static
SDK: the hook declares and calls the hidden seam
`ehem_auth_test_set_kdf_iters`, which the shared library does not export
(no `src/` header — the public-API tests link the static SDK target itself,
whose include path is `include/` only; the internal-linking ones link
`ehem_test_support` as before; so no live test runs on the shared library,
whose exports the `export_symbols` and `consumer_interface` gates check).
encedo-hem-tool's suites include the header without the macro and see it as
before.

**Firmware gate (REQ-TEST-008).** Before anything else talks to the device,
every live binary reads `GET /api/system/version` (no token, any device
state, plain HTTP allowed) and logs the reported `fwv` on stderr. It goes on
only when the last `v<major>.<minor>.<patch>` token of `fwv` — optionally
followed by a `-suffix` — has major 1 and minor 3: `Encedo nGINE FW v1.3.1`,
`… v1.3.1-DIAG-DEBUG` and the virtual HEM's `… v1.3.1-sim` pass;
`… v1.2.2-DIAG` or `… v1.4.0` end the test with **exit 1** (a failure, not a
skip) and

```
[firmware-gate] target firmware "Encedo nGINE FW v1.2.2-DIAG" is not 1.3.x — the encedo-hem 2.x live suite refuses it (EHEM_TEST_ANY_FIRMWARE=1 overrides)
```

An unreachable target or a failed version GET is exit 1 as well, with the
`ehem_rc` and the transport detail. The probe runs with the SDK's automatic
check-in recovery off, so an expired device certificate is such a failure too
(with a hint): the gate never starts a check-in, which would send the device
a mutating request before its firmware is known — refresh the certificate
with a check-in first, or set `EHEM_TEST_ANY_FIRMWARE=1` for a target known to
be on 1.3.x. That one unauthenticated, read-only GET is the only request a
refused run sends. `EHEM_TEST_ANY_FIRMWARE=1` prints
`[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE` and skips the probe. The
gate is deliberately stricter than `ehem_system_check_firmware()`: a later
minor is a contract this suite has not been checked against. With
`EHEM_TEST_KDF_ITERS` set, the same read must also report a firmware ending
in `-sim`, else exit 1 before any sign-in (`[firmware-gate]
EHEM_TEST_KDF_ITERS is set, but the target firmware "…" is not a -sim
build …`), so a physical device does not receive a run of sign-ins with a
wrongly derived key; `EHEM_TEST_ANY_FIRMWARE=1` switches the whole gate off,
this check included.

**No device identity (REQ-TEST-009).** A live test asserts nothing about the
device that the device has not reported in the same run: no host name pin,
no key inventory beyond its own `EHEMTEST` keys, no build variant (PPA / EPA,
DIAG, bootloader fields), no firmware patch level or suffix, no clock offset.
A host name is compared only with `EHEM_TEST_HOSTNAME` when that is set —
`test_config_live` compares the configured `hostname` with it,
`test_checkin_live` checks a harvested certificate's CN against it (else
against the name the device's config reports in the same run) by the
device's own rule (exact, or a wildcard as the whole left-most label). The
expected name is never derived from `EHEM_TEST_URL`: the virtual HEM is
reached through a front end, and a device can be addressed by IP.

`tests/integration/` holds one `test_*_live.c` per area — system and
check-in, auth and config, key management, every crypto operation, ExtAuth
and the notification broker, the logger; each names the REQs it verifies in
its header. (hem-tool's live tests moved to encedo-hem-tool with the tool.)
How the virtual HEM and the OpenAPI 1.3.1 differ, and the 2026-11-26
baseline of this suite, is logged in
[docs/FW-1.3.1-DIFFERENCES.md](../docs/FW-1.3.1-DIFFERENCES.md).

**Reboot-each (REQ-TEST-005).** `EHEM_TEST_REBOOT_EACH=1` (or
`./dev test it --reboot-each`) reboots the device once at the start of every
live binary and waits — bounded at 180 s / 180 status probes — until it
answers again; it needs the passphrase and fails fast when the device does
not come back. It began as the mitigation for the fw-1.2.2 unit's stalls
(its watchdog was disabled); firmware 1.3.1 arms a 16 s watchdog, so on 1.3.x
it is an opt-in diagnostic for ruling out accumulated device state. A reboot
invalidates every bearer token on the module: never use it against a module
another run or person shares. The firmware gate runs first, so a non-1.3.x
target is never logged into or rebooted.

## Running disruptive tests

Disruptive tests mutate and **reboot** the device, so they carry a second gate
on top of `EHEM_TEST_URL`: `EHEM_ALLOW_DISRUPTIVE=1`. Without it they skip (exit
77, no request), and they are excluded from `-L integration`. The helper
`ehem_require_disruptive()` (in `integration_env.h`) enforces both gates and
then runs `ehem_require_test_url()` — the firmware gate applies to them too.

```sh
./dev test it -d --virtual        # integration + disruptive on the virtual HEM
# or by hand:
export EHEM_TEST_URL="https://<device-host>"
export EHEM_TEST_PASSPHRASE="..."
EHEM_ALLOW_DISRUPTIVE=1 ctest --test-dir build -L disruptive --output-on-failure
```

The four disruptive tests and why each is gated (firmware 1.3.x):

| Test | REQ | Why disruptive |
|---|---|---|
| `test_storage_live` | REQ-SYS-010 | a successful unlock exposes the disk to whatever host the device's USB port is attached to (a virtual HEM has none). The 1.2.2 reason — the handlers read an uninitialised pointer — is fixed in 1.3.1 (KNOWN-ISSUES history) |
| `test_notify_register_live` | REQ-AUTH-008 | a broker pairing registration that stays dangling in the cloud |
| `test_defrag_start_live` | REQ-SYS-017 | the key-storage reclaim request: when the module has something to reclaim it **reboots** and rewrites its key storage — every token of every user ends; the test waits for the restart and checks that its `EHEMTEST` key keeps its KID and label |
| `test_reboot_live` | REQ-SYS-005 | `ehem_system_reboot()` **reboots** the module — every token of every user ends. The test waits for the new instance (a down gap, or an uptime below the one read before: the virtual HEM swaps the boot in inside the reboot request), bounded at 180 s / 180 status probes, then makes an authenticated call on the same context, which succeeds only through the transparent re-login (the virtual HEM has no clock after a reboot: with `trusted_ts` on, the init default, that login goes through the SDK's RTC check-in); it prints the timings. `RUN_SERIAL`: never beside another test under `ctest -j` |

To run one of them alone, call its binary with `EHEM_ALLOW_DISRUPTIVE=1`
(`./dev test it -d` runs all four). The keygen matrix
(`test_keygen_matrix_live`, REQ-TEST-004) was the fifth until 2026-12-13: it
reproducibly stalled the fw 1.2.2 unit, not the physical 1.3.1 device
(STEP-M14-310), and runs in `integration` since (REQ-TEST-004 rev 6). Device wipe and initialisation are not
in this label: against a hosted or physical module they are attended only,
and their live tests are the `disposable` class below, which runs only
against a module the run itself created (REQ-TEST-007 rev 3). hem-tool's
`cert-install` live test moved to encedo-hem-tool with the tool.

> Disposable-device policy (ARCHITECTURE.md §9): from M3, tests that create
> keys must use the `EHEMTEST` label prefix and must never touch the protected
> set (device TLS material, paired phone authenticators).

## Running disposable tests

`tests/disposable/` holds the live tests of device wipe and device
initialisation (label `disposable`): `test_wipe_classic_disposable` and
`test_wipe_factory_disposable` each read the module's personalisation,
wipe it (`EHEM_WIPE_CLASSIC` / `EHEM_WIPE_FACTORY`), wait until it reports
itself uninitialised, probe the uninitialised module on contexts that never
logged in (`ehem_random` without a token; `ehem_hpke_seal` to a public key
→ 409; `ehem_device_init` before the check-in → `EHEM_ERR_DEVICE` / 403
"device RTC not set"), check in, re-initialise it with the same passphrase,
policy, user and host name, and verify (the policy read back, a second init
→ `EHEM_ERR_STATE` / 409). The factory test also prints the `https` member
of the status read over `http://`. Both leave the module initialised as they
found it, so their order does not matter.

They destroy the module's identity, so they are for a module **the run
itself created** — the live CI job's, or one you start on your own machine
(below) — never the hosted virtual HEM or a physical device. Before its
first request each test passes the guard of `tests/support/disposable_env.h`
(REQ-TEST-010), else it skips (exit 77, no request) and names the failed
condition on stderr (`[disposable-guard] skipped: …`):

- `EHEM_TEST_DISPOSABLE` is exactly `1` (`0`, `yes`, `true`, `1 ` refuse);
- the **host of `EHEM_TEST_URL`, as libcurl's URL parser returns it**
  (`curl_url`, the parser behind the SDK's requests) is a loopback host:
  `127.0.0.1`, `[::1]`, `localhost`, or a name ending in `.localhost`
  (ASCII case-insensitive; `test.localhost` is the playground module).
  Everything else is refused — another address, a trailing dot
  (`localhost.`), the bare `.localhost`, names that only contain a loopback
  name (`x.localhost.evil`), and URLs whose host is elsewhere: userinfo
  (`https://localhost:x@evil/` is host `evil`), query or fragment
  (`https://evil?.localhost`). Numeric IPv4 spellings libcurl turns into
  `127.0.0.1` (`127.1`) pass. libcurl resolves `localhost` and
  `*.localhost` itself, without `/etc/hosts` or DNS;
- no proxy variable applies to that host: when `http_proxy`, `HTTP_PROXY`,
  `https_proxy`, `HTTPS_PROXY`, `ALL_PROXY` or `all_proxy` is set and
  non-empty, `no_proxy` (or, when that is unset, `NO_PROXY`) must cover the
  host — the whole value `*`, or a comma-separated entry equal to the host
  or a domain suffix of a host name (`localhost` covers `test.localhost`;
  `::1` covers `[::1]`; an address only exactly). Blanks around an entry
  are fine; an entry with a blank inside ends the list, uncovered
  (`foo bar,localhost` covers nothing): libcurl 8.9 and later — the CI
  runner's, MSYS2's — stop reading the list there and send the request to
  the proxy, older libcurl splits at the blank; the guard trusts neither.

Then one unauthenticated version read must report a firmware ending in
`-sim` (a physical device forwarded to a loopback port is refused there —
skip 77; a failed read is exit 1; `EHEM_TEST_ANY_FIRMWARE` does not switch
it off), then the usual `ehem_require_test_url()` (the firmware gate). The
guard's pure functions have a unit test (`test_disposable_guard`) that also
pins the libcurl parser facts the rule relies on, so a libcurl change shows
up on every CI leg. `EHEM_TEST_PASSPHRASE` is required (unset → skip).

```sh
# against a module you started yourself on this machine (see "Live tests in CI")
EHEM_TEST_URL=https://test.localhost EHEM_TEST_CACERT=<caddy root.crt> \
EHEM_TEST_PASSPHRASE="..." EHEM_TEST_DISPOSABLE=1 \
  ctest --test-dir build -L disposable --output-on-failure
```

Both tests are `RUN_SERIAL`: under `ctest -j` / `CTEST_PARALLEL_LEVEL` no
other test runs beside them. They must run after every other live label —
they wipe the module — and CTest keeps the declaration order only in a
serial run: a plain serial `ctest` runs them last (`tests/disposable` is
added last), a parallel one does not guarantee it, so run them in a
`ctest -L disposable` of their own after the others, as the CI job does.

## Live tests in CI

`.github/workflows/ci.yml` has a job `live` (REQ-BUILD-012; ARCHITECTURE
§1, §9) besides the `unit` legs:

- **When:** only on `workflow_dispatch` and on pushes of `v*` tags
  (release candidates and releases); every other push and every pull
  request shows it as skipped. Dispatch it from Actions → CI → Run workflow
  → the branch, or `gh workflow run ci.yml --ref <branch>` (the branch's own
  copy of ci.yml is used). The workflow-level concurrency group includes the
  event name, so a later push to the branch does not cancel a dispatched
  run.
- **What:** Linux (`ubuntu-latest`), gcc and wolfSSL, one leg per device
  policy `0x0` and `0x7`. Each leg checks out
  [hem-playground](https://github.com/encedo/hem-playground) at the commit
  pinned in the file, generates its `.env` (session secret, data key, a
  self-signed P-256 attestation pair), stops unless the resolved Compose
  model publishes on `127.0.0.1` only (Caddy's ports, nothing else, no host
  networking), builds and starts it with Docker Compose, takes Caddy's local
  root as `EHEM_TEST_CACERT`, and reaches the module as
  `https://test.localhost`. The job's `env:` sets `EHEM_TEST_KDF_ITERS:
  '1000'` (below). It generates a passphrase into a 0600 file
  under `$RUNNER_TEMP` (masked, never in `$GITHUB_ENV` or a log),
  initialises the fresh module with `tests/disposable/playground_init`
  (`--policy <leg>`; the guard above, the check-in a fresh module needs,
  the init, the format wait, the policy read back; it refuses a module that
  is already initialised), then runs `ctest -L integration`, `ctest -L
  disruptive` (`EHEM_ALLOW_DISRUPTIVE=1`) and `ctest -L disposable`
  (`EHEM_TEST_DISPOSABLE=1`) — one attempt per test, each label a step that
  runs even when the one before failed and that also fails when a test of
  its label skipped (ctest exits 0 on a skip; the job sets every variable
  the live tests need, so a skip means a test did not run) — and removes
  the module (`docker compose down -v`) and the generated files.
- **What it contacts:** github.com (the checkouts), Docker Hub
  (`node:24-alpine`, `redis:7.4-alpine`, `caddy:2.10-alpine`), the Alpine
  package mirror (the image's `openssl`), the Ubuntu archive (the SDK's
  dependencies) and `api.encedo.com` — the init's check-in and every
  cloud-contacting test (`test_checkin_live`, `test_notify_session_live`,
  the disruptive `test_notify_register_live`, the check-ins after
  `test_defrag_start_live`'s restart, after `test_reboot_live`'s reboot
  and after each disposable wipe). No
  repository secret, no hosted module, no physical device.
- **What it records:** the playground commit, the resolved digests of the
  three base images and the app image's `openssl` package version (the
  commit pins the playground's code only; its images float), and the step
  timings — in the job summary.
- **What it uploads:** per leg the ctest logs only
  (`ctest-logs-policy-<policy>`, 7 days) — after a step that searches them
  for the passphrase (a fixed-string match) and fails the job, uploading
  nothing, on a hit.
- **The KDF count** (REQ-BUILD-012 rev 3): `playground_init` initialises
  the module, and every live test signs in, with PBKDF2-HMAC-SHA256 at
  `EHEM_TEST_KDF_ITERS` = 1000 rounds instead of REQ-AUTH-001's 600 000
  (the hidden seam `ehem_auth_test_set_kdf_iters`, applied by the harness
  once per process before the first request; `test_auth_live`'s own raw
  derivation uses the same count). That works because the module stores
  only the X25519 public key its init derived: init and sign-ins agree as
  long as they use one count, and the module is the job's own. Only the
  job sets it — `./dev`, the `unit` legs and release.yml never do — and
  with it set the harness refuses a firmware that is not a `-sim` build
  (exit 1 before any sign-in; the helper's own `-sim` read refuses with
  exit 2), a malformed value before any request, so a physical device
  does not receive a run of wrong-key sign-ins (`EHEM_TEST_ANY_FIRMWARE=1`
  switches the harness's gate off, this check included).
  The 600 000-round derivation stays proven by `test_auth.c`'s byte-exact
  fixture test (every leg), by `./dev` runs on the hosted module and by the
  physical run (STEP-M14-310). It removes the client's ~0.56 s per sign-in,
  about 350 sign-ins per leg.
- **Timeouts:** the job 45 min; each live test its CTest `TIMEOUT` (below).
- **Windows:** no live leg (the playground is Linux containers); the
  Windows legs and the other Linux legs run `-L unit` only.

`tests/unit/check_ci_workflow.cmake` (CTest `ci_workflow`, label `unit`)
checks those rules on ci.yml and release.yml as text on every leg: only
`live` runs a live label or sets `EHEM_TEST_URL` (to
`https://test.localhost`), its `if:`, runner, matrix (the `policy:` line
only — no `include:` / `exclude:`), pinned playground commit, permissions,
step order, the skip check of each label's step, variables (the KDF count
only in the live job's own `env:`, a count of 1..4294967295, nowhere else —
release.yml included), upload path
and leak gate, the concurrency group, no `secrets` context (in any form),
no `if:` that starts with an unquoted `!` (write `${{ !cancelled() }}` — a
bare `!` is a YAML tag).

**Replay it locally** before a workflow change is pushed (no `./dev`
command for it yet — a BACKLOG candidate): on a Linux host with Docker,
clone hem-playground at the pinned commit (its `manager` submodule over
HTTPS), write the `.env` as the job does, `docker compose up -d` (it binds
`127.0.0.1:80` and `:443`), copy Caddy's root
(`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .`),
then with every other `EHEM_*` variable unset:

```sh
(   # a subshell: none of these variables outlives the replay
  export EHEM_TEST_URL=https://test.localhost EHEM_TEST_CACERT=$PWD/root.crt
  export EHEM_TEST_PASSPHRASE="$(openssl rand -base64 24)" EHEM_TEST_PACE_MS=0
  export EHEM_TEST_KDF_ITERS=1000   # the init and every sign-in: one count
  EHEM_TEST_DISPOSABLE=1 ./build/tests/disposable/playground_init --policy 0x7
  ctest --test-dir build -L integration --output-on-failure
  EHEM_ALLOW_DISRUPTIVE=1 ctest --test-dir build -L disruptive --output-on-failure
  EHEM_TEST_DISPOSABLE=1 ctest --test-dir build -L disposable --output-on-failure
)
docker compose down -v -t 1      # the module and Caddy's CA go with it
```

A fresh module per policy: the policy is set once at init, and so is the
KDF count — a module initialised at one count accepts sign-ins at that
count only, so keep `EHEM_TEST_KDF_ITERS` the same for the helper and every
`ctest` call (or unset for all of them). The job runs
unpaced (`EHEM_TEST_PACE_MS=0`, which is also `./dev`'s default since
2026-12-13: the 150 ms pace answered a fw 1.2.2 device stall that neither the
playground nor the physical 1.3.1 device shows); unpaced, a leg's tests
take about 8 minutes instead of about 13 (measured locally 2026-11-29). Most
of the rest was sign-ins: the client's PBKDF2 (600 000 rounds, ~0.56 s on the
dev host) — 1000 rounds since REQ-BUILD-012 rev 3 — and the module's 500 ms
sign-in delay, about 350 sign-ins per run.

### Live-test timeouts

Every `integration`, `disruptive` and `disposable` test carries a CTest
`TIMEOUT` property of `EHEM_LIVE_TEST_TIMEOUT` seconds (a cache variable,
default 300; unit tests keep CTest's default). The slowest binary took
101 s on the hosted virtual HEM and 72 s on a local one, and `./dev test
it`'s `until-pass` retries get the limit per attempt. CTest applies
`ctest --timeout` only to tests without the property, so a slower target —
a slower device than the ones measured — needs a configure with a larger
value: `cmake -B build -DEHEM_LIVE_TEST_TIMEOUT=900`. (The 24-type
`test_keygen_matrix_live` took 45-49 s on the physical 1.3.1 device,
STEP-M14-310.)
