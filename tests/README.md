# Tests

CTest labels partition the suites (ARCHITECTURE.md §9):

| Label | What | When it runs |
|-------|------|--------------|
| `unit` | Offline, fake transport, no network | Every build, both platforms, CI |
| `integration` | Real HEM device (firmware 1.3.x) over HTTPS | Only when `EHEM_TEST_URL` is set (REQ-TEST-002); a target not on 1.3.x fails the firmware gate (REQ-TEST-008) |
| `disruptive` | Mutates device availability/state (reboot / firmware) | Never automatically; needs `EHEM_TEST_URL` **and** `EHEM_ALLOW_DISRUPTIVE=1` |
| *(none — attended-only)* | Device wipe and device initialisation (`ehem_system_wipeout`, `ehem_device_init`; encedo-hem-tool's commands over them likewise) | **No CTest at all**, not even `disruptive` (REQ-TEST-007, user decision 2026-10-07): attended runs only, recorded in the owning REQ and step; their fake-transport unit tests still run under `unit` |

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
(REQ-API-007) and `tests/release/tls-probe`. The Linux legs run on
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
failing test, default 3 — ctest `--repeat until-pass:<n>`) and paces requests
(`EHEM_TEST_PACE_MS`, default 150 ms). `EHEM_TEST_REPEAT=1`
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

The gating and device-context setup live in
`tests/support/integration_env.h` (one helper, not copy-pasted per test;
encedo-hem-tool's live suites include it from their SDK submodule):
`ehem_require_test_url()` performs the skip, the firmware gate and the
optional reboot, in that order; `ehem_test_ctx()` builds a context from the
environment.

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
minor is a contract this suite has not been checked against.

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
| `test_keygen_matrix_live` | REQ-TEST-004 | 24 key types created and deleted in one run — long (ML-KEM / ML-DSA key generation is slow) and every delete adds a deleted record to the append-only key store (KNOWN-ISSUES); kept here until the physical 1.3.1 device has run it (STEP-M14-310), because it reproducibly stalled the fw-1.2.2 unit |
| `test_defrag_start_live` | REQ-SYS-017 | the key-storage reclaim request: when the module has something to reclaim it **reboots** and rewrites its key storage — every token of every user ends; the test waits for the restart and checks that its `EHEMTEST` key keeps its KID and label |

To run one of them alone, call its binary with `EHEM_ALLOW_DISRUPTIVE=1`
(`./dev test it -d` runs all four). Device wipe and initialisation have no
live test at all (attended-only, REQ-TEST-007), not even here. hem-tool's
`cert-install` live test moved to encedo-hem-tool with the tool.

> Disposable-device policy (ARCHITECTURE.md §9): from M3, tests that create
> keys must use the `EHEMTEST` label prefix and must never touch the protected
> set (device TLS material, paired phone authenticators).
