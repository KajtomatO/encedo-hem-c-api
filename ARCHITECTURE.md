# encedo-hem-c-api — Architecture

This document defines **what** is being built and the decisions that shape
it. How the work is tracked — requirements, steps, traceability, change
management — is defined in
[REQUIREMENTS-MANAGEMENT.md](REQUIREMENTS-MANAGEMENT.md).

## [TLDR]

**Purpose:** A portable C client library (the "Encedo HEM C SDK") that gives
native applications — first among them the encedo-pkcs11 module — complete,
typed access to the Encedo HEM network cryptographic device over its
REST/HTTPS API, from a simple connection test (MVP) up to full coverage of
the encedo-hem-api-doc spec.

**Core components:**

- **Public API** (`include/ehem/*.h`) — context-based (`ehem_ctx`), no
  global state; typed C structs in/out; one error enum whose values
  distinguish every condition the PKCS#11 backend must map (user rejection
  vs. confirm timeout vs. expired credential vs. scope denied vs. network
  failure vs. device unreachable).
- **Auth / session engine** — implements the eJWT challenge–response:
  GET challenge → derive user key from passphrase (PBKDF2-HMAC-SHA256,
  `eid` as salt, parameters as used by Encedo Manager — the authoritative
  reference for the auth flow) → X25519 ECDH against the device's session
  public key →
  HMAC-SHA256-signed JWT → bearer token; caches tokens per scope with
  expiry, refreshes silently before expiration. Mobile-app confirmation
  flow is a late milestone but the session design reserves room for it
  (blocking wait with caller timeout).
- **Protocol bindings** — one module per API group mirroring the doc repo
  (`auth`, `keymgmt`, `crypto`, `system`, `logger`, `storage`): builds
  request JSON, parses response JSON into caller-owned structs, maps HTTP
  and device error codes.
- **Transport** — HTTPS via libcurl, hidden behind a small function-pointer
  interface (vtable); unit tests inject a fake transport and never touch
  the network.
- **Examples and the CLI** — `examples/status.c` and `examples/sign.c` are
  the SDK's runnable examples (public API only, compiled with the SDK,
  REQ-API-007). `hem-tool`, the full command-line client, is a thin consumer
  of the public API in its own repository since 1.2.1 —
  [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool), built on
  the SDK's published static package (user decision 2026-10-27, M13); until
  then it was built and released here, with the protected-key policy
  mirrored from the Python `wipe_keys.py` (§8).
- **Test suites** — unit (fake transport, no device), integration (real
  device, enabled by env/config — runs on the development machine where a
  HEM is available now; CI gains a device later and only then enables the
  integration label), and a *disruptive* suite (reboot, firmware) that is
  never run automatically.

**Technology choices:**

- **Language:** C99 — maximum portability across Linux/Windows/macOS and
  friction-free consumption by the PKCS#11 module (also plain C).
- **Build:** CMake + CTest — the de-facto cross-platform standard for C;
  one build system for all three targets; CTest labels separate
  unit / integration / disruptive suites.
- **HTTP/TLS:** libcurl — ubiquitous, portable, mature TLS handling on all
  three platforms; wrapped behind the transport vtable so it never leaks
  into the API.
- **Crypto:** wolfSSL (wolfCrypt) — user decision 2026-07-15; provides
  X25519, HMAC-SHA256, SHA-256, PBKDF2 and RNG for the eJWT flow, and can
  also serve as libcurl's TLS backend. No other crypto library is needed.
- **JSON:** cJSON, vendored (MIT, two files) — no extra system dependency
  for a small, stable need.
- **Unit tests:** CMocka — pure C, cross-platform, built-in mocking.
- **CI:** GitHub Actions — build + unit tests on Linux and Windows from
  day one; integration tests run locally against the dev-machine HEM until
  CI gets device access (user decision 2026-07-15). M10 added a release
  workflow (artifacts on every push to `main`, GitHub Releases on `v*`
  tags — user decisions 2026-10-07/09); since M13 it publishes the SDK
  library packages only — the static one on OpenSSL, the shared one on a
  dynamically linked wolfSSL that ships as its own asset — 8 assets
  (REQ-BUILD-010); hem-tool is released from encedo-hem-tool.

**Data flow:** application calls a typed function (e.g. `ehem_key_list`) →
session engine ensures a valid bearer token for the required scope
(challenge → KDF → ECDH → signed eJWT → token, from cache when fresh) →
protocol binding serializes the request → transport performs the HTTPS
call → response JSON is parsed into C structs owned by the caller →
failures map to the error enum with HTTP/device detail retrievable from
the context.

**Key architectural decisions:**

- **Written from scratch under MIT** — consumer requirement (HEM-GEN-3 in
  the pkcs11 extract); no code copied from GPL PKCS#11 implementations.
- **Context handle, no globals** — encedo-pkcs11 needs one connection per
  slot (multiple HEMs in one process); also what makes the library testable.
- **Synchronous, blocking API in 1.x** — the primary consumer (PKCS#11) is
  synchronous; mobile-confirm waits take a caller-supplied timeout. State
  is organized so a lock around each context can be added later without
  redesign (mirrors HEM-GEN-5).
- **Transport injection instead of HTTP mocking** — the vtable seam makes
  every protocol/auth test runnable offline and keeps libcurl swappable
  (e.g. WinHTTP later, if ever needed).
- **Ship static and shared library variants** — a PKCS#11 module gets
  loaded into arbitrary host processes, so the static variant with hidden
  internal symbols is the safe embedding path; shared for normal apps.
- **Dangerous operations are API-complete but test-gated** — reboot and
  firmware endpoints ship, their tests exist, but run only on explicit
  opt-in (goal.txt requirement); never in the default suite or CI.
- **Public prefix `ehem_`** — `hem_` is already taken by the PKCS#11
  backend seam (`hem.h`) that will be implemented *on top of* this SDK;
  distinct prefixes keep the two layers unambiguous in one process.

## 1. Decisions (fixed)

<!-- Decisions already made and not up for re-litigation. REQs cite these. -->

- **C99** — maximum compiler reach (GCC, Clang, MinGW) and zero friction
  for the plain-C PKCS#11 consumer.
- **MIT license, written from scratch** — consumer requirement
  (HEM-GEN-3); no code derived from GPL PKCS#11 implementations.
- **Artifact name `encedo-hem`, symbol prefix `ehem_`** (user decision
  2026-07-15) — `libencedo-hem.so` / `libencedo-hem.dll`, CMake target
  `encedo-hem::encedo-hem`, pkg-config `encedo-hem`; the `ehem_` prefix
  avoids collision with the `hem_*` seam inside encedo-pkcs11.
- **CMake (≥ 3.20) + CTest** — one cross-platform build; CTest labels
  (`unit`, `integration`, `disruptive`) partition the suites.
- **libcurl for HTTPS** — mature, portable; isolated behind the transport
  vtable so it never appears in public headers.
- **wolfSSL (wolfCrypt) for crypto primitives** (user decision 2026-07-15)
  — X25519, HMAC-SHA256, SHA-256, PBKDF2, RNG; may also serve as libcurl's
  TLS backend where we build libcurl ourselves.
- **wolfSSL is never statically bundled into a published package** (user
  decision 2026-10-09; licensing — wolfSSL is GPLv2-or-later/commercial):
  the published `-shared` library package (until 1.2.1 the hem-tool
  binaries too) links wolfSSL dynamically, and the
  shared wolfSSL ships as a separate asset with its license text, its build
  configuration and the corresponding source; static packages use a
  different library — **OpenSSL 3.x** (user decision 2026-10-12, M12;
  Apache-2.0; release pin on the 3.5 LTS line — 3.0 LTS reached end of
  life 2026-09-07), selected by a build-time crypto backend switch with
  wolfSSL the default. libcurl (permissive curl license) may be compiled
  in.
- **PBKDF2-HMAC-SHA256 as the login KDF, per Encedo Manager** (user
  decision 2026-07-15: Encedo Manager is the authoritative auth-flow
  reference; corrected 2026-10-06) — 600 000 iterations, 32-byte output,
  salt = the challenge `eid` string. The Manager (`assets/build.js`), the
  HEM API test suite and the python client all derive this way. **Argon2
  is not supported** (user decision 2026-10-05). Earlier revisions of this
  document attributed an Argon2 derivation to the Manager and planned a
  vendored phc-winner-argon2; that came from legacy Manager files the
  current Manager does not run, and the library was never vendored.
- **Vendored cJSON** — small, stable, MIT; avoids a system dependency.
- **CMocka for unit tests** — pure C, cross-platform, mocking built in.
- **Windows toolchain: MinGW / MSYS2** (user decision 2026-07-15) — GCC on
  Windows, closest to the Linux build; MSVC support may be added later if
  a consumer needs MSVC-ABI artifacts. MSYS2 environment **UCRT64** (user
  decision 2026-10-10 — MSYS2 and setup-msys2 deprecated MINGW64): the same
  GCC, linked against the Universal C Runtime instead of msvcrt, so
  published Windows binaries need Windows 10 / Server 2016 or later (older
  Windows: update KB2999226).
- **Integration-test device policy: disposable** (user decision
  2026-07-15) — the dev-machine HEM is a pure test device; tests may
  create and delete anything **except** the device's own TLS material and
  paired authenticators (the protected set).
- **Synchronous API in 1.x; context-based, no global state** — matches the
  PKCS#11 consumer; state layout must allow adding a per-context lock
  later without redesign (mirrors HEM-GEN-5).
- **The SDK reads no config files** — URL, credentials, timeouts arrive as
  API parameters. Config-file handling (e.g. `encedo-pkcs11.conf` per
  HEM-CFG-2/3) is the consumer's job; hem-tool (encedo-hem-tool) uses CLI arguments and
  environment variables.
- **Dangerous operations ship API-complete but test-gated** — reboot and
  firmware-upgrade functions exist and have tests, but those tests run
  only on explicit opt-in, never by default, never in CI (goal.txt).

## 2. Context & constraints

The **Encedo HEM** is a network cryptographic device (hardware encryption
module) addressed by URL and driven over a REST/HTTPS API of roughly 50
endpoints in six groups: `auth`, `keymgmt`, `crypto`, `system`, `logger`,
`storage`. Authentication is a custom **eJWT** challenge–response: the
client derives an X25519 keypair from the user passphrase
(PBKDF2-HMAC-SHA256, device `eid` as salt), performs ECDH against the
device's per-challenge session
key, and submits an HMAC-SHA256-signed JWT; the device returns a scoped
bearer token with a TTL. Every subsequent call carries the token in the
`Authorization` header. Some operations require narrower, per-key scopes.

Keys on the device carry an immutable 16-byte **KID**, a **LABEL**
(user-facing ASCII), and a **DESCR** (≤ 64-byte opaque, mutable,
prefix-searchable blob). Supported key types span ECDSA/ECDH (secp256r1/
384r1/521r1/256k1), Ed25519/Ed448, X25519/X448, AES-128/192/256, HMAC
(SHA-2/SHA-3), ML-KEM 512/768/1024, and ML-DSA 44/65/87.

Constraints that shape the design:

- **The primary consumer is encedo-pkcs11.** Its backend seam (`hem.h`)
  and requirements document (`requirements/start_point/encedo-pkcs11/`)
  define the demand side, most explicitly HEM-SDK-1…9: connection context
  per URL, passphrase and mobile auth, per-KID scope tokens with expiry,
  DESCR-prefix search, public-key read, key management by KID, single-shot
  crypto operations, and **distinguishable error conditions**.
- **Scale is small.** Tens of keys per device, single-user contexts;
  network latency dominates, so the design optimizes for *fewer round
  trips* (token caching, silent refresh), not throughput.
- **Platforms:** Linux is the MVP target; Windows (MinGW) builds and unit
  tests from day one; macOS later — nothing in the design may preclude it.
- **License:** the SDK is MIT. wolfSSL is GPLv2-or-later/commercial
  dual-licensed (per the pinned 5.7.2 tarball's `COPYING`/`LICENSING`;
  re-check on every bump) — published binaries link it dynamically and
  never bundle it statically (§1; risk #1 in §12).
- **The API doc has known gaps** — its `DISCREPANCIES.md` records
  divergences between documentation, Encedo Manager, and the test suite.
  Precedence order for conflicts: real device > Encedo Manager > API doc.

## 3. Component overview

```mermaid
graph TD
    APP["Application<br/>(encedo-pkcs11; hem-tool — separate repository; examples/ ...)"] --> API
    subgraph libencedo-hem
        API["Public API<br/>include/ehem/*.h — ehem_ctx, typed structs, error enum"]
        API --> SES["Auth / session engine<br/>eJWT, token & scope cache"]
        API --> PROTO["Protocol bindings<br/>auth · keymgmt · crypto · system · logger · storage"]
        SES --> PROTO
        PROTO --> JSON["JSON codec<br/>(vendored cJSON)"]
        SES --> CRY["Crypto shim<br/>wolfCrypt: X25519, HMAC-SHA256, PBKDF2"]
        PROTO --> T["Transport vtable"]
        T --> CURL["libcurl HTTPS<br/>(default impl)"]
        T -.-> FAKE["Fake transport<br/>(unit tests)"]
    end
    CURL --> HEM["HEM device<br/>https://..."]
```

| Component | Responsibility | Must not do |
|---|---|---|
| Public API | stable C surface, ownership rules, error enum | expose curl/wolfSSL/cJSON types |
| Session engine | challenge–response, token cache per scope, silent refresh, logout | persist secrets to disk |
| Protocol bindings | endpoint ↔ struct mapping, device error translation | talk to the network directly |
| Crypto shim | thin wrapper over wolfCrypt | implement primitives itself |
| Transport | one function: request in, response out | know about JSON or auth |
| hem-tool (encedo-hem-tool, a separate repository since 1.2.1) | CLI over the public API only — it links the published static package | reach into internals |
| examples/ | the runnable examples, public API only | be run by the build (they need a device) |

## 4. Public API & conventions

- **Context:** `ehem_ctx` is an opaque handle created with a URL and
  options (timeouts, TLS trust, transport override), destroyed with a
  single free call that wipes credentials. One context = one HEM instance.
  No global library state; `ehem_global_init/cleanup` exist only to wrap
  the process-global backend steps — `curl_global_init` and `wolfCrypt_Init`
  (documented, idempotent).
- **Threading (1.x):** a context may be used by one thread at a time;
  callers serialize. Internals keep all mutable state inside the context
  struct so a per-context lock can be added without redesign.
- **Memory:** output structs are heap-allocated by the library and
  released with matching `ehem_*_free()` functions (the one exception,
  1.2's `ehem_build_info`, is a fixed-size caller struct filled with
  static strings — REQ-API-011); byte buffers are
  `(uint8_t *ptr, size_t len)` pairs; strings are NUL-terminated UTF-8.
  Secret material (passphrase-derived keys, shared secrets, tokens) is
  zeroized on free.
- **Errors:** every call returns `ehem_rc` (enum). The set must let the
  PKCS#11 backend implement its HEM-ERR-1 table without guessing, at
  minimum: `OK`, `EHEM_ERR_NETWORK`, `EHEM_ERR_UNREACHABLE`,
  `EHEM_ERR_AUTH_EXPIRED`, `EHEM_ERR_AUTH_FAILED`, `EHEM_ERR_SCOPE_DENIED`,
  `EHEM_ERR_USER_REJECTED`, `EHEM_ERR_CONFIRM_TIMEOUT`,
  `EHEM_ERR_NOT_FOUND`, `EHEM_ERR_DEVICE`, `EHEM_ERR_PROTOCOL`,
  `EHEM_ERR_ARG`, `EHEM_ERR_NOMEM`, `EHEM_ERR_UNSUPPORTED`. The last
  HTTP status, device error payload, and a human-readable message are
  retrievable from the context (`ehem_last_error`).
- **ABI/versioning:** semantic versioning; 1.0.0 froze the public ABI
  (REQ-API-008, 2026-08-06). `ehem_version()` returns the runtime
  version. The growable-struct discipline is decided and shipped:
  `ehem_options` carries `abi_size` (stamped by `ehem_options_init()`,
  append-only growth, zero = default); `ehem_rc` is append-only;
  library-allocated outputs may grow in minors. Shared library builds
  export only `ehem_*` symbols (visibility hidden by default;
  MinGW/Windows uses an export macro), and the export gate enforces the
  frozen 1.0 symbol baseline — removals/renames are major-version breaks.

## 5. Auth & session

```mermaid
sequenceDiagram
    participant A as Application
    participant S as Session engine
    participant D as HEM device
    A->>S: ehem_login(ctx, passphrase)
    S->>D: GET /api/auth/token
    D-->>S: challenge {exp, spk, jti, eid, lbl}
    S->>S: PBKDF2(passphrase, salt=eid) → X25519 keypair
    S->>S: ECDH(user_sk, spk) → shared secret
    S->>S: build JWT {jti, aud, exp, iat, iss, scope}, sign HMAC-SHA256
    S->>D: POST /api/auth/token {auth: eJWT}
    D-->>S: {token} (scoped bearer, TTL)
    S->>S: cache token by scope + expiry
    A->>S: ehem_key_list(ctx, ...)
    S->>D: GET/POST keymgmt (Authorization: Bearer)
```

- **KDF** (amended 2026-07-16, M2 decomposition; corrected 2026-10-06):
  PBKDF2-HMAC-SHA256, 600 000 iterations, 32-byte output, salt = the
  challenge `eid` as its raw UTF-8 base64 string (not base64-decoded) —
  pinned to the python client, which authenticates against the dev device
  (live-proven 2026-07-16). Encedo Manager (`assets/build.js`,
  `pbkdf2KeyDerive`) and the HEM API test suite derive identically, so all
  reference clients produce the same key from the same passphrase —
  Manager login to the dev device with the same passphrase succeeded
  (attended check, 2026-10-06). A device accepts only the key registered
  as its UserKey at init. Argon2 is not supported (§1; §12 risk 2;
  REQ-AUTH-001).
- **eJWT:** hand-rolled compact JWT encode (base64url-nopad segments +
  HMAC-SHA256 tag with the ECDH shared secret; hardcoded header
  `{"ecdh":"x25519","alg":"HS256","typ":"JWT"}` per the python client).
  No JWT library dependency — the format is custom anyway.
- **Token cache:** tokens keyed by scope string with expiry; a safety
  margin triggers silent re-acquisition before expiry (HEM-AUTH-6
  upstream). Per-KID scope tokens (HEM-SDK-3) use the same cache once the
  KID↔scope encoding is confirmed (§12 risk 3). Logout drops the base
  credential material and the entire cache (HEM-AUTH-7 upstream).
- **Credential handling:** the passphrase is used to derive the keypair
  and may be retained (caller's choice via option) only to allow silent
  token refresh; all secret intermediates are zeroized after use.
- **Mobile-app confirmation** (late milestone): same session engine, one
  extra state — request fired, blocking wait with caller-supplied timeout;
  the API reserves a pollable variant for consumers that cannot block.
  Distinct results for "rejected on phone" vs. "timed out".

## 6. Protocol bindings

- One source module per API group, mirroring the doc repo layout:
  `proto_auth.c`, `proto_keymgmt.c`, `proto_crypto.c`, `proto_system.c`,
  `proto_logger.c`, `proto_storage.c`.
- Each binding: build URL + JSON body from typed C structs → invoke
  transport with headers supplied by the session engine → parse response
  JSON into caller-owned structs → translate HTTP status + device error
  body into `ehem_rc`.
- **Tolerant parsing:** unknown JSON fields are ignored (device firmware
  may be newer than the SDK); missing required fields are
  `EHEM_ERR_PROTOCOL` with detail.
- **Doc discrepancies:** where doc, Manager, and test suite disagree, the
  real device wins; findings are recorded back into requirement files.
- **Check-in cert harvest** (REQ-SYS-006): the check-in binding decodes the
  leg-2 `checked` JWT payload and exposes the cloud-delivered chain
  (`ehem_checkin_info.newcrt_chain`), plus the device's current serial from
  the leg-1 `csn` claim (`current_serial`) — the inputs the cert-install
  tool uses to rotate a certificate the firmware itself cannot apply
  (REQ-SYS-003 root cause). A public `ehem_cert_inspect()` reads a base64
  DER chain's leaf identity (serial + validity) via the crypto shim's
  wolfCrypt cert decoder, so no ASN.1 leaks out of the shim.

## 7. Transport

- Interface: a single vtable —
  `send(request{method, path, headers, body, timeouts}) →
  response{status, headers, body}` plus create/destroy. The default
  implementation wraps libcurl (one curl easy handle per context, one
  connection per request, HTTP/1.1 only); unit tests inject a fake
  returning canned responses.
- **Connections (REQ-NET-002 rev 2, D7):** firmware 1.3.x keeps a
  connection open only when the request carries `Connection: keep-alive`,
  the body was read whole and the status is 2xx or 400 / 404 / 406 / 409 /
  418 (OAS 298-319, 425). The SDK does not ask — libcurl sends no
  `Connection` header and the SDK adds none — and sets
  `CURLOPT_FORBID_REUSE`, so every request dials its own connection (the
  model the transport has had since STEP-M3-020, when firmware 1.2.2 closed
  after every reply). `CURLOPT_HTTP_VERSION` is pinned to 1.1: the device
  accepts only an `HTTP/1.<digit>` request line (OAS 50), and libcurl builds
  with nghttp2 would otherwise offer h2 by ALPN to a TLS front end. A
  keep-alive opt-in is a BACKLOG item, to be measured on hardware first.
- **Wire buffers (REQ-API-014, D19):** the transport zeroizes every body
  block it releases (the write callback grows by malloc + copy + wipe,
  never `realloc`; `ehem_response_free` wipes the body it frees), and the
  shared JSON request path wipes every reply body it parsed before
  releasing it. A binding whose request carries secret material (the
  binding list in REQ-API-014) builds, prints and frees its JSON through
  the secret helpers of the JSON codec; one whose reply carries it
  requests with `EHEM_PROTO_SECRET` — the reply is pre-checked before
  cJSON allocates, wiped with every string of its tree, and never copied
  into `device_payload`. The bindings whose only secret is in the request
  (`ehem_wrap`, `ehem_hmac_verify`) take a plain reply path, and the raw
  path's replies (verify, key delete / update, the check-in legs, reboot /
  config / shutdown, the TLS recovery, storage, logger) carry no secret and
  are freed normally.
- **TLS trust:** HEM devices may present self-signed or device-specific
  certificates; the context options support system trust (default), a
  caller-supplied CA/pinned certificate, and an explicit opt-in insecure
  mode for lab use. The exact device certificate model is verified in M1
  (§12 risk 4).
- Timeouts: separate connect and total-request timeouts; the
  mobile-confirm flow passes its longer wait explicitly per request.
- No retries in 1.x beyond token re-acquisition and the automatic check-in
  certificate recovery (expired device cert → check-in → single retry on a
  fresh connection, opt-out via options — user decision 2026-07-15); any
  further retry policy is the caller's.

## 8. hem-tool CLI

hem-tool, the command-line client over this SDK, lives in
[encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool) since the
SDK's 1.2.1 (user decision 2026-10-27; M13, §11). What this section used to
specify — the command set grouped by credential need, `cert-install` and
`recovery`, `init-device` / `init-wizard` / `wipe-device`, the `ext` family
with the terminal QR, the protected-key policy mirrored from the Python
`wipe_keys.py`, the deprecated `--passphrase` — is that repository's
ARCHITECTURE §3 and its `REQ-TOOL-*` requirements (the same ids; the copies
under `requirements/` here are superseded, frozen records). What stays true
for this SDK:

- hem-tool is a thin consumer of the **public API only** (its CI gate
  allows no include outside `ehem/*.h`); for its tests it builds the SDK
  from a git submodule pinned to a release tag — reaching the hidden seams
  through `ehem::test-support` (§9, REQ-BUILD-011) — and for its release
  binary it links the published static package (one file per platform,
  OpenSSL and libcurl inside), whose contents REQ-BUILD-010 keeps stable.
- `hem-tool --version` prints its own version and the SDK version it
  embeds; `c-v1.3.0` (2026-10-28) is built on SDK 1.2.0.
- The SDK's own runnable examples are `examples/status.c` and
  `examples/sign.c` (REQ-API-007; docs/API-GUIDE.md "Examples and
  hem-tool").

Until 1.2.0 hem-tool was built here (`src/tools/hem-tool/`, the targets
`hem-tool-core` / `hem-tool`, the options `EHEM_BUILD_TOOL` /
`EHEM_TOOL_LINK`) and released with the SDK (12 assets); that history is in
`workplan/done/` and the superseded `requirements/REQ-TOOL-*.md`.

## 9. Testing policy

- **Unit** (CTest label `unit`): CMocka, fake transport, no network; cover
  JSON round-trips, eJWT construction against fixed test vectors, token
  cache expiry logic, error mapping. Run on every build, both platforms.
- **Integration** (label `integration`): real device; enabled only when
  `EHEM_TEST_URL` (+ `EHEM_TEST_PASSPHRASE`) is set — otherwise skipped,
  so CI without a device stays green. The dev-machine device is
  disposable (user decision 2026-07-15): tests may create/delete any key
  **except** the protected set (device TLS material, paired
  authenticators); test keys still use a reserved label prefix
  (`EHEMTEST`) so leftovers are recognizable and cleanable.
- **Disruptive** (label `disruptive`; renamed from *dangerous*, user
  decision 2026-07-16): operations that mutate device availability or
  state — reboot, firmware upgrade, device wipe/init. Run deliberately,
  attended, against a device you own; never in unattended CI. Excluded
  from the default CTest run and from CI unconditionally; requires both
  the label opt-in and `EHEM_ALLOW_DISRUPTIVE=1`. Never automatic
  (goal.txt).
- **Attended-only** (user decision 2026-10-07, M10): device
  initialisation and device wipe — the bindings, and encedo-hem-tool's
  commands over them — have **no live CTest at all**, not even under the
  `disruptive` label. They are verified by attended runs whose outcome
  is recorded as evidence in the owning REQ and step; their offline
  fake-transport unit tests still apply.
- Every protocol binding lands together with at least one unit test and,
  where the device supports it non-destructively, one integration test
  (attended-only bindings: the unit test only).
- **Test support as a target** (M13, REQ-BUILD-011): `tests/support/` is the
  library `ehem_test_support`, alias `ehem::test-support` — the fake
  transport, the simulated authenticator, `crypto_ref` (optional), the
  fixtures, with `src/` on its include path for the hidden seams
  (`ehem_auth_test_set_clock`, `ehem_auth_test_set_kdf_iters`,
  `ehem_ext_test_set_poll_interval`, `ehem_crypto_test_force_mismatch`).
  The SDK's own suites link it, and so does a project that adds this
  repository as a CMake subdirectory with the SDK's tests off
  (`EHEM_BUILD_TEST_SUPPORT ON` — encedo-hem-tool's shape); the
  `subdir_consumer` gate (label `unit`) proves that shape on every CI leg.
  Nothing new becomes public API.
- **Release-job proof** (M13): `tests/release/tls-probe` (public API only;
  built with the tests, not a CTest) drives the REQ-NET-005 classifier
  check against local expired and not-yet-valid endpoints in the release
  job, under both TLS backends. The release job also runs the unit suite
  on each Release build and the consumer gate against each unpacked
  package.

## 10. Directory layout

```
include/ehem/          public headers (ehem.h, auth.h, keymgmt.h, ...)
src/                   library sources
  session.c            auth/session engine
  proto_*.c            protocol bindings per API group
  transport.c          vtable + helpers
  transport_curl.c     libcurl implementation
  crypto_shim.h        crypto backend contract (backend-free)
  crypto_shim_wolfssl.c / crypto_shim_openssl.c
                       the two backends — EHEM_CRYPTO_BACKEND compiles
                       one per configure (REQ-BUILD-007)
  crypto_shim_common.{h,c}
                       what both share (scrub, serial / date formatting,
                       the compatibility-check test seam)
  jwt.c                eJWT encode/decode
  vendor/cjson/        vendored cJSON; vendor/bip39/ the BIP39 wordlist
examples/              status.c, sign.c — the runnable examples
                       (EHEM_BUILD_EXAMPLES; REQ-API-007)
tests/
  unit/                CMocka suites + the scripted gates (exports, public
                       headers, backend-free tests, ASCII literals, docs
                       coverage)
  integration/         live tests, gated on EHEM_TEST_URL
  disruptive/          live tests that mutate the device (opt-in)
  consumer/            the installed-package gate (check_consumer.cmake)
                       and subdir/ — the add_subdirectory consumer gate
                       (check_subdir_consumer.cmake; REQ-BUILD-011)
  release/             tls-probe — the release job's REQ-NET-005 classifier
                       driver (built with the tests, not a CTest)
  support/             ehem::test-support (CMakeLists.txt): fake transport,
                       ext_sim, crypto_ref (per backend), fixtures
cmake/                 toolchain files (mingw), package config, .pc template
scripts/               dependency installers, Windows build helpers,
                       release/ (build-deps.sh, package.sh, package-lib.sh,
                       package-wolfssl.sh, check-expired-classifier.sh,
                       make-expired-cert.py, release-notes.sh)
.github/workflows/     ci.yml (10 legs), release.yml (8 assets)
dev                    developer assist script — build/test/env (not shipped)
```

Code root `src/` and test root `tests/` match the defaults in
REQUIREMENTS-MANAGEMENT.md §4.2. `src/tools/hem-tool/` — the CLI, inside
`src/` until 1.2.0 so its implements-tags were greppable — left with M13
(encedo-hem-tool, its `c/` tree).

## 11. Milestones

- **M1 — hello device (MVP):** repo skeleton builds on Linux and Windows
  (MinGW) in CI with unit tests; `ehem_ctx` create/destroy; transport
  vtable + libcurl impl + fake; vendored cJSON; unauthenticated
  `GET /api/system/status` and `/api/system/version` bindings;
  `hem-tool status` prints live device data. **Gate:** `hem-tool status`
  against the real dev-machine HEM succeeds; TLS trust model confirmed.
  *Post-gate addition (user decision 2026-07-15):* `/api/system/checkin`
  binding with automatic expired-certificate recovery (the gate found the
  device cert expired; check-in is how it renews) — STEP-M1-110.
- **M2 — login:** crypto shim (wolfCrypt X25519/HMAC-SHA256/PBKDF2;
  vendored Argon2 dropped — the working KDF is PBKDF2, see §5 and §12
  risk 2); eJWT encode; `POST /api/auth/token` flow; token cache with
  silent refresh; error mapping for auth failures. *Decomposition
  additions (user decision 2026-07-16):* system config + reboot bindings
  and `hem-tool cert-install` — fw v1.2.2 cannot apply check-in
  certificates itself (REQ-SYS-003 root cause), so the SDK provides the
  working install path. **Gate:** authenticated round-trip against the
  real device; login-KDF facts recorded in REQ-AUTH-001 (closes risk 2).
- **M3 — key inventory & removal:** keymgmt `list`/`search`/`get`/
  `delete` bindings; `hem-tool keys list` and `keys rm` with the
  protected-key policy; integration tests create and delete `EHEMTEST`
  keys end-to-end. **Gate:** the goal.txt tool milestone — list keys,
  remove a key, protected-key guard demonstrably refuses bulk removal.
- **M4 — signing & scope tokens:** per-KID scope-token acquisition and
  cache (closes risk 3); public-key read; `sign` for ECDSA and Ed25519;
  key-type metadata exposed so consumers can build local length tables
  (HEM-OP-2 upstream). *Decomposition additions (user decision
  2026-07-16):* `hem-tool keys pub` and `hem-tool sign` subcommands —
  the signing path drivable by hand and living documentation for the
  first OPS binding. **Gate:** signature produced via the SDK verifies
  locally with wolfCrypt.
- **M5 — key generation:** `create`/generate for all key families (EC,
  EdDSA, X25519/448, AES, HMAC, ML-KEM, ML-DSA) exercised per family;
  `hem-tool keys gen`. *Decomposition note (user decision 2026-07-16):*
  hardware `random` moved out of M5 — fw v1.2.2 exposes **no random
  endpoint** (complete handler inventory in api.h), and the cipher-wrap
  "empty msg → generate" path suggested by a stale firmware comment and
  the python client's docstring is unreachable (the handler rejects
  missing/empty `msg` with 400; cipher-wrap.md records the same).
  HEM-SDK-7's hardware-random demand is planned for M6 as `ehem_random`
  emulated via **encrypt-IV harvest** — `cipher/encrypt` always returns
  a fresh 16-byte hardware-RNG IV (FIRMWARE_NOTES.md:49) — draft
  REQ-OPS-002. **Gate:** generate → list → sign where ExDSA-capable →
  delete cycle per family on the real device.
- **M6 — remaining crypto ops:** `verify`, ECDH derive, AES
  encrypt/decrypt (GCM IV/tag handling), HMAC ops, ML-KEM
  encapsulate/decapsulate, ML-DSA sign/verify; hardware
  random emulation (`ehem_random` via encrypt-IV harvest, REQ-OPS-002 —
  moved from M5, user decision 2026-07-16). *Decomposition notes
  (user-approved 2026-07-17):* ML-DSA is all-new here — M4's ExDSA sign
  never touched it (own `pqc` endpoints, REQ-OPS-008; the earlier
  "remaining parameter sets" wording was off); `hem-tool random` added
  (REQ-TOOL-010); `cipher/wrap`/`unwrap` and `stream/*` endpoints stay
  outside M6 (M7/M9 sweep). **Gate:** every new op green live against
  the real device; the five doc/firmware conflict probes (ECDH raw-mode
  truncation, HMAC derived-key raw-vs-HKDF, cipher HKDF info string,
  decaps `alg` field, mldsa-verify failure status) recorded in their
  REQs.
- **M7 — system, logger, storage, key import/update/derive:** the
  remaining non-deferred endpoint groups: system `selftest`,
  `config/attestation`, `shutdown` (API-complete; live test
  attended-manual only — recovery needs a physical power-cycle); the
  `logger` read family (`key`/`list`/`get`); `storage`
  `unlock`/`lock` (scope carries disk+mode); `keymgmt`
  `update`/`import`/`derive`; plus `cipher/wrap`/`unwrap` (pulled in
  from the M6 note, user decision 2026-07-17) and auth resilience for
  the ~8%-fast RTC (login-401 check-in recovery + `checkin_on_login`
  option — the KNOWN-ISSUES clock-drift healer). *Deferred to M9 (user
  decision 2026-07-17):* the whole `system/upgrade` family
  (fw/ui/bootloader upload-check-install, usbmode) and a
  `hem-tool fw-upgrade` orchestrator. *Recorded absent in fw v1.2.2:*
  `system/health` (declared, never implemented), `DELETE /api/logger`
  (dispatch commented out), `config/provisioning` (factory-only —
  deliberately unbound, REQ-SYS-011). *Mid-milestone additions (user
  decisions 2026-07-18/22):* opt-in per-test device reboot (REQ-TEST-005)
  and `hem-tool reboot` (REQ-TOOL-014) for the stall workflow, and TLS
  recovery — `ehem_tls_recover` + `hem-tool tls-recover` (REQ-SYS-013 /
  REQ-TOOL-015) — restoring HTTPS after a device wipe via the
  provisioning cloud. **Gate PASSED (2026-07-22):** all 18 M7 REQs
  verified/implemented; `./dev test it` 21/21 green live (fw v1.2.2,
  freshly-wiped clean repo) with no stall; the firmware-conflict probes
  resolved and recorded in their REQs + KNOWN-ISSUES (keymgmt update
  whole-record clear, derive non-reproducibility, import dead cap +
  dedup-across-reboot, wrap HKDF `encedo-kek`, storage
  uninitialized-`sub`, logger pipe-delimited format).
- **M8 — mobile-app authentication:** push-confirm auth flow (`ext-*`
  endpoints), blocking wait with timeout + pollable variant; distinct
  rejected/timeout results. *Decomposition (user-approved 2026-07-22,
  REQ-AUTH-006..010, REQ-TEST-006, REQ-TOOL-016):* device bindings for
  the pairing trio (`init`/`validate`/`mac`, scope `auth:ext:pair`) and
  the unauthenticated login pair (`request`/`token`); a client for the
  **undocumented** cloud notification broker (`api.encedo.com/notify/*`
  — no doc page exists; shapes reconstructed from hem-api-tester +
  Manager, every one an open criterion until live-pinned); a pollable
  begin/poll/cancel confirm engine with a blocking wait on top;
  `ehem_login_mobile` + `ehem_options.confirm_timeout_ms` routing the
  whole thing through the existing `ensure_token` chokepoint; and
  `hem-tool ext pair|list|login` with terminal QR (vendored qrcodegen).
  The QR payload itself is the SDK's since STEP-M12-137 (user decision
  2026-10-20): `ehem_ext_qr_payload` renders the Manager's
  `{link, hash, user, email, hostname}` with `hash` =
  base64(SHA-256(request)) — the new Encedo Auth app checks it against
  the request the pairing link serves and refused 1.1.0's placeholder.
  Testing splits three ways (user decisions 2026-07-22): a
  **simulated authenticator** in test support (shim AES-128-CBC +
  scheme-A codec) covers the entire device surface unattended with zero
  broker traffic; broker-touching live tests are `disruptive`-labeled
  (never push to the user's phone unattended); real-phone
  approve/reject/timeout is one attended step (M8-080 — the user has
  the Encedo app). Source findings recorded up front: the fw ignores
  the tester's `request`-body `exp` (lifetime is fixed 60 min, or
  15 min for rewritten `keymgmt:use:` scopes); the documented
  anti-bruteforce delay on `ext/token` is dead code; ExtAuth bearers
  carry `sub`=base64(kid), so pairing management always needs a
  passphrase login. **Gate PASSED (2026-07-23):** all 7 M8 REQs
  verified; simulated pair+login cycles green unattended in the
  integration suite; the attended run (real Encedo app, terminal-QR
  pairing) demonstrated approve/reject/timeout as distinct exit codes
  back-to-back — surfacing one more clock pathology (the broker
  validates authreq `iat`; the device's fast RTC broke mobile login
  minutes after a sync → the confirm engine gained a drift-gated
  check-in recovery, REQ-AUTH-009 rev 2) and the M8 findings recorded
  in KNOWN-ISSUES (dead ext/token bruteforce delay, ignored request
  `exp`, get-omits-descr for pairings, broker geolocation forwarding,
  the app's 15-minute bearer cap).
- **M9 — the 1.0 release** *(scope reshaped by user decision
  2026-08-06)*: sweep of encedo-hem-api-doc for uncovered
  endpoints/fields; DISCREPANCIES reconciliation recorded in REQs; API
  reference docs; ABI freeze and the 1.0 release. Plus the hem-tool
  1.0-polish set (user additions 2026-08-06, names/details finalized at
  decomposition):
  - **default device URL** when neither `--url` nor `EHEM_URL` is set —
    proposed default `https://my.ence.do`, the product convention (the
    provisioning cloud registers devices under the `my` domain:
    `api.encedo.com/domain/register/my`), not a user-specific address;
  - **mobile auth for every subcommand** via one flag — proposed name
    `--mobile` (matches `ehem_login_mobile` and the start_point
    HEM-CFG-3 vocabulary `auth = passphrase | mobile`; the user's
    working name was `--app-auth`) — pushing to the paired phone
    instead of requiring a passphrase, everywhere a bearer is needed;
  - **auth-requirement transparency**: the tool documents which
    commands need which access, grouped/sorted accordingly — none
    (status, checkin), any bearer (keys, sign, logs, …, all
    mobile-capable), passphrase-only (`ext pair` — the device demands
    `sub="U"` for pairing);
  - **help overhaul** — the flat global options list is disconnected
    from its commands; proposed structure: per-command help
    (`hem-tool <command> --help` / `hem-tool help <command>`) listing
    only that command's options, a compact top-level command summary
    with the auth-requirement grouping above, options shown under the
    commands they belong to;
  - **README update** to the 1.0 surface.

  **Gate PASSED (2026-08-06):** all six M9 REQs verified plus two
  inserted fixes (STEP-M9-015 sweep defects; STEP-M9-055 broker-drift
  dead window) and one inserted feature (STEP-M9-057 mobile push
  notices, user request). Version **1.0.0**, ABI frozen (SONAME `.so.1`,
  101-symbol export baseline enforced by the gate). Conformance:
  docs/COVERAGE.md dispositions every documented endpoint — no unbound
  surface remains except the recorded deliberate exclusions and the
  deferrals (now M10 `auth/init` and `BACKLOG.md`). Live gate evidence:
  fresh `./dev ci` 41/41 + ASan;
  attended `--mobile` approve/reject on the real phone (exit 0/14, at
  +4 s drift — the STEP-M9-055 window); full `./dev test it` **23/23
  green (337 s)** after one occurrence of the known sustained-load
  stall + power-cycle (KNOWN-ISSUES updated — the stall persists
  without the quarantined matrix); the two long-carried open criteria
  RESOLVED live at the gate (REQ-KEY-008: dedup does NOT persist across
  delete/reboot on a healthy repo — the July observation was debris
  state; REQ-SYS-008: attended shutdown ran as the gate's last live act,
  device dark until power-cycle). Zero deliberately-open acceptance
  criteria remain across all 84 REQs. **M9 closed 2026-10-07:** CI on
  push confirmed green (linux + windows-mingw; run 31128228013 on the
  `v1.0.0` tag push `046f914`, run 37481604417 on `development`
  `ef8b552`); `v1.0.0` is tagged on `046f914`.
- **M10 — device initialisation, wipe and recovery** *(scope reduced
  2026-10-07 by user decision: the `system/upgrade` family and
  `hem-tool fw-upgrade`, which M10 carried since the 2026-08-06/07
  decisions, are parked in [BACKLOG.md](BACKLOG.md); the wipe, tool
  and recovery items added the same day, user decision 2026-10-07)*:
  - **`auth/init`** — device personalisation, GET challenge + POST
    signed init JWT with the 14-field `cfg` block (moved in from
    deliberately-unbound, user decision 2026-08-07: the SDK should be
    able to initialise a wiped device); reference: Encedo Manager
    `assets/build.js` `initFinal`.
  - **device wipe** — the `wipeout` write of `POST /api/system/config`
    (factory reset + reboot; deliberately unbound at 1.0, REQ-SYS-004).
  - **hem-tool `init-device` and `wipe-device`** over the two bindings.
    The master secret is a Manager-compatible BIP39 24-word mnemonic
    (user decision 2026-10-07): derivation in the SDK (REQ-AUTH-012,
    including the Manager's `substr(1, 64)` nibble-shift quirk), raw hex
    only as a scripted escape hatch — so a device initialised by either
    client can be administered from the other.
    Both bindings and both commands are verified **attended only**: no
    live CTest (not even `disruptive`), attended runs recorded as
    evidence; offline fake-transport unit tests still apply (§9).
  - **hem-tool `recovery`** — one command that diagnoses TLS/certificate
    trouble and runs the matching remediation, built from the recorded
    incidents: expired certificate (M1 gate 2026-07-16, again
    2026-10-06 — check-in, then `cert-install` under `--insecure`,
    verify under system trust; a **single** check-in attempt, no
    polling — the lazy cloud renewal of 2026-10-07 was a cloud defect
    Encedo has since fixed), lost TLS material after a wipe
    (2026-07-22 — `tls-recover` via the provisioning cloud), RTC unset
    after a cold boot and the ~8 % clock drift (check-in).
    `cert-install` and `tls-recover` stay as commands and move to a
    **"manual recovery"** section of the top-level help; `recovery`
    sits in the normal auth-grouped listing (REQ-TOOL-019 revision at
    decomposition).
  - **Release builds of hem-tool** (user decision 2026-10-07,
    REQ-BUILD-005; link mode changed by user decision 2026-10-09): a
    separate GitHub Actions workflow builds hem-tool as Release binaries
    for Linux and Windows — libcurl and wolfSSL from pinned sources,
    wolfSSL as libcurl's TLS backend (the §1 "where we build libcurl
    ourselves" case), libcurl compiled in, **wolfSSL linked dynamically**
    and published as its own release asset (shared library + `COPYING` +
    build configuration + corresponding source; never inside the hem-tool
    archive — §1) — on every push to `main` (workflow artifacts) and
    publishes a GitHub Release with `SHA256SUMS` on `v*` tags. The two
    consequences once carried as open criteria are settled: the
    REQ-NET-005 expired-cert classifier was proven under the wolfSSL
    backend (2026-10-09), and §12 risk 1 (wolfSSL licensing) got its
    decision the same day — no static wolfSSL in any published package;
    static packages on another library are M12 scope. The rev-1 static
    dry run was superseded before any push.
  - Decomposition chore: re-check MFW's list against the then-current
    firmware and pull in anything it now routes.

  **Gate PASSED (2026-10-10, STEP-M10-070):** both bindings
  (REQ-AUTH-011, REQ-SYS-014) and the three new commands (REQ-TOOL-021
  init-device, REQ-TOOL-022 wipe-device, REQ-TOOL-023 recovery) verified,
  the attended-only class (REQ-TEST-007) verified, the release workflow
  (REQ-BUILD-005) proven, plus one inserted fix step (STEP-M10-068: the
  init JWT header, ASCII-only text REQ-API-009, no recovery hints).
  Version **1.1.0** (minor: additive API, SONAME `.so.1`). Release path
  proven by the annotated pre-release `v1.1.0-rc4` (run 38052272610, six
  assets) and a manual run (38058607548). Attended: the user ran full
  init → key → sign → recovery → wipe cycles with the rc4 binaries on
  Windows and Linux (a second unit, fw v1.2.2), then the gate sitting.
  Live gate evidence on the original test device: fresh `./dev ci` 47/47
  gcc + clang, gates, ASan, full `./dev test it` **23/23 green (338 s)**.
  KNOWN-ISSUES gained two entries (a foreign libwolfssl crashes the
  release hem-tool — fix in M12; a wipe does not always remove the TLS
  material). MFW re-checked: firmware still v1.2.2 — unchanged. Next:
  merge to `main` and the annotated `v1.1.0` tag (docs/RELEASING.md).
  **Released 2026-10-10:** `v1.1.0` on `main` 78ca2fb (run 38063406319,
  six assets). The gate missed the user-facing docs — README.md still
  said "1.0 track" and docs/COVERAGE.md still listed `auth/init` as
  DEFERRED-M10; both were brought up to 1.1.0 after the tag, and every
  gate now carries that docs check (REQUIREMENTS-MANAGEMENT.md §5.3,
  docs/RELEASING.md).
- **M11 — retired (2026-10-07)**: created 2026-08-07 for
  `system/config/provisioning` and the `diag/*` family; both are parked
  in [BACKLOG.md](BACKLOG.md) together with the reserved design
  constraint (diag support must not enter the production SDK). The
  number is not reused.
- **M12 — build variants, multi-package releases & hem-tool UX**
  *(early draft 2026-10-09; planned 2026-10-12; **decomposed 2026-10-12**
  — REQ-API-010/011, REQ-BUILD-006/007/008/009, REQ-TOOL-024/025/026/027/028
  drafted and **approved the same day**; STEP-M12-010 … 140 created,
  placeholder STEP-M12-000 cancelled. **STEP-M12-010 done 2026-10-12** —
  REQ-API-010 verified: the backend check is live on `development`,
  `EHEM_ERR_BACKEND_MISMATCH` exists. **STEP-M12-020 done 2026-10-13** —
  REQ-API-011, REQ-TOOL-024/025 verified: `ehem_build_info_get`, hem-tool
  initialises first (refusal → one message, exit 12) and has `--version`.
  **STEP-M12-030 done 2026-10-13** — REQ-NET-005 verified again (`-150`
  dropped; the release check also proves not-yet-valid ≠ expired).
  **STEP-M12-040 done 2026-10-13** — REQ-TOOL-027 verified: `keys types`
  and the `keys gen -h` type list from one table. **STEP-M12-050 done
  2026-10-13** — REQ-TOOL-028 verified (attended run at the gate):
  `init-wizard` + the no-echo prompt helper; only `--url` pre-fills it.
  **STEP-M12-060 done 2026-10-13** — REQ-BUILD-006: the four build
  switches and the static-wolfSSL warning; ci.yml's switch legs green on
  Linux and Windows (run 38403218107). **STEP-M12-100 done 2026-10-13** —
  REQ-TOOL-026: the Windows release hem-tool delay-loads libwolfssl.dll and
  reports a missing DLL itself (exit 12), proven by the release job's
  no-DLL smoke on the UCRT64 runner (run 38407235207); the attended check
  stays the gate's. The first runs found two latent compile failures
  outside the newest steps — MSYS2's GCC 16 (STEP-M12-010 code) and the
  release job's GCC 11 + cmocka 1.1.5 (a STEP-M12-050 test) — both fixed.
  **STEP-M12-080 done 2026-10-13** — REQ-BUILD-007's OpenSSL 3 backend:
  `EHEM_CRYPTO_BACKEND=openssl`, the shim split per backend, the unit suite
  and ASan green on OpenSSL locally (CI legs: STEP-M12-090).
  **STEP-M12-070 done 2026-10-14** — REQ-BUILD-008 on wolfSSL: the package
  config resolves the crypto dependency, `encedo-hem.pc` is relocatable,
  and the consumer gate (find_package + pkg-config, shared + static) is
  green on every CI leg and in both release jobs (runs 38481008774,
  38481505956); the OpenSSL variants: STEP-M12-090.
  **STEP-M12-090 done 2026-10-14** — REQ-BUILD-007 complete: the live tests
  reach device crypto through `tests/support/crypto_ref` (no test includes
  a crypto library header), the header gate covers OpenSSL, `./dev test it`
  is 23/23 on OpenSSL, and ci.yml's OpenSSL legs are green on Linux and
  Windows (run 38482938701), the consumer gate included.
  **STEP-M12-110 done 2026-10-15** — REQ-BUILD-009's wolfSSL library
  package: `encedo-hem-<label>-<os>-x86_64` is the shared library only (user
  decision 2026-10-14: no static library ships with wolfSSL). Both release
  jobs build and package it and run the consumer gate against it plus the
  companion asset (run 38719457329). `encedo-hem.pc` names
  `Requires.private` only with the static library (REQ-BUILD-008 rev 5,
  re-verified on every CI leg). `build-deps.sh` builds the all-static
  `deps-openssl` prefix (OpenSSL 3.5.9 + libcurl) on both platforms for
  STEP-M12-120. The first dispatch found that the Windows wolfSSL `.def`
  had never been written by the link: MSYS2 left its path unconverted, and
  a `gendef` fallback hid that until MSYS2 dropped `gendef`. Fixed.
  **STEP-M12-120 done 2026-10-16** — the `-static` variants: both release
  jobs build `hem-tool-<label>-<os>-x86_64-static` (OpenSSL 3.5.9 +
  libcurl linked in; Linux needs glibc only, Windows system DLLs only) and
  `encedo-hem-<label>-<os>-x86_64-static` (the static SDK + `libcurl.a`,
  `libssl.a`, `libcrypto.a`), assert no wolfSSL in either, run the unit
  suite, the classifier (Linux) and the static consumer gate (run
  38894733780). The Windows `-static` OpenSSL reads no configuration
  (user decision 2026-10-15, REQ-BUILD-009 rev 4); its compiled-in
  directories lie under the admin-only `C:\Program Files\Common
  Files\SSL`, the Linux ones are root-owned. A refused `-static` hem-tool
  names the OpenSSL configuration as the cause (REQ-TOOL-024 rev 5). A
  release now carries 11 archives + `SHA256SUMS`.
  **STEP-M12-130 done 2026-10-19** — 1.2.0 everywhere observable
  (`project(VERSION 1.2.0)`, `ehem_version()`, `libencedo-hem.so.1.2.0`
  with SONAME 1, the package version file, `encedo-hem.pc`) and the
  user-facing docs describe 1.2.0 (README Status block, API-GUIDE "Crypto
  backend", COVERAGE re-checked, KNOWN-ISSUES' foreign-libwolfssl entry
  FIXED in 1.2.0, RELEASING, tests/README). CI 38903704626 (10 legs) and
  the release dispatch 38903755451 green on 5954950; the user's annotated
  `v1.2.0-rc1` (run 38904497654) published the pre-release with 12 assets,
  and the user tested both hem-tool variants on Linux and Windows (the
  dynamic one refuses to start without wolfSSL and runs `status` with the
  companion library; the one-file one ran `init-wizard`, a key generation,
  a signature, `wipe-device` and `keys list` on the Manager-initialised
  unit). The rc1 test brought three fixes for M12 before 1.2.0 (user
  decision 2026-10-19): the one-file hem-tool becomes the plain asset name
  and the wolfSSL builds get `-shared` (the SDK packages follow),
  `init-wizard` defaults `hostname` to `my.ence.do`, and `--passphrase` is
  deprecated — STEP-M12-135, then `v1.2.0-rc2` replaces rc1.
  **STEP-M12-135 done 2026-10-19** — the rc1 fixes: the published names
  flipped (`package.sh`, `package-static.sh`, `package-lib.sh`,
  `release.yml`'s texts, the archive READMEs, README "Download",
  RELEASING; REQ-BUILD-009 rev 7–8, REQ-BUILD-005 rev 5–6), the refusal
  remedy names the one-file asset from `ehem_version()` (REQ-TOOL-024 rev
  7–8), `init-wizard` offers `hostname [my.ence.do]` from the definition
  behind the default URL (REQ-TOOL-028 rev 3–4), `--passphrase` reads
  DEPRECATED in the top help page — now exactly its 45-line budget — and
  warns once on stderr (REQ-TOOL-020 rev 2–3); BACKLOG items 6–11 hold
  the user's notes unanalysed. CI 39320511927 green on 8dd915f; the
  user's annotated `v1.2.0-rc2` (run 39320626797, cold caches again —
  Windows 12:39) published pre-release 417736562 with the 12 assets under
  the final names. The five §6.2 REQs are back to implemented / verified.
  **STEP-M12-137 started 2026-10-20** — the rc2 finding: the new Encedo
  Auth app checks the pairing QR's `hash` (base64(SHA-256(request)) — the
  Manager's `pairdeviceNow`, hem-sdk-js) against the request the link
  serves and refuses hem-tool's placeholder ("the pairing link served a
  different request than the code promised"; the 2026-08-05 app never
  checked). User decision 2026-10-20: the SDK composes the payload —
  `ehem_ext_qr_payload()` exported (a minor addition under REQ-API-008,
  rev 3 annotation), `ext pair` uses it and its own JSON code is gone
  (REQ-AUTH-008 rev 5, REQ-TOOL-016 rev 3 — §6.2 approved with the plan);
  `v1.2.0-rc3` replaces rc2 and the gate's attended checks run on its
  binaries. rc3 published the same day (release run 39401247243,
  release 418234162, 12 assets); the user's rc3 tests found one more
  thing — on Windows the terminal QR rendered as mojibake, the UTF-8
  half-block rows decoded in the console's OEM code page — fixed in the
  same step: when stdout is a console the rows go out as UTF-16 through
  the console API (REQ-TOOL-016 rev 4, an annotation and an attended
  criterion, no meaning change); `v1.2.0-rc4` replaces rc3 and the
  Windows attended checks run on its binaries.
  **STEP-M12-137 done 2026-10-27** — the user's annotated `v1.2.0-rc4`
  (a481d07) published 2026-10-20 (release run 39439585466, release
  418511519, 12 assets); the user's runs: the rc3 tests of 2026-10-20
  with the Windows QR display as the only finding, and on 2026-10-27
  `ext pair` from the rc4 Windows hem-tool shows the QR and pairs with
  Encedo HEM Auth 2.0.0-dev.8 (Samsung SM-S938B, kid
  `3dff0e4888f77b1e14e6812c17dbc4ce` listed `[PROTECTED]`). REQ-AUTH-008
  and REQ-TOOL-016 back to verified (rev 6 / rev 5, no meaning change).
  The gate's remaining attended checks (`status` with the four binaries,
  the Windows missing-DLL message, the wizard on the second unit) run
  on rc4.
  Names settled: error code `EHEM_ERR_BACKEND_MISMATCH`; API
  `ehem_build_info_get`, `ehem_ext_qr_payload` (STEP-M12-137); options
  `EHEM_BUILD_SHARED` / `EHEM_BUILD_STATIC`
  / `EHEM_TOOL_LINK` / `EHEM_DEPS_LINK` / `EHEM_CRYPTO_BACKEND`; asset
  names (user decision 2026-10-19, STEP-M12-135 — until `v1.2.0-rc1` the
  OpenSSL variants carried `-static`): the plain `hem-tool-<label>-<os>-x86_64`
  and `encedo-hem-<label>-<os>-x86_64` = OpenSSL backend + every third-party
  library static (glibc dynamic on Linux), no companion; `-shared` = wolfSSL
  linked dynamically, the companion asset required; hem-tool `keys types`,
  `init-wizard`, exit 12 = the SDK could not be initialised, 6 = wizard
  cancelled)*. One
  milestone, one release — **1.2.0** (additive: a new error code, CMake
  options, hem-tool commands; the public ABI otherwise unchanged). Today
  both SDK variants are always built, hem-tool always links the static
  SDK, and third-party dependencies link however pkg-config / FindCURL
  resolve them — there is no switch; and the 1.1.0 release hem-tool
  crashes on a foreign `libwolfssl` (KNOWN-ISSUES.md).
  - **A. Foreign-library crash & diagnostics**
    - **wolfSSL library check + self-test** *(user decision 2026-10-10:
      M12, not M10)* — at `ehem_global_init` the SDK refuses a wolfSSL
      other than the one it was built against: an exact version check
      (runtime `wolfSSL_lib_version_hex()` vs compile-time
      `LIBWOLFSSL_VERSION_HEX`) plus a known-answer self-test of every
      wolfCrypt struct the SDK allocates itself — `Hmac`, `WC_RNG`,
      `DecodedCert` (whose fields it also reads), `Aes`, `ed25519_key`,
      `ed448_key` — run inside guard-banded buffers, which also catches
      a same-version library built with other options. The refusal is a
      distinct error (recommended: a new append-only `ehem_rc` value).
      Found 2026-10-10: the rc4 Linux hem-tool, run without the
      companion `libwolfssl.so.42` beside it, loaded the host's Ubuntu
      wolfSSL 5.6.6 (same soname) and aborted with "stack smashing
      detected" (Hmac 784 bytes in the 5.7.2 release build vs 896 in
      5.6.6; DecodedCert 1528 vs 2576). Until then only the companion
      library — or one with the same soname AND build configuration, as
      the archive README says — is supported.
    - **No masked init failure** — today a failed implicit global init
      inside the default transport factory reaches the caller as
      `EHEM_ERR_NOMEM` from `ehem_ctx_create`; the real cause is
      reported instead.
    - **hem-tool refuses up front** — hem-tool calls `ehem_global_init`
      explicitly at startup (today it calls only the cleanup) and exits
      with a clear message and an exit code of its own.
    - **`hem-tool --version`** *(user decision 2026-10-12)* — the SDK
      version, the wolfSSL version compiled against and the one loaded,
      and the libcurl version (today `--version` is an unknown option).
    - **Friendly missing-DLL message on Windows** *(BACKLOG item 5,
      moved in by user decision 2026-10-12)* — `libwolfssl.dll` is loaded
      on demand (a delay-load import: `dlltool --output-delaylib` +
      mingw-w64's `libdelayimp.a`, failure hook `__pfnDliFailureHook2`;
      proven to *link* at the decomposition 2026-10-12 with the Debian
      cross toolchain, run-time proof in the Windows release job —
      REQ-TOOL-026), so hem-tool says what is missing and where to put
      it instead of Windows failing with 0xC0000135 before any of its
      code runs.
    - **Expired-cert classifier fix** *(user decision 2026-10-12)* — the
      REQ-NET-005 classifier (`src/transport_curl.c`) also accepts
      wolfSSL `-150`, which is `ASN_BEFORE_DATE_E` (certificate not yet
      valid) in 5.6.6 and 5.7.2; "expired" is `-151`
      (`ASN_AFTER_DATE_E`). `-150` is dropped, with a test.
  - **B. Build system**
    - **Link-mode switches** — CMake options choosing which SDK
      variant(s) to build, whether hem-tool links the SDK statically or
      dynamically, and whether third-party dependencies (libcurl, the
      crypto/TLS library) are linked statically or dynamically;
      candidate names `EHEM_BUILD_SHARED` / `EHEM_BUILD_STATIC`,
      `EHEM_TOOL_LINK`, `EHEM_DEPS_LINK`, settled at decomposition.
    - **Static-wolfSSL warning** — configuring a build whose wolfSSL
      resolves to a static archive emits a CMake `WARNING` naming the
      licensing consequence (§12 risk 1); the release scripts refuse to
      package such a binary (the M10 link-mode assertion stays).
    - **CMake package config fix** — `cmake/encedo-hem-config.cmake.in`
      declares only `find_dependency(CURL)`, so the exported static
      target's crypto link interface cannot resolve in a consumer; the
      config follows the selected backend.
    - **Export macro for consumers** — *corrected at the decomposition
      2026-10-12:* `include/ehem/ehem.h` already expands `EHEM_API` to
      nothing unless `EHEM_BUILDING_SHARED` or `EHEM_USING_SHARED` is
      defined, so static consumers get plain declarations today; the
      gap is the opposite one — the shared target does not advertise
      `EHEM_USING_SHARED` as a usage requirement (MinGW's auto-import
      hides it; MSVC would not). The shared target gains the INTERFACE
      definition; no `EHEM_STATIC` define (REQ-BUILD-008).
    - **pkg-config file** *(user decision 2026-10-12)* —
      `encedo-hem.pc` is generated and installed (`Requires.private`:
      libcurl and the selected crypto library), honouring the §1 name;
      this reverses REQ-API-008's "no `.pc` file is shipped" (§6.2 at
      decomposition).
  - **C. Library packages & the release matrix** — on top of M10's
    REQ-BUILD-005 release:
    - **SDK library packages** for linux-x86_64 and windows-x86_64:
      headers, `libencedo-hem` shared and static (+ the import library),
      the CMake package config, the `.pc` file and the notices; the
      wolfSSL flavour reuses the M10 wolfSSL companion asset.
    - **Static hem-tool** — one file with no companion library, built
      on the OpenSSL backend (D), for Linux and Windows. On Linux
      "static" is expected to mean every third-party library static and
      glibc dynamic (a static glibc breaks `getaddrinfo` / NSS) —
      settled at decomposition.
    - **Static SDK library package** — the library package flavour
      built on the OpenSSL backend.
    - Asset names: today's `hem-tool-<label>-<os>-x86_64` stays; new
      variants get a suffix — *settled at the decomposition:* `-static`
      means OpenSSL backend + every third-party library static, no
      companion library; library packages are
      `encedo-hem-<label>-<os>-x86_64[-static]` (REQ-BUILD-009).
      *Reversed 2026-10-19* (user decision after the rc1 test,
      STEP-M12-135): the one-file OpenSSL build IS the plain
      `hem-tool-<label>-<os>-x86_64`, the wolfSSL build is `…-shared`, and
      the SDK packages follow (`encedo-hem-<label>-<os>-x86_64` static on
      OpenSSL, `…-shared` the shared library on wolfSSL) — the suffix marks
      the variant that needs a second download. `ci.yml`
      gains legs that exercise the switches and both backends (unit
      suite on every push); `release.yml` builds the published variants.
    - *Dropped (user decision 2026-10-12):* the full-dynamic hem-tool
      (libcurl dynamic as well — user note 2026-10-09).
  - **D. OpenSSL backend** *(user decision 2026-10-12: OpenSSL 3.x is
    the alternative library — Apache-2.0, so it may be linked
    statically; every primitive the SDK needs, Ed25519/Ed448 included;
    libcurl's main TLS backend; opaque heap objects, so the struct-size
    hazard of A cannot occur)* — `EHEM_CRYPTO_BACKEND=wolfssl|openssl`,
    wolfSSL the default; static packages use OpenSSL, never wolfSSL
    (§1). `src/crypto_shim.c` is split per backend behind the unchanged
    `src/crypto_shim.h`. The production SDK computes only
    PBKDF2-HMAC-SHA256/-SHA512, HMAC-SHA256, SHA-256, X25519, the X.509
    leaf parse and random bytes locally; the ECDSA / Ed25519 / Ed448
    verify and AES-CBC shim functions serve the tests and the simulated
    authenticator only — OpenSSL covers all of them, so the unit suite
    runs unchanged on both backends. libcurl uses OpenSSL as its TLS
    backend in the static builds (pinned source in
    `scripts/release/build-deps.sh`), and the REQ-NET-005 classifier is
    proven under it too. Other touchpoints: `ehem_global_init`
    (`wolfCrypt_Init`), the `public_headers_dep_free` gate (extended to
    OpenSSL identifiers). *Found at the decomposition 2026-10-12:* three
    integration tests (`test_cipher_live.c`, `test_wrap_live.c`,
    `test_ecdh_live.c`) include wolfCrypt directly for reference
    computations — they move to a per-backend `tests/support/crypto_ref`
    so the live suite runs on both backends (REQ-BUILD-007). *Version
    line:* any OpenSSL 3.x serves development; the release pin is the
    **3.5 LTS line** — 3.0 LTS reached end of life on 2026-09-07
    (REQ-BUILD-007/009).
  - **E. hem-tool UX**
    - **Key types** *(user request 2026-10-10)* — `hem-tool keys gen -h`
      lists every key type the device creates (the 23 of REQ-TEST-004;
      today it shows three examples and says "the device validates the
      type"), and a separate command (`keys types`, name settled at
      decomposition) explains each one: what it can be used for
      (signing, ECDH, encryption and wrapping, HMAC, ML-KEM, ML-DSA) and
      its defaults such as the NIST-P/K `--mode`. One table in
      hem-tool-core feeds both, checked against `ehem_key_type_parse`
      by a unit test.
    - **Initialisation wizard** *(note 2026-10-10; shape decided by the
      user 2026-10-12)* — a separate command (name settled at
      decomposition, e.g. `init-wizard`); `init-device` stays purely
      scripted. It explains and prompts for every field with its
      default, takes the passphrase hidden and twice, generates the 24
      words and confirms the backup by having a few of them re-typed,
      shows a summary behind a typed confirmation, then runs the
      existing init flow including the reboot. Needs a shared no-echo
      prompt helper (termios / `SetConsoleMode`), new to hem-tool. The
      top-level help page is capped at 45 lines (43 used).
  - *Out of scope (user decision 2026-10-12):* macOS and MSVC builds —
    BACKLOG.md candidates.
  - **Gate (draft):** every variant built in CI with its link mode
    asserted and the unit suite green on both backends; attended
    `hem-tool status` per published variant; the foreign-library refusal
    demonstrated (the release hem-tool against the host's wolfSSL 5.6.6
    refuses instead of crashing); an attended wizard run; the docs
    checklist (REQUIREMENTS-MANAGEMENT.md §5.3).
  - *Decomposition (2026-10-12):* order as suggested — A and E first
    (STEP-M12-010/020/030, 040/050; independent starts), then B (060,
    070), then D (080, 090), then C (100 Windows delay-load, 110 library
    packages, 120 static variants), then 130 (1.2.0 + docs + rc) and the
    gate 140. §6.2 run and approved in chat: REQ-NET-005 rev 2 →
    **needs-reverify** (rework STEP-M12-030); REQ-API-002 rev 3,
    REQ-API-003 rev 2, REQ-API-008 rev 2, REQ-BUILD-005 rev 4 (record
    correction: `-150`), REQ-TOOL-009 rev 2 — wording/record bumps,
    statuses kept.

  **Gate PASSED (2026-10-27, STEP-M12-140):** all fourteen steps done
  (010 … 130, the inserted 135 and 137, the gate). Verified: REQ-API-010,
  REQ-API-011, REQ-TOOL-024, REQ-TOOL-025, REQ-TOOL-026 (the attended
  Windows missing-DLL check), REQ-TOOL-027, REQ-TOOL-028, REQ-BUILD-007,
  REQ-BUILD-008; verified again: REQ-NET-005, REQ-TOOL-020, REQ-AUTH-008
  and REQ-TOOL-016 (STEP-M12-137). Implemented, proven by the workflow
  runs: REQ-BUILD-006, REQ-BUILD-009 (its push-to-`main` criterion closes
  with the release itself), REQ-BUILD-005 again. Version **1.2.0**
  (minor: a new error code, two functions, CMake options, hem-tool
  commands; SONAME `.so.1`). The tested candidate is the user's annotated
  `v1.2.0-rc4` (a481d07; release run 39439585466, release 418511519, 12
  assets) — the fourth: rc1 → rc2 renamed the assets (STEP-M12-135), rc2
  → rc3 fixed the `ext pair` QR hash, rc3 → rc4 its Windows display
  (STEP-M12-137). CI 39439574020 / 39439585486 (10/10 legs each); the
  local suite green on both backends (gcc, clang, ASan, gates); the live
  sweep 23/23 (2026-10-19; the re-run on the final code is in the step's
  record). Attended by the user on the rc4 assets (2026-10-27): `status`
  under system trust with the four hem-tool variants, the Windows
  missing-DLL message, the wizard on the second unit on Linux and
  Windows, `ext pair` with the new Encedo Auth app; on this host
  (2026-10-19): the foreign-library refusal. Docs checklist re-verified;
  README Status = 1.2.0. The release — merge `development` → `main`, the
  annotated `v1.2.0` tag from the drafted notes — is the user's
  (docs/RELEASING.md "Final release"). Next milestone: none planned;
  candidates in BACKLOG.md (items 6–12: hem-tool/SDK split, `random`
  speed, the Windows code page for device strings, …).
  **Released 2026-10-27:** `development` merged into `main` (a9780d9),
  the user's annotated `v1.2.0` on it — release run 40502975833 (Linux
  2:44, Windows 10:26, publish 0:17) → release 425432937, 12 assets, the
  release text from the drafted notes; the push to `main` itself ran
  40502805630 (artifacts, no release) — REQ-BUILD-009's last criterion,
  verified. The published Linux hem-tool assets smoke-tested on this
  host (REQ-BUILD-009 rev 12). M12 closed; the four rc pre-releases and
  tags are the user's to delete.
- **M13 — hem-tool leaves the SDK: `encedo-hem-c-api` 1.2.1 ships the
  libraries only** *(planned and approved 2026-10-27 together with the
  hem-tool split — the plan of that date, whose tool half is recorded in
  encedo-hem-tool's ARCHITECTURE.md §1 and §7; **decomposed 2026-10-28**:
  REQ-BUILD-010/011 drafted and approved with the plan; the 27 REQ-TOOL
  requirements, REQ-TOOL-026 and REQ-BUILD-005/009 superseded; the §6.2
  revisions of REQ-BUILD-001/004/006, REQ-API-007 and REQ-NET-005 applied;
  STEP-M13-010 … 060 created). hem-tool 1.3.0 is published from
  [encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool)
  (`c-v1.3.0`, 2026-10-28), built on this SDK's published 1.2.0 package, so
  the tool leaves this repository with no gap in its availability.*
  - **A. The tool leaves** — `src/tools/hem-tool/` (the vendored qrcodegen
    and the Windows delay-load import included), its CMake targets and
    options (`EHEM_BUILD_TOOL`, `EHEM_TOOL_LINK`), `./dev tool`, the 19
    tool unit tests and the tool's two integration and one disruptive
    tests; the 27 REQ-TOOL requirements (001–025, 027, 028) are superseded
    by the same ids in encedo-hem-tool (their text frozen here),
    REQ-TOOL-026 by the tool repository's REQ-PKG-003 (the one-file
    hem-tool has no companion DLL to miss) (STEP-M13-010).
  - **B. SDK release without hem-tool** — `release.yml` publishes 8 assets
    (the two library packages per OS, the wolfSSL companion per OS, the
    wolfSSL source, `SHA256SUMS`); the unit suite still runs on both
    Release builds; the REQ-NET-005 classifier check is driven by a small
    `tls-probe` program instead of `hem-tool recovery`; `package-static.sh`
    goes (REQ-BUILD-010 supersedes REQ-BUILD-005/009; STEP-M13-020).
  - **C. Consumability for the tool repository** — `add_subdirectory(<sdk>)`
    with the tests and the shared variant switched off is a supported,
    gated shape; `tests/support/` becomes the target `ehem::test-support`;
    a `subdir_consumer` gate proves the out-of-tree consumer
    (REQ-BUILD-011; STEP-M13-030).
  - **D. Runnable examples** — `examples/status.c` and `examples/sign.c`,
    compiled in CI (`EHEM_BUILD_EXAMPLES`); REQ-API-007's "hem-tool remains
    the runnable examples" becomes these plus a pointer (STEP-M13-040).
  - **E. Docs and process** — README, docs/API-GUIDE.md, docs/RELEASING.md,
    tests/README.md, KNOWN-ISSUES.md, BACKLOG.md (item 10 done, 6–9/11/12
    moved), this document (TLDR, §3, §8 → a summary and the link, §9, §10,
    §12), REQUIREMENTS-MANAGEMENT.md §8 (the tool repository as the
    authority for hem-tool behaviour and the REQ-TOOL ids);
    `project(VERSION 1.2.1)` (STEP-M13-050).
  - *Out of scope:* any hem-tool behaviour change (encedo-hem-tool's);
    macOS / MSVC; the ABI — 1.2.1 is a **patch** (user decision 2026-10-28):
    CMake options and targets leave with the tool, nothing in `include/`
    changes.
  - **Gate PASSED (2026-11-03, STEP-M13-060):** ci.yml 10/10 on
    `development` at every step (the last: run 41689668960 on 58da33b); the
    release dispatch on `development` (run 41670085883, ef63648) and the
    candidate's tag run both green — 8 assets, the unit suites on both
    Release builds, the consumer gates and the `tls-probe` classifier
    check under both backends. Candidates: `v1.2.1-rc1` (557efd8, run
    41685599368) FAILED in the Linux job's -shared package step —
    package-lib.sh's library tree had started building `examples/` against
    the shared SDK without `-rpath-link` to the prefix once
    `EHEM_BUILD_EXAMPLES` defaulted ON (part D); the dev host's system
    libwolfssl.so.42 had masked it; fixed in 58da33b (the library package
    builds no example) — `v1.2.1-rc2` (58da33b): release run 41689764961
    (Linux 3:30, Windows 8:22, publish 0:22) → pre-release 433053084 with
    the 8 assets and the annotation + checksums text. Verified from the
    public assets: checksums, libraries-only listings, version files 1.2.1,
    README pointers, the consumer gate in package mode against both Linux
    packages, `examples/status.c` linked statically against the published
    plain package running against the dev device. encedo-hem-tool
    `c-v1.3.0` published 2026-10-28 (`sdk: encedo-hem 1.2.0`); docs
    checklist re-verified; TRACE 72 verified / 4 implemented / 0
    needs-reverify / 30 superseded, no orphan tag; README Status 1.2.1.
    The release itself — merge `development` → `main`, the annotated
    `v1.2.1` from the drafted notes — is the user's; REQ-BUILD-010's
    push-to-`main` and final-tag criterion closes with it.
  - **Released 2026-11-03.** The user merged `development` into `main`
    (pull request #10, bed5ad2) — CI 41693604382 and release run
    41693604426 (Linux 3:15, Windows 11:50; artifacts, no release) — and
    pushed the annotated `v1.2.1`: CI 41693666571, release run 41693666399
    (Linux 3:23, Windows 13:24, publish 0:33) → release 433081161 with the
    8 assets of REQ-BUILD-010's table and the drafted notes as the text —
    REQ-BUILD-010's last criterion, verified (rev 4). The published Linux
    packages smoke-checked on the dev host (checksums, libraries-only
    listings, version, README pointer). M13 closed; the rc2 pre-release and
    tag are the user's to delete. What follows is the tool repository's: a
    pin bump to SDK 1.2.1 with `ehem::test-support` (encedo-hem-tool, its
    own step).
  - **Post-release (2026-11-09):** the push of the release records to
    `main` (5cf82f9; CI 42588056323) failed its two clang legs while the
    release run of the same push (42588056204, build jobs pinned to
    `ubuntu-22.04`) and the eight other legs were green: GitHub's
    `ubuntu-latest` became Ubuntu 26.04 in the October–November 2026
    rollout (actions/runner-images issue 14748), and its clang carries
    `-Wuninitialized-const-pointer` (new in clang 21, under
    `-Wuninitialized`) — `test_init_arg_validation` handed a never-written
    `ehem_init_params` to `ehem_device_init`'s NULL-context call, code
    unchanged since 1.1.0 and accepted by clang 18. Fixed on `development`
    the same day (the commit carrying this entry: the struct is zeroed
    first). A clang-18 AST pass emulating the warning over every compile
    unit of both backends, the examples, `tls-probe` and the consumer-gate
    sources found no other `&local` passed uninitialized to a
    pointer-to-const parameter. Policy unchanged: the CI image floats so
    that new compiler warnings reach the matrix first; see tests/README.md.
  - *Decomposition (2026-10-28):* STEP-M13-010 … 060 in order; 020, 030
    and 040 depend on 010 only and may interleave within the WIP limit.
- **M14 — firmware 1.3.1: `encedo-hem-c-api` 2.0.0** *(planned by user
  decision 2026-11-26; **decomposed the same day** — the record is at the
  end of this entry)*. The SDK moves to the HEM REST API of firmware 1.3.1.
  - **Decisions (user, 2026-11-26):**
    - Firmware 1.2.2 is no longer supported: the SDK targets 1.3.x only;
      the tags and releases up to 1.2.1 remain for 1.2.2 devices. All
      releases before this one were internal.
    - The version is **2.0.0** (public structs, limits and formats
      change; the 1.0 ABI freeze of REQ-API-008 ends here).
    - The first release candidate carries all of phases 1–6 below.
    - Everything up to the release candidate is developed and verified on
      a virtual HEM; only the final validation uses a physical device.
  - **Sources, in order of precedence:** the firmware's
    `docs/openapi_1.3.1.yaml` (encedo_firmware, tag `1.3.1`, 38b47c5f) is
    the contract; `docs/HEM_API_reference_1.3.x` is secondary, read with
    `docs/openapi_1.3.1_vs_HEM_API_reference_1.3.x.md` (about 60 places
    where it is wrong or incomplete). The virtual HEM is
    [hem-playground](https://github.com/encedo/hem-playground); the
    development module reported `v1.3.2-sim` on 2026-11-15 and
    `v1.3.1-sim` from 2026-11-26 (hem-playground f475f49) — the test
    vehicle, not the contract: every difference from the OpenAPI is
    logged (`docs/FW-1.3.1-DIFFERENCES.md`), and the physical validation
    settles it. The OpenAPI file is an untracked file of the firmware
    checkout (not part of the tag), so it is vendored at
    `requirements/start_point/hem-api-1.3.1/` with its SHA-256 (user
    decision 2026-11-26); REQs cite `OAS <line>` of that copy. Starting
    point: the study of 2026-11-15 (24 live tests on the virtual HEM: 11
    pass, 13 fail), repeated on 2026-11-26 against `v1.3.1-sim` (21
    integration tests: 8 pass, 13 fail — the same nine root causes plus
    four findings: the labelled logger-key proof, `keymgmt/update` field by
    field, the stored AES key size bound to `alg`, the full-length raw
    ECDH output).
  - **Phase 1 — baseline and harness:** the live suite re-run on the
    virtual HEM for a fresh failure list; the `my.ence.do` host name pins
    leave the tests; the OpenAPI-vs-simulator difference log starts.
  - **Phase 2 — fixes where the SDK is wrong on 1.3.x:**
    - `ehem_verify`, `ehem_hmac_verify`, `ehem_mldsa_verify` read
      `{"verified": …}` (today: OK for invalid input);
    - ECDH-derived cipher / wrap send `hkdf_ctx` (+ `hkdf_salt`) instead
      of the ignored `ctx`;
    - ECDSA signatures are raw `r || s`, not DER (sign, verify,
      `keytype.c`);
    - AES-GCM IV is 12 bytes;
    - `ehem_system_config` without `devid`;
    - status mapping: not found 404, bad input 400, device state / busy
      409, 406 = storage or operation failure.
  - **Phase 3 — changed behaviour of bound endpoints:**
    - keymgmt: `get` returns the list-style record; label / descr limits
      64 / 128; `update` field by field; key mode `ECDH_RAW`; reserved
      `descr` prefix `EXTAID`; `derive` redesigned; a stored AES key must
      match the `alg` size;
    - auth: device policy (`raw_ecdh_enabled`, `pubkey_in_list`) set once
      at `auth/init`; exact-match scopes, `scope` arrays; token lifetime
      5 min default, 12 h cap; `ext/request` `ctx` bound into the reply;
      user-key change with a user token needs the proof of the current
      password;
    - system / logger: 409 while software is installed or the disks are
      formatted; `logger/key` `nonce_signed` over a labelled nonce; audit
      log format v2; new `status` fields (`keystore`, …);
    - transport: keep-alive honoured, strict base64 — checked, little or
      no change expected.
  - **Phase 4 — new endpoints:** `crypto/random` (replaces the IV-harvest
    emulation of `ehem_random`; the MFW `misc/rnd` item closes),
    `crypto/kdf`, `hmac/otp`, X-Wing encaps / decaps, HPKE seal / open,
    `defrag/check` / `start`, POST attestation and GET with a nonce,
    `keymgmt/list/…/pubkey`, `logger/key/<nonce>`, the `logger/list`
    limit. The `system/upgrade` family, provisioning and `diag/*` stay in
    BACKLOG.md.
  - **Phase 5 — docs:** `docs/COVERAGE.md` rebuilt against the OpenAPI
    (was: the 1.2.2 doc pages); KNOWN-ISSUES swept, each 1.2.2 entry
    re-checked; API-GUIDE, README; the MFW list re-swept.
  - **Phase 6 — a virtual HEM in GitHub CI:** the live suite runs in CI
    against a virtual HEM (REQ-TEST-002 and REQ-BUILD-002 are revised).
    Simultaneous CI runs must not share one module unprotected (the test
    setups sweep `EHEMTEST` keys). Two shapes:
    - *an experiment first, before the release candidate:* hem-playground
      self-hosted inside the job (Docker Compose, a fresh seeded module
      per run) — tried on the dev host, then in a CI job. It needs no
      pool and no locking and would make init / wipe testable; open
      points: build time per job, the `.env` it needs, the check-in to
      `api.encedo.com` that gives a module its clock;
    - *a pool of hosted modules* (the user provides them; a wipe by API
      is not available yet) — its management (run-namespaced `EHEMTEST`
      labels, an `exclusive` test label, a manifest of modules and their
      init profiles, a slot per run) is left for later (user decision
      2026-11-26) and decided after the experiment.
    - *Experiment record (STEP-M14-280, 2026-11-27) — **DRAFT, AWAITING
      THE USER'S DECISION.** Nothing below is decided; STEP-M14-290 and
      the REQ revisions are written only after the user chooses.*
      - **Measured on the dev host** (details and the per-binary results:
        docs/FW-1.3.1-DIFFERENCES.md, "Run 2026-11-27 (STEP-M14-280 …)").
        hem-playground f475f49 in Docker Compose — `app` (node:24-alpine
        + OpenSSL 3.5), `redis:7.4-alpine`, `caddy:2.10-alpine`, published
        on 127.0.0.1:80/443 only. Cold build 5.8 s + pull 2.6 s + start
        0.9 s, first answer 0.2 s later; a warm start on fresh volumes
        1.0-1.1 s; images 398 MB on disk, 106 MB to download. The `.env`
        needs two random values and no Encedo secret; without an
        attestation key pair (`PG_ATT_KEY` / `PG_ATT_CERT`, only the hosted
        server has the Encedo-issued one) `test_config_live` fails, so a
        job generates a self-signed pair. TLS: Caddy's local CA, the module
        chosen by SNI (`https://test.localhost`), `EHEM_TEST_CACERT` = the
        root (12 h leaves). The firmware gate passes (`v1.3.1-sim`).
      - **Seeding and clock:** a fresh module is unseeded ("in its box",
        RTC unset) and its `auth/init` answers 403 until a check-in sets
        the RTC (OAS 903-905) — which only `api.encedo.com` can answer, so
        every fresh module costs one outbound check-in before the init;
        after a reboot the clock returns by check-in (`trusted_ts` on: the
        SDK's automatic recovery) or from the first login's `iat`
        (`trusted_ts` off, OAS 741-747 — observed; the playground's
        challenge `exp` is its server clock, not the uptime clock of the
        OAS). A container restart is not a power cycle (the boot record is
        in Redis).
      - **A fresh module per run, end to end (the lead's local replay,
        2026-11-27 21:58-22:18Z):** a fresh hem-playground clone, a new
        module per policy, the init by a small helper with no human step
        (check-in + init + format 8 s), then the suites: policy 0x0
        integration 26 / 26 and disruptive 4 / 4; policy 0x7 25 / 26 and
        4 / 4 — the one failure is a test defect (`test_ext_login_live`'s
        "tampered" HS256 tag changes only the padding bits of its last
        base64url character about one run in 16; fixed by STEP-M14-285),
        not the module. About 10 min per policy; no passphrase in the ctest logs.
      - **Init / wipe automatable:** through the attended driver on the
        local module: check-in + init + verify 10 s; classic or factory
        wipe → check-in → init → verify 14 s; no human step — only
        REQ-TEST-007 keeps them attended.
      - **Suite, same commit:** local (policy `[]`) 24 pass / 2 fail in
        503 s (23 / 3 before the attestation pair); hosted (policy 0x7)
        24 / 2 in 756 s — the same two SDK failures (STEP-M14-070 / -180)
        at the same lines, nothing else differs; the local module ran the
        policy-off branches the hosted one cannot (the raw-ECDH 403 with
        the hint and its place in the check order; `/pubkey` and
        `return_pubkey` ignored). Disruptive on the local module 4 / 4 in
        75 s.
      - **CI prototype:** not part of the experiment — the user, 2026-11-27:
        the experiment first, the CI usage planned after it (STEP-M14-290).
        The lead's prototype (`workflow_dispatch`, policy 0x0 / 0x7, a fresh
        module and an in-job init per job, no repository secret) and its
        local replay stay in the scratch space as input for STEP-M14-290;
        nothing was pushed.
      - **Recommendation (draft):** *self-hosted module per job* for CI
        (Linux only): no pool, no lock, no secret, both policy branches,
        and init / wipe become automatable on a module nobody else uses;
        the **hosted module stays** the developers' target
        (`./dev test it --virtual`) and the reference for the difference
        log; a **pool** of hosted modules is not needed for CI and stays
        deferred (only if the GitHub job proves unworkable — Docker Hub
        or `api.encedo.com` limits). Optionally a `./dev playground
        up|down` per developer / agent worktree, which also ends the
        `hem.lock` contention between parallel steps (phases of this step
        waited up to 13 min behind another step's suites).
        - *Concurrency:* a module per job needs no locking; a shared module
          keeps the cross-process `hem.lock` and is never used by CI; a
          pool, if ever, needs `RESOURCE_LOCK` per module and
          run-namespaced labels.
        - *Secrets:* none — the passphrase, mnemonic and playground keys
          are generated in the job and die with the runner; the hosted
          module's passphrase never goes to CI (fork pull requests).
        - *Labels:* `integration` on both policy legs; `disruptive` — its
          four binaries `test_storage_live`, `test_notify_register_live`
          (the one that leaves state at `api.encedo.com`, a broker
          registration), `test_defrag_start_live` (its accepted 202
          restarts the module; with `trusted_ts` on the next login needs
          the SDK's recovery check-in) and `test_keygen_matrix_live` —
          allowed against the job's own disposable module; never against a
          hosted or physical module. A reboot before every binary
          (`EHEM_TEST_REBOOT_EACH=1`, `./dev test it --reboot-each`; not a
          label member) would be a separate CI item, if wanted.
        - *`api.encedo.com`:* each job makes the init's check-in plus
          `test_checkin_live` and `test_notify_session_live` (and with
          `disruptive` `test_notify_register_live` and the recovery
          check-in after `test_defrag_start_live`'s restart) — Encedo
          should agree to CI traffic from GitHub's addresses; a switch
          that skips the cloud-contacting tests is an option; the init's
          check-in cannot be avoided (or a pre-seeded
          module snapshot, or an upstream "clock at boot" option of the
          playground for local use — both depend on hem-playground).
        - *Timeouts:* the slowest binary took 101 s hosted / 72 s local
          (`test_derive_live`); a per-test CTest `TIMEOUT` of 300 s for the
          live labels (CTest's default is 1500 s) and a 30-45 min job.
        - *Windows legs:* no live tests — the playground is Linux
          containers, which GitHub's Windows runners do not run; Windows
          stays `unit` only.
      - **Proposed STEP-M14-290 scope (draft):** a `live` job in `ci.yml`
        (Linux, gcc / wolfSSL, matrix policy 0x0 / 0x7) shaped by the
        prototype's dispatch results; the in-job init helper committed
        with its guards — the loopback URL is the one that keeps it off
        the hosted module (which also reports a `-sim` firmware; the
        `-sim` check only excludes a physical device), so the committed
        guard parses the URL with a real URL parser (libcurl's `curl_url`,
        `CURLUPART_HOST`) instead of the prototype's exact allow-list, and
        is unit-tested with the userinfo / query / fragment / `[::1]`
        cases; CTest `TIMEOUT` for the live labels; the REQ revisions
        below, ARCHITECTURE §9 and tests/README;
        optionally `./dev playground` and the cloud-test switch. Not in
        scope: the hosted pool.
      - **Proposed revisions (draft, §6.2 each):** REQ-TEST-002 — the
        statement stays (skip when `EHEM_TEST_URL` is unset); the rationale
        and a criterion change: CI sets `EHEM_TEST_URL` only in the
        playground job, to a module that job created. REQ-BUILD-002 — CI
        also runs the `integration` label on Linux against a hem-playground
        module started in the job (both policies, no repository secret);
        its last criterion becomes "`integration` / `disruptive` run in CI
        only against the job's own module, never a hosted or physical
        one". REQ-TEST-007 — either (a) unchanged: the in-job init is
        fixture setup, not a test of `ehem_device_init`, and no wipe runs
        in CI; or (b) a new class: live init / wipe tests allowed only
        against a disposable module the run itself created (a parsed
        loopback host — `-sim` firmware alone does not tell a local from a
        hosted module —, an explicit opt-in variable), attended-only
        kept for hosted and physical modules. REQ-BUILD-004 — `./dev
        playground up|down`, if chosen.
  - **Phase 7 — release candidate:** gate step — unit and live suites
    green on the virtual HEM, in CI; `v2.0.0-rc1` through the release
    workflow.
  - **Phase 8 — physical validation and release:** the physical HEM is
    upgraded to 1.3.1, wiped and initialised again (1.3.1 does not read a
    key storage written by earlier firmware); the full live suite, the
    disruptive tests and the attended init / wipe runs; fixes and further
    candidates as needed; then 2.0.0. The encedo-hem-tool pin bump
    follows in its own repository.
  - *Decomposition (2026-11-26; user: "Decompose the requirements.
    Follow the process, I accept all of them"):*
    - **Decisions taken with it (user, 2026-11-26):** two codes appended
      to `ehem_rc` — `EHEM_ERR_STATE` (409 / 503: not initialised, busy,
      self-test failure, already exists, storage full, ML-DSA lock, soft
      brick) and `EHEM_ERR_VERIFY_FAILED` (a verification ran and said
      "not valid") — and a device 400 / 413 / 418 maps to `EHEM_ERR_ARG`
      (REQ-API-013); 2.0.0 also binds every 1.3.1 feature of the bound
      endpoints (deterministic and prehashed ECDSA, ML-DSA modes,
      ChaCha20-Poly1305, ECDH HKDF derivations, search filters and public
      keys, create / derive returning the record, factory wipe, the
      logger-key proof check) — what stays out is BACKLOG.md item 13;
      scope sets are internal and public (`ehem_auth_prefetch`,
      REQ-AUTH-014); a firmware check function, no automatic probe
      (`ehem_system_check_firmware`, REQ-SYS-015); public fields the
      device no longer returns are removed (`devid`, the DER signature
      metadata, …) and listed in the 2.0 migration notes; ECDSA
      signatures are raw `r || s`; one connection per request stays, with
      HTTP/1.1 pinned (REQ-NET-002). Phase 6: the hem-playground
      experiment is planned now (STEP-M14-280); CI usage of a virtual HEM
      — and with it the REQ-TEST-002 / REQ-BUILD-002 revisions — is
      planned after it (placeholder STEP-M14-290). The trace generator is
      committed (`scripts/trace/`, REQUIREMENTS-MANAGEMENT.md §4.3).
    - **Requirements:** 26 new (REQ-API-012 … 014, REQ-NET-007,
      REQ-TEST-008 / 009, REQ-AUTH-013 / 014, REQ-KEY-010 … 012,
      REQ-OPS-010 … 016, REQ-SYS-015 … 022), all approved; REQ-API-008
      superseded by REQ-API-012 and REQ-OPS-002 by REQ-OPS-010; the §6.2
      meaning changes (approved with the same statement) set the revised
      API / NET / BUILD / TEST / AUTH / KEY / OPS / SYS requirements to
      `needs-reverify` until the step that reworks each is done; record-only
      revisions keep their status. The per-REQ list is in each file's
      `source` line and in requirements/TRACE.md.
    - **Steps:** STEP-M14-010 … 320 — 010 harness (phase 1); 020 version
      line 2.0.0; 030 … 190 fixes and changed behaviour (phases 2–3); 200
      … 260 new endpoints (phase 4); 270 docs (phase 5); 280 the
      playground experiment and 290 the CI placeholder (phase 6); 300 the
      RC gate (phase 7); 310 physical validation and 320 the release gate
      (phase 8). Per-step proof is local (`./dev ci` on both compilers and
      both backends, ASan, the gates, the live suite on the virtual HEM);
      GitHub CI evidence is collected when the user pushes, at the RC gate
      at the latest (Claude commits, the user pushes — user decision
      2026-11-26).
- **MFW — firmware-pending** *(created by user decision 2026-08-07: one
  generic future milestone for every feature that is documented — or
  shipped dormant — but MISSING from the running firmware; nothing here
  can be built or verified until upstream routes it; re-swept on every
  firmware upgrade, items promote to a numbered milestone when they go
  live; re-checked at the M10 gate 2026-10-10 and at the M12 gate
  2026-10-27 — firmware still v1.2.2, list unchanged)*:
  - `DELETE /api/logger/{id}` — documented, handler exists, dispatch
    commented out (`/* not available in CC mode */`), every request
    404s (REQ-SYS-009 hook);
  - `POST /api/keymgmt/list` "extended version" — in Encedo Manager's
    endpoint registry; firmware implements GET only (REQ-KEY-001 hook);
  - `system/health` GET+POST — handler prototypes declared in `api.h`,
    never routed, no doc page;
  - `stream/*` (4 routes) and `x509/*` (7 routes — an undocumented
    device-side CA: ca/init, ca/cert, ca/sign, cert/<sn>, tls/init) —
    commented out of the v1.2.2 route table with handler code shipped
    (`api_crypto.c` stream blocks, `api_x509.c`);
  - `misc/rnd` — fully commented out (the reason `ehem_random`
    emulates via IV harvest); if a real RNG endpoint ever ships, swap
    the emulation for it.

Unscheduled items — the `system/upgrade` family, `hem-tool fw-upgrade`,
`system/config/provisioning`, `diag/*` — live in [BACKLOG.md](BACKLOG.md),
not in a milestone (user decision 2026-10-07).

## 12. Risks & open questions

1. **wolfSSL licensing (GPLv2-or-later/commercial) — decision recorded
   2026-10-09.** Binaries linking wolfSSL must comply with its GPL or use
   a commercial license; affects how encedo-pkcs11 (MIT) ships. The pinned
   5.7.2 tarball's `COPYING` is GPLv2 and its `LICENSING` says "GPLv2 (or
   at your option any later version) or a standard commercial license"
   (earlier revisions of this document said GPLv3 — re-check on every pin
   bump). **Decision (user, 2026-10-09, §1):** no published package
   bundles wolfSSL statically; the `-shared` SDK package (REQ-BUILD-010;
   until 1.2.1 also the `-shared` hem-tool, REQ-BUILD-005 rev 2) links it
   dynamically and the shared wolfSSL is published as a separate asset
   with its `COPYING`, its exact build configuration and the corresponding
   source tarball; the package archive carries only MIT/permissive
   notices. The static package uses a different library: **OpenSSL 3.x**
   (Apache-2.0; user decision 2026-10-12 at M12 planning, §11). Since M13
   this repository publishes no executable at all, so the tripwires —
   the configure-time warning on a static wolfSSL (REQ-BUILD-006) and the
   release scripts' symbol checks — guard the library packages alone;
   encedo-hem-tool's one-file binary is built on the OpenSSL package and
   carries no wolfSSL either.
   *Still open:* encedo-pkcs11's own shipping shape inherits the same
   dynamic-link position. REQ-BUILD-005 rev 2 was re-approved on
   2026-10-09.
2. **Login KDF — CLOSED (2026-10-06).** Was "Login-KDF discrepancy between
   official clients" (2026-07-16, itself superseding "Argon2 parameters
   not pinned"). There is no discrepancy: the current Encedo Manager
   (`assets/build.js` v0.68, `pbkdf2KeyDerive`; encedo-manager `b33c236`)
   derives with PBKDF2-HMAC-SHA256, 600 000 iterations, salt = the `eid`
   string — the same as the python client, the HEM API test suite and
   this SDK. The earlier text described Argon2 code in the Manager's
   legacy files (`assets/encedo.js` v0.67, `assets/core2.js`), which the
   current Manager does not run. Live: the dev device (my.ence.do) accepts
   the PBKDF2 login and issues bearers with `sub` = `U`, TTL ~3600 s,
   requested scope echoed (M2 gate, STEP-M2-070, 2026-07-16;
   `test_auth_live` again 2026-10-06), and Manager login to the same
   device with the same passphrase succeeded (attended check,
   2026-10-06) — the two derivations match. `sub` reports which stored key
   matched the token's `iss` — `U` UserKey, `M` MasterKey (firmware
   `api_auth.c:262-265`) — and says nothing about the KDF or the client
   that initialised the device. **Argon2 is not supported** (user decision
   2026-10-05). *Not known:* an older Manager release most likely did
   derive with Argon2; a device initialised by one would reject this
   SDK's login, and whether any is still in use cannot be told from the
   repositories. Supporting one would be a new decision through
   REQUIREMENTS-MANAGEMENT.md §6.2. Parameters: REQ-AUTH-001.
3. **Per-KID scope-token encoding unknown** — HEM-SDK-3 expects per-KID
   scopes; the auth doc shows only a free-form `scope` claim. *Resolved
   by:* reading the crypto/keymgmt doc pages and device experiments
   before M4. **PARTIALLY RESOLVED (M3, STEP-M3-040, 2026-07-16):** the
   per-KID scope is the exact claim `keymgmt:use:<kid-hex>`, and it is
   accepted by `GET /api/keymgmt/get/{kid}` live. A live probe on fw
   v1.2.2-DIAG additionally found that this endpoint **also accepts the
   prefix scopes `keymgmt:get` and `keymgmt:gen`** (both returned 200) —
   contradicting the python client's earlier OQ-16 ("only `keymgmt:use:<kid>`
   worked"), and confirmed in the firmware source (`api_keymgmt.c`
   `api_get_keymgmt_getkey` scope check accepts get-list / exact-use /
   create). The SDK ships the exact `keymgmt:use:<kid>` scope (max firmware
   compatibility; the REQ-KEY-003 decision), one cached token per KID.
   **RESOLVED (M4, STEP-M4-030, 2026-07-16):** crypto operations can
   **not** share a broader scope — `POST /api/crypto/exdsa/sign` matches
   the scope with a plain `strcmp` against `keymgmt:use:<kid>` (firmware
   `api_post_crypto_exdsa_sign`, api_crypto.c:456) and rejects `sub "M"`.
   Live probe: a `keymgmt:get`-scoped token — accepted by the *get*
   endpoint — is **403** for sign; get→sign on ONE cached
   `keymgmt:use:<kid>` token is 200 (test_sign_live). The shipped design
   stands: exact per-KID scope, one cached token per KID serving both
   read (get) and use (sign); details in REQ-OPS-001.
4. **Device TLS certificate model unknown** (self-signed? per-device CA?)
   — affects transport trust options and `hem-tool` UX. *Resolved by:*
   M1 gate against the real device plus the Python client's TLS handling.
5. **MinGW build friction for wolfSSL/libcurl** — less-trodden path than
   MSVC or Linux. M1 built and tested clean on MinGW. **MATERIALIZED at M2,
   RESOLVED same day (2026-07-16):** the X25519 crash on Windows
   (EXCEPTION_ACCESS_VIOLATION) turned out to be a missing `wolfCrypt_Init()`
   — required for wolfSSL's global RNG mutex, which the default-on (5.8.2+)
   curve25519 blinding locks on every call; pthread builds masked it via
   static mutex initializers. Fixed by wiring `wolfCrypt_Init/Cleanup` into
   `ehem_global_init/cleanup`; the `windows-mingw` CI job is re-enabled.
   Post-mortem in **KNOWN-ISSUES.md**.
6. **Mobile-auth flow under-documented** (`auth/ext-*.md` not yet
   analyzed) — *Resolved by:* doc analysis + device experiments at M8;
   the session design keeps the flow additive. **RESOLVED (M8,
   2026-07-23):** the doc pages proved accurate against firmware source
   with the divergences pinned in REQ-AUTH-006/007 (tester's ignored
   `exp`, dead bruteforce delay, header key order); the wholly
   UNDOCUMENTED part was the cloud notification broker — its session /
   registration / event API is now reconstructed and live-pinned in
   REQ-AUTH-008 (rev 4), including the two non-interchangeable session
   forms, the authreq `iat` clock validation, and all four `event/check`
   terminal shapes. The flow landed additively as designed: the ext
   bindings, broker client, and confirm engine are new surface; the one
   session-engine touch is the mobile branch at the ensure-token
   chokepoint (REQ-AUTH-010), leaving the passphrase path byte-identical.
7. **API doc may lag device firmware** (DISCREPANCIES.md exists for a
   reason) — *Resolved by:* every binding landing with an integration
   test against the real device; device behavior wins and is recorded in
   the affected REQ.
