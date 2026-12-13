# Encedo HEM C SDK — API guide (2.0)

The public headers in `include/ehem/` are the **per-symbol reference**:
every function, struct, enum, and macro carries its full contract there —
parameters, ownership, defaults, error mapping, and the firmware quirks
that shaped it (format decision, REQ-API-007, 2026-08-06). This guide is
the cross-cutting layer the headers cannot give you: the conventions every
call follows, a symbol index per header, and worked examples. A scripted
completeness gate (`check_docs_coverage`, part of the unit suite) keeps
this index in sync with the headers — a new public symbol that is not
indexed here fails the build's test run.

This guide describes encedo-hem **2.0**, which speaks the HEM REST API of
**firmware 1.3.x** ([Firmware compatibility](#firmware-compatibility)).
Related documents: [COVERAGE.md](COVERAGE.md) maps every path and method of
the firmware 1.3.1 OpenAPI file to its SDK binding (or records why it is
not bound); [KNOWN-ISSUES.md](../KNOWN-ISSUES.md) records what to know about
firmware 1.3.x and, as history, the firmware 1.2.2 bugs the 1.x SDK worked
around; [FW-1.3.1-DIFFERENCES.md](FW-1.3.1-DIFFERENCES.md) logs where the
virtual HEM, the OpenAPI file and the physical device differ; the two programs
under `examples/` are the runnable examples (the last section), and
[encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool) — the
command-line client, in its own repository since the SDK's 1.2.1 — is the
broadest living usage documentation: every binding is drivable from it.
Coming from a 1.x release? [Migrating from 1.x](#migrating-from-1x) lists
what 2.0 changes.

## Getting started

```c
#include <ehem/ehem.h>
#include <ehem/auth.h>
#include <ehem/keymgmt.h>
#include <ehem/system.h>
#include <stdio.h>

int main(void)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_key_page *keys = NULL;
    ehem_rc rc;
    size_t i;

    ehem_global_init();                    /* once per process (recommended) */

    ehem_options_init(&opts);              /* REQUIRED before overriding fields */
    opts.total_timeout_ms = 60000;         /* zero/absent fields keep defaults */

    rc = ehem_ctx_create("https://my.ence.do", &opts, &ctx);
    if (rc != EHEM_OK) { return 1; }

    rc = ehem_system_check_firmware(ctx, NULL);   /* 2.x: firmware 1.3.0+ */
    if (rc == EHEM_OK) {
        rc = ehem_login(ctx, "correct horse battery staple");   /* lazy: no I/O */
    }
    if (rc == EHEM_OK) {
        rc = ehem_key_list_all(ctx, 0 /* flags */, &keys);  /* auth HERE */
    }
    if (rc != EHEM_OK) {
        const ehem_error *e = ehem_last_error(ctx);
        fprintf(stderr, "failed: %s — %s (http %ld)\n",
                ehem_rc_str(rc), e->message, e->http_status);
    } else {
        for (i = 0; i < keys->listed; i++) {
            printf("%s  %s\n", keys->entries[i].kid,
                   keys->entries[i].label ? keys->entries[i].label : "");
        }
    }

    ehem_key_page_free(keys);              /* NULL-safe, like every _free */
    ehem_ctx_destroy(ctx);                 /* wipes credentials */
    ehem_global_cleanup();
    return rc == EHEM_OK ? 0 : 1;
}
```

Signing with a device key and verifying the result on the device:

```c
    ehem_signature *sig = NULL;
    rc = ehem_sign(ctx, kid_hex, EHEM_SIGN_ALG_ED25519, msg, msg_len,
                   NULL, 0, 0 /* flags */, &sig);
    if (rc == EHEM_OK) {
        rc = ehem_verify(ctx, kid_hex, EHEM_SIGN_ALG_ED25519, msg, msg_len,
                         NULL, 0, sig->sig, sig->sig_len);
        if (rc == EHEM_OK) {
            /* valid: the device answered {"verified": true} */
        } else if (rc == EHEM_ERR_VERIFY_FAILED) {
            /* checked by the device and NOT valid */
        } else {
            /* no verdict: transport, auth, device or protocol error */
        }
    }
    ehem_signature_free(sig);
```

## Conventions

### Context and threading

One `ehem_ctx` (opaque) = one HEM device, created from a URL + options,
destroyed with `ehem_ctx_destroy()` (which zeroizes credential material).
There is no global mutable state beyond `ehem_global_init()` /
`ehem_global_cleanup()`, which wrap the backends' process-global setup
(libcurl, the crypto library) and are idempotent. Since 1.2 init also checks that the
crypto library loaded at run time is the one the SDK was built against
(`EHEM_ERR_BACKEND_MISMATCH` otherwise — see the error model); a refused
init leaves the global state untouched, so cleanup is a no-op and a later
init re-checks. Two internal exceptions hold no per-connection state
(REQ-API-002 rev 5): the vendored cJSON's write-only parse-error record —
two contexts parsing on two threads at once may both write it (harmless, the
SDK never reads it, but a thread sanitizer may report it) — and test-only
hooks whose defaults the library itself never changes. In 2.x a context is used by one
thread at a time; internals keep all mutable state inside the context so a
per-context lock can be added later without redesign.

### Error model

Every fallible call returns `ehem_rc`. `EHEM_OK` is 0; the failure values
distinguish every condition a PKCS#11 backend must map: `EHEM_ERR_NETWORK`,
`EHEM_ERR_UNREACHABLE`, `EHEM_ERR_AUTH_EXPIRED`, `EHEM_ERR_AUTH_FAILED`,
`EHEM_ERR_SCOPE_DENIED`, `EHEM_ERR_USER_REJECTED`,
`EHEM_ERR_CONFIRM_TIMEOUT`, `EHEM_ERR_NOT_FOUND`, `EHEM_ERR_DEVICE`,
`EHEM_ERR_PROTOCOL`, `EHEM_ERR_ARG`, `EHEM_ERR_NOMEM`,
`EHEM_ERR_UNSUPPORTED`, `EHEM_ERR_BACKEND_MISMATCH`, `EHEM_ERR_STATE`,
`EHEM_ERR_VERIFY_FAILED`. The enum is append-only — values never renumber
(`EHEM_OK` 0 … `EHEM_ERR_BACKEND_MISMATCH` 14, `EHEM_ERR_STATE` 15,
`EHEM_ERR_VERIFY_FAILED` 16). The two 2.0 values:

| Value | Meaning | Produced by |
|---|---|---|
| `EHEM_ERR_STATE` | the device state forbids the operation now — not initialised, already initialised, busy (a software install or the post-init disk format), self-test failure (FLS), the object already exists, a read-only record, the repository not ready or full, the ML-DSA lock, the remote soft brick; retry later, initialise, wipe or wait | the device status table below: HTTP 409 and 503 on a device request |
| `EHEM_ERR_VERIFY_FAILED` | a verification ran and its result is "not valid" (`verified: false`, an OTP mismatch, a logger proof mismatch) — an expected outcome, not a device fault (a PKCS#11 `C_Verify` maps it to `CKR_SIGNATURE_INVALID`) | the verify bindings: `ehem_verify`, `ehem_hmac_verify`, `ehem_mldsa_verify`, `ehem_otp_verify`, `ehem_logger_key_verify` (REQ-OPS-003, REQ-OPS-005, REQ-OPS-008, REQ-OPS-012, REQ-SYS-021) |

`EHEM_ERR_BACKEND_MISMATCH` (added in 1.2) is
`ehem_global_init()`'s refusal of a crypto library other than the one the
SDK was built against (see "Crypto backend" below); the implicit init paths (`ehem_ctx_create()`
with the default transport, the login flow's first token acquisition) return
the same code, and nothing else works until the right library is installed.
`ehem_rc_str()` names any value. Detail for the LAST call —
HTTP status, the device's error payload, a human-readable message — is
retrievable from the context via `ehem_last_error()`; the returned struct
is context-owned and valid until the next call on that context. Its
`tls_expired` field (added in 1.1, append-only) is 1 when the call failed
TLS verification because the device certificate has expired — the one
failure a check-in can cure — so a caller can pick the remediation
without parsing the message.

**HTTP mapping.** Every device request (a path on the context's base URL)
maps a non-2xx status through one table, firmware 1.3.x's status classes
(REQ-API-013):

| Device status | `ehem_rc` | `ehem_last_error()->message` (after the path) |
|---|---|---|
| 400 bad input | `EHEM_ERR_ARG` | `HTTP 400 (rejected input)` |
| 401 token missing / invalid / expired | `EHEM_ERR_AUTH_FAILED` — on a scoped request only after one silent drop-cache, re-acquire and retry on a fresh connection | `HTTP 401 (authentication)` |
| 403 scope, role or device policy | `EHEM_ERR_SCOPE_DENIED` | `HTTP 403 (scope, role or device policy; declared scope '<scope>')` — 1.3.1 error bodies are empty, so the detail names the scope the call asked for |
| 403 on `GET` / `POST /api/auth/token`, `GET` / `POST /api/auth/init`, `POST /api/auth/ext/request`, `POST /api/auth/ext/token` (the device RTC is not set) | `EHEM_ERR_DEVICE` | `HTTP 403 (device RTC not set)` — after the one check-in recovery of the login challenge `GET` and of `ext/request` / `ext/token` (below); the token `POST` and `ehem_device_init()` report it at once |
| 404 path or object not found | `EHEM_ERR_NOT_FOUND` | `HTTP 404 (not found)` |
| 406 operation failed (flash write, crypto failure, …) | `EHEM_ERR_DEVICE` | `HTTP 406 (operation failed)` |
| 409 state conflict | `EHEM_ERR_STATE` | `HTTP 409 (device state: not initialised / already initialised / busy / self-test failure / exists / read-only / repository not ready or full)` |
| 413 JSON body over 7300 B | `EHEM_ERR_ARG` | `HTTP 413 (request body too large)` |
| 418 TLS required | `EHEM_ERR_ARG` | `HTTP 418 (TLS required: use an https:// URL)` |
| 503 remote soft brick | `EHEM_ERR_STATE` | `HTTP 503 (device remotely locked (soft brick); only check-in is served)` |
| 405, 411, 412, 414, 5xx, any other status ≥ 400 | `EHEM_ERR_DEVICE` | `HTTP <n>` |
| 1xx / 3xx (not expected) | `EHEM_ERR_PROTOCOL` | `HTTP <n>` |

`http_status` always carries the device status, so a device rejection
(`EHEM_ERR_ARG`, `http_status` 400 / 413 / 418) is told apart from the
SDK's own argument validation (`EHEM_ERR_ARG`, `http_status` 0); a body
the device does send (rare on 1.3.x) is kept in `device_payload`, except
for the requests whose reply carries secret material ("Memory and
ownership": `device_payload` stays NULL there). Every call — an argument
refusal included — replaces the previous call's detail, so
`ehem_last_error()` always describes the last call. On
`/api/auth/ext/init`, `ext/validate` and `ext/mac` — which check no clock —
a 403 is a scope / role refusal like any other (`EHEM_ERR_SCOPE_DENIED`).

The **cloud legs keep the generic 1.x table** — the check-in relay to
`checkin_url`, the `ehem_tls_recover()` register call (both absolute
`https://` URLs) and the notification broker: 401 → `EHEM_ERR_AUTH_FAILED`,
403 → `EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, any other status
≥ 400 → `EHEM_ERR_DEVICE` (`HTTP <n>`). A broker 503 or a cloud 409 says
nothing about the device's state.

Binding remaps that stay (each documented in its header; the 1.x key
search remap of a 404 to an empty page is gone — firmware 1.3.x answers no
match with an empty 200, so a search 404 is a route mismatch and reads
`EHEM_ERR_NOT_FOUND`, REQ-KEY-002):

| Binding | Remap | REQ |
|---|---|---|
| `ehem_ext_token` | 401 and 406 → `EHEM_ERR_AUTH_FAILED` (the authenticator's reply did not authenticate), distinguished in the detail: the 401 names a `ctx` that differs from the request's beside signature / expiry / replay, the 406 an approved scope that breaks the scope rules beside an unknown authenticator / scheme / ciphertext; 500 keeps the table's `EHEM_ERR_DEVICE` ("the device could not issue the token") | REQ-AUTH-007 |
| the login challenge (`GET /api/auth/token`) | 409 → `EHEM_ERR_STATE` with the detail "device not initialised, or busy (software install / disk format after init)" | REQ-AUTH-003 |
| `ehem_device_init` | each status explained in the detail, the rc the table's: 403 on either leg → `EHEM_ERR_DEVICE` "device RTC not set - run a check-in first"; 409 on either leg → `EHEM_ERR_STATE` and ONE unauthenticated `GET /api/system/status` naming the cause — "device already initialised" (`inited` absent; with "; its disks are still being formatted - poll ehem_system_status until format is done" when `format` is present and not `done` — firmware 1.3.1 formats only an initialised device, so this is the form a probe meets during the post-init format), "busy formatting the disks" (`inited` false and `format` present and not `done` — not produced by firmware 1.3.1), "self-test failure state (fls_state 0x..)", otherwise or when the probe fails "already initialised, busy, or in a self-test failure state" (the probe never changes the rc); on the commit: 406 → `EHEM_ERR_DEVICE` "writing the configuration failed; the device stays uninitialised - retry with a new challenge", 500 → `EHEM_ERR_DEVICE` "the device may already be initialised - check ehem_system_status before retrying" (a challenge 500: "the challenge could not be built - retry"), 401 → `EHEM_ERR_AUTH_FAILED` "init JWT rejected (signature or jti)", 400 → `EHEM_ERR_ARG` "cfg rejected - a field is missing or failed validation" (the challenge's dispatcher 400 / 401 keep the table's rc and detail); a 200 without `token` → `EHEM_OK` with nothing cached, a reply without `instanceid` → `EHEM_ERR_PROTOCOL` | REQ-AUTH-011 |
| `ehem_ext_validate` | each status explained in the detail; the rc is the table's — 401 → `EHEM_ERR_AUTH_FAILED` "reply rejected" (its JWT, or its jti unknown / spent / older than 24 h) after the shared path's one re-login and resend, 409 → `EHEM_ERR_STATE` "authenticator key already paired, key storage full or not ready, or the device is busy / not initialised / in a self-test failure state", 406 → `EHEM_ERR_DEVICE` "storing the authenticator key failed", 400 → `EHEM_ERR_ARG` "reply rejected (pid, label, epk claim or authenticator key)" with the note that a bad `epk` claim is found after the key was stored, 500 → `EHEM_ERR_DEVICE` (the key may be stored) | REQ-AUTH-006 |
| `ehem_key_delete`, `ehem_system_reboot` / `_shutdown`, the storage calls | a 2xx of the route's own reply, empty (the device's 200) or with a body → `EHEM_OK` (reboot / shutdown then drop the token cache) — read through the internal empty-2xx variant, as for `ehem_key_update`: an empty or token-less 200 met by the bearer acquisition stays that request's `EHEM_ERR_PROTOCOL` / 200, the operation is never sent and the cache is kept (not a status remap) | REQ-KEY-004, REQ-SYS-005, REQ-SYS-008, REQ-SYS-010 |
| `ehem_key_update` | a 2xx of the update route's own reply, empty (the device's 200) or with a body → `EHEM_OK` — read through the internal empty-2xx variant, so an empty or token-less 200 met by the bearer acquisition stays that request's `EHEM_ERR_PROTOCOL` and is never read as an update that succeeded | REQ-KEY-007 |
| `ehem_system_wipeout` | a 200, with or without a body → `EHEM_OK` (the session dropped); another 2xx → `EHEM_ERR_PROTOCOL` "unexpected HTTP", the session kept — read through the SDK's internal empty-2xx request variant; the plain shared path still reads an empty 2xx as `EHEM_ERR_PROTOCOL` | REQ-SYS-014 |
| `ehem_system_defrag_start` | 202 → `EHEM_OK`, `started` true, with or without a body (a report it cannot read is tolerated: `*out` NULL); 200 → `EHEM_OK`, `started` false, empty or — with `out` set — a readable report; a 200 whose report is unreadable (with `out` set) or another 2xx → `EHEM_ERR_PROTOCOL` (the same internal variant) | REQ-SYS-017 |

The **verify calls** read the 200 body instead (REQ-OPS-003, REQ-OPS-005,
REQ-OPS-008, REQ-OPS-012): `ehem_verify`, `ehem_hmac_verify`,
`ehem_mldsa_verify` and `ehem_otp_verify` return `EHEM_OK` only for
`{"verified": true}` (`ehem_otp_verify`: with exactly one integer `step`,
the matching step), `EHEM_ERR_VERIFY_FAILED` (`http_status` 200) for
`{"verified": false}` and `EHEM_ERR_PROTOCOL` for any other 200 — a
missing, `null`, non-boolean or repeated `verified`, an empty body, or a
body that is not exactly one JSON object (trailing data included) — fail
closed. Their non-2xx statuses follow the table above without a remap.

A binding may add detail text to a row (in 2.0 the raw-ECDH policy 403,
the `auth/init` 409 cause, the `defrag/check` / `start` 503 — "device has
not enough free RAM for the reclaim check now (retry later), or it is
remotely locked" —, the `defrag/start` 409 that carries the reclaim
report — "reclaim refused: <n> records fail the record check", the report
kept in `device_payload` — and the 409 of `ehem_otp_generate` /
`ehem_otp_verify` on a TOTP without `time` — "… or the device clock is not
set: run ehem_system_checkin or pass a time") without changing the row's
`ehem_rc`. The reclaim and clock details belong to the route's own reply:
a 503 or 409 that already answers the bearer acquisition (the login
challenge of a soft-bricked or busy device) keeps that request's detail —
the soft-brick row of the table, the login challenge's 409 row.

**Device request limits** (REQ-NET-007). Two device rules are deterministic,
so the SDK checks them before it acquires a token or sends anything, and
refuses with `EHEM_ERR_ARG` and `http_status` 0:

- a JSON request body longer than **7300 bytes** (the firmware's
  `MAX_POST_JSON_BODY`; it would answer 413 and close the connection) —
  the detail reads "request body <n> B exceeds the device limit of
  7300 B". The documented per-call maxima can add up to more: an
  `ehem_mldsa_verify` with an ML-DSA-87 signature (4627 B) carries at most
  798 B of message (fewer with a `sig_ctx`; the OAS says "about 780 B"),
  for example — its refusal adds "(use HashML-DSA or ML-DSA-mu for long
  messages)": a HashML-DSA or mu body always fits. The limit is internal —
  there is no public macro;
- a request under `/api/keymgmt/` or `/api/crypto/` on a context whose URL
  is `http://` — the device serves those only over HTTPS (it would check
  the bearer first and answer 418, so the SDK never puts a keymgmt or
  crypto token on a cleartext link). The detail reads "TLS required: the
  device serves /api/keymgmt/ and /api/crypto/ only over https://". Every
  other device path stays usable over `http://`: status, version, the
  login (`auth/token`) and `ehem_system_wipeout()` — the wipe after the
  1.3.1 upgrade, when the device has no TLS key yet.

The cloud legs (absolute URLs) are not device requests: neither rule
applies to them.

**The ML-DSA lock and the request timeout** (REQ-OPS-008, REQ-NET-004).
The device runs all ML-DSA work (`ehem_mldsa_sign`, `ehem_mldsa_verify`)
under one lock with a 30 s wait, and loading a key stored in the seed
format can wait up to another 30 s for it first. With the default
`total_timeout_ms` (`EHEM_DEFAULT_TOTAL_TIMEOUT_MS`, 30 s) a contended lock
shows up as `EHEM_ERR_NETWORK` (the SDK's own timeout) or as the device's
409 (`EHEM_ERR_STATE`) / 404, depending on the race. An application that
runs ML-DSA from several sessions at once sets
`ehem_options.total_timeout_ms` to at least 65000; the SDK does not extend
the timeout per call.

### Memory and ownership

Output structs handed back through a `**out` parameter are heap-allocated
by the library and released with their matching `ehem_*_free()` — all
NULL-safe. Byte buffers are
`(uint8_t *ptr, size_t len)` pairs; strings are NUL-terminated UTF-8.
Secret material (passphrase-derived keys, shared secrets, plaintexts,
tokens) is zeroized on free.

The SDK's own wire copies of that material are wiped too, before it gives
the memory back, on success and failure alike (REQ-API-014): the JSON
request string a call builds and the base64 encodings it makes on the way
(the plaintext of `ehem_encrypt()` and `ehem_hpke_seal()`, the key
material of `ehem_wrap()`, the message of `ehem_hmac()` /
`ehem_hmac_verify()`, the signed request JWT of
the login, `ehem_device_init()` and `ehem_ext_token()`), the response body
of the replies listed next (and every block the default transport's
buffer outgrows on the way, for any reply), the parsed reply and every
string in it, and the decode scratch buffers. The replies covered are those
carrying a shared secret (`ehem_ecdh()`, `ehem_mlkem_encaps()` /
`_decaps()`, `ehem_xwing_encaps()` / `_decaps()`), a plaintext or key
material (`ehem_decrypt()`, `ehem_hpke_open()`, `ehem_unwrap()`), a MAC
(`ehem_hmac()`),
derived keying material (`ehem_kdf()`, `ehem_ecdh_hkdf()` — its request
with the HKDF salt and info is wiped too), a one-time password
(`ehem_otp_generate()`; the code `ehem_otp_verify()` sends is wiped from
its request body too), random bytes (`ehem_random()`, and the IV of
`ehem_encrypt()`) and bearer tokens (the login, `ehem_device_init()`,
`ehem_ext_token()`); the
`Authorization` header copies of a bearer are wiped as well. A failure of
one of these requests never copies the reply into
`ehem_last_error()->device_payload` (it reads NULL — 1.3.x error bodies
are empty anyway); `http_status` and the message still say what happened.
Out of scope: buffers inside libcurl, the TLS library and the operating
system (socket and TLS record buffers), your own input buffers (wipe
them yourself when they hold secrets), and the output structs, which
their `ehem_*_free()` already zeroize.

Strings returned by `ehem_version()` and
`ehem_rc_str()` are static — never free them. Two outputs are allocated by
the caller instead. `ehem_build_info` (1.2): `ehem_build_info_get()` fills
your struct with static strings and cannot fail; its size is fixed for all
of 2.x — the 1.x layout, unchanged in 2.0.0 — and new facts take its
`reserved` slots, so any 2.x binary can call any 2.x library.
`ehem_key_type_info`: `ehem_key_type_parse()` fills your struct (a stack
local is fine) and allocates nothing; its size and layout are fixed for
all of 2.x as well.

### Options and the ABI

`ehem_options` uses a size/version discipline: `abi_size` is the first
field, stamped by `ehem_options_init()` — the ONLY supported way to
prepare the struct. The library reads only the fields the caller's
`abi_size` covers, and zero is always "use the default" for every scalar,
so the struct grows append-only across versions without breaking either
direction of the ABI. `ehem_init_params` (`ehem_init_params_init()`),
`ehem_hpke_params` (`ehem_hpke_params_init()`) and `ehem_attest_params`
(`ehem_attest_params_init()`) follow the same rule. Response parsing is tolerant everywhere: unknown
JSON fields are ignored (device firmware may be newer than the SDK);
missing REQUIRED fields are `EHEM_ERR_PROTOCOL` with detail.

**The 2.x ABI promise** (REQ-API-012; stated at `ehem_version()` in
`ehem.h`). The 2.x line is the shared library `libencedo-hem.so.2`
(`libencedo-hem.dll` on Windows — the DLL name carries no version) and
targets HEM firmware 1.3.x only. Within 2.x:

- exported symbols are never removed and never change signature;
  additions are minor versions (the `export_symbols` gate holds the 2.0
  baseline of exported names);
- `ehem_options` keeps `abi_size` as its first field, stamped by
  `ehem_options_init()`, and grows append-only with zero = default for
  every scalar; every other caller-allocated input struct that carries
  `abi_size` and an `*_init()` function (`ehem_init_params`,
  `ehem_hpke_params`, `ehem_attest_params`) follows the same rule;
- `ehem_rc` is append-only and never renumbered;
- a library-allocated output struct (one a call hands back through a
  `**out` parameter and that its own `ehem_*_free()` releases, and the
  context-owned `ehem_error`) may grow in minors — callers never size it;
  the element struct of an array it points to (`ehem_key_entry`) is
  indexed by the caller, so it keeps its size, and so does
  `ehem_logger_key_info`, which `ehem_logger_key()` hands back but
  `ehem_logger_key_verify()` also takes as a struct the caller filled
  (its layout too);
- `ehem_build_info`, a caller-allocated output struct, keeps its size for
  the whole 2.x line; a new fact takes a `reserved` slot;
- every other caller-allocated public struct without `abi_size`, input
  (for example `ehem_key_create_params`, `ehem_key_import_params`) or
  output (`ehem_key_type_info`, which `ehem_key_type_parse()` fills
  whole), and every public macro that sizes a member of a public struct
  keep their size and layout for the whole 2.x line.

Anything that breaks these rules is a major version. The 1.x line kept
the same disciplines under the 1.0 freeze (REQ-API-008) through 1.2.1;
what 2.0.0 changes is listed in [Migrating from 1.x](#migrating-from-1x).

### Authentication: passphrase and mobile

Both logins are **lazy** — they store the mode; the network exchange runs
at the first call that needs a bearer, and tokens are cached per scope
set (one entry per acquisition, serving every value it was requested for
— [Scopes](#scopes)) with expiry-aware silent refresh: an entry lives
until the bearer's own `exp` minus 60 s, read from its payload whatever
its size up to the device's 2048-character cap; when the `exp` cannot be
read, a passphrase login's bearer gets the 3600 s the SDK requested and a
bearer placed from outside the passphrase exchange (the mobile confirm
engine, `ehem_device_init()`) gets the firmware's default of 300 s.

- `ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:search")`: acquire ONE
  bearer for up to 8 scope values up front — one passphrase login, or one
  phone push in mobile mode — and serve every member from it until it
  expires. A set an unexpired entry already covers (any order) sends
  nothing (`EHEM_OK`); a context with no session is
  `EHEM_ERR_AUTH_EXPIRED` and an invalid list `EHEM_ERR_ARG`, both before
  any I/O. The bearer never crosses the API. Firmware 1.3.x matches scopes
  exactly, so a prefetched set is the way to fewer logins and pushes.

- `ehem_login(ctx, passphrase)`: eJWT challenge–response (PBKDF2-SHA256
  600k, salt = the challenge `eid`; X25519 ECDH; HMAC-SHA256-signed JWT).
  `ehem_options.no_credential_retention` scrubs the passphrase after the
  first acquisition; `ehem_logout()` drops credentials + the token cache.
- `ehem_login_mobile(ctx)`: push confirmation on a paired phone (the
  `auth/ext` flow + the cloud notification broker). Each acquisition — the
  first use of a scope, or one `ehem_auth_prefetch()` of a whole set —
  is ONE push and blocks up to `ehem_options.confirm_timeout_ms` (default
  60 s); it fails with `EHEM_ERR_USER_REJECTED` or
  `EHEM_ERR_CONFIRM_TIMEOUT` — distinct by design. The bearer lives as
  long as the phone's authreply `exp` (the Encedo app stamps 15 min; the
  device caps it at 12 h, 5 min when absent). Pairing management
  itself always needs a passphrase login (the device demands `sub="U"`).
  The SDK composes the QR payload the phone scans (`ehem_ext_qr_payload`:
  `hash` = base64(SHA-256(request)) — the app checks it against the request
  the pairing link serves); rendering it is the caller's (encedo-hem-tool's
  `ext pair` draws a terminal QR).
- The pollable confirm engine (`ehem_ext_confirm_begin/poll/wait/cancel`)
  serves consumers that cannot block.
- The optional `ehem_options.confirm_notice` hook fires once per
  DELIVERED push (scope — the space-separated set string for a set — +
  effective wait) so a UI can announce what is
  waiting on the phone — encedo-hem-tool's `mobile:` lines use it; the
  library itself never prints.

### Scopes

Bearer tokens are scope-bound, and firmware 1.3.x matches a required
scope **exactly** and case-sensitively against the token's scope (the one
prefix match is `storage:disk`, whose disk number and `:ro` / `:rw` the
device reads from the value). System/logger/storage bindings use their
fixed scopes (`system:config`, `logger:get`, `storage:disk<N>[:rw]` — the
storage scope CARRIES its arguments); key-management
list/search/create/delete/update/import use their family scopes; **every
per-key crypto operation uses the exact scope `keymgmt:use:<kid>`**, so one
cached token per KID serves get + sign + verify + ECDH + cipher + PQC on
that key. The cache handles all of this transparently.

**Scope sets.** No scope stands in for another — there is no "broader"
scope on 1.3.x — but one token can carry up to 8 values and grants each of
them. The SDK keeps one cache entry per acquired set and serves a call
from any unexpired entry whose set contains every value the call needs, in
any order (the newest such entry first); a miss acquires exactly what the
call needs. `ehem_auth_prefetch()` acquires a set up front (one login, or
one push in mobile mode); a binding that needs two scopes in ONE token
(X-Wing, HPKE with `ext_kid`) requests the pair itself. On the wire a
one-value scope is a JSON string (the 1.x bytes) and a set a JSON array in
the given order — the login eJWT's `scope` claim and the `ext/request`
body alike; the device issues a token of the same form. A 401 on a request
sent with a set's bearer drops it for every member and re-acquires the
whole set once.

**Any-token endpoints** (REQ-OPS-010, decision D11). A few firmware 1.3.x
endpoints check no scope, only that a bearer sent to them is valid. In
2.0.0 that is `ehem_random()` (`GET /api/crypto/random/<n>`): an
uninitialised device answers it without a token, an initialised one
accepts any valid bearer, of every role. `ehem_system_attest()` without a
`kid` (`POST /api/system/config/attestation`) behaves the same way (with a
`kid` it requests exactly `keymgmt:use:<kid>`). `ehem_hpke_seal()`
to an external public key (`params->pubkey` + `kem`, `POST
/api/crypto/hpke/seal`) is one too, but the device treats it differently in
two ways: it always needs a token (an uninitialised device answers 409
before it looks at one), and it refuses a bearer of role `M` (403). (A seal
to a `kid` uses that key's `keymgmt:use:<kid>`, like every per-key call.)
Such a call picks its `Authorization` header in this order:

1. the newest unexpired bearer the context has cached, whatever its scope
   (seeded or logged in for — for example the `keymgmt:use:<kid>` an earlier
   `ehem_key_get()` cached): no login, no phone push;
2. nothing cached, but a session is in effect (`ehem_login()` or
   `ehem_login_mobile()` since the context was created or since the last
   `ehem_logout()`): ONE bearer for `keymgmt:search` — the narrowest real
   read-only grant — through the normal path (one passphrase login, or one
   push in mobile mode), which then serves later any-token calls by rule 1.
   A session whose passphrase was scrubbed (`no_credential_retention`) has
   nothing to log in with: `EHEM_ERR_AUTH_EXPIRED` with no I/O, as for any
   cache miss;
3. neither: no `Authorization` header — what a fresh, uninitialised device
   expects of `ehem_random()`. An initialised device answers 401 →
   `EHEM_ERR_AUTH_FAILED`, `http_status` 401, detail "device is
   initialised: log in first (ehem_login or ehem_login_mobile)"; nothing
   is retried.

A 401 to a bearer that was sent (reused or acquired) drops it from the
cache and retries once with a fresh `keymgmt:search` bearer when a session
is in effect (the scoped calls re-acquire the dropped set instead). A
session whose passphrase was scrubbed (`no_credential_retention`) cannot
acquire that bearer: the call returns `EHEM_ERR_AUTH_EXPIRED` with
`http_status` 0 and resends nothing, as under rule 2. Without a session
the 401 stays `EHEM_ERR_AUTH_FAILED`. The device still validates every
bearer it is sent.

**The scope grammar, checked before any I/O.** Every scope the SDK
requests — through an authenticated binding (passphrase or mobile mode),
`ehem_auth_prefetch()`, `ehem_ext_request()` or `ehem_ext_confirm_begin()`
— must pass the
firmware 1.3.x rules (`<ehem/auth.h>`, "Scopes"); otherwise the call fails
`EHEM_ERR_ARG` with `http_status` 0 and the offending value in
`ehem_last_error()`, and nothing is sent. (On the login — every
authenticated binding in passphrase mode — the device would refuse it only
after consuming the login challenge, with a 400 that counts toward its
device-wide login failure delay: more than 3 failures slow every client's
login replies to 1.5 s. `ext/request` — `ehem_ext_request()`,
`ehem_ext_confirm_begin()` and so mobile mode — consumes no challenge and
is not delayed; there the check saves the device request it would answer
with 400 and, on the confirm paths, the broker session.)

- A **value** is at most 44 characters and exactly one of: the fixed names
  `auth:ext:pair`, `system:config`, `system:upgrade`, `system:shutdown`,
  `logger:get`, `logger:del`, `keymgmt:list`, `keymgmt:search`,
  `keymgmt:get`, `keymgmt:del`, `keymgmt:gen`, `keymgmt:upd`,
  `keymgmt:imp`, `keymgmt:derive`; `keymgmt:use:` + exactly 32 hex digits
  (either case; the key need not exist); `storage:disk0` or
  `storage:disk1`, optionally + `:ro` or `:rw`. Everything else is
  invalid — `storage:disk2` (DEBUG firmware builds only), the x509 scopes,
  another case (`KEYMGMT:LIST`), trailing data, `""`.
- A **list** (one token for several values — a scope set) is 1..8 valid
  values joined by exactly one ASCII space — no leading, trailing or double
  space — with no value twice and at most one `storage:*` value; the detail
  of a refused list names the offending value (the invalid member, the
  repeated value, the ninth value or the second `storage:*` value) or, for
  a spacing fault, the spacing rule.
- `ehem_auth_prefetch()`, `ehem_ext_request()` and
  `ehem_ext_confirm_begin()` take one value or a list (the confirm engine
  then asks the phone once for the whole set).
- A device 400 that still arrives for a requested scope (a target whose
  rules are narrower) is `EHEM_ERR_ARG` with `http_status` 400 and the scope
  named in the detail; on `ext/request` the detail names the `epk` too (the
  device can still refuse a non-X25519 or low-order key).

### Crypto backend

The SDK is built against one crypto library, chosen at configure time with
`EHEM_CRYPTO_BACKEND`: **wolfSSL** (the default, linked dynamically in
the `-shared` package) or **OpenSSL 3** (the static SDK package — the plain
asset name from 1.2.0 — and encedo-hem-tool's one-file binary built on
it). The
public headers name neither — no `ehem_*` type depends on the choice — and
`ehem_build_info_get()` tells a program which one it got, the version it
was compiled against, the version loaded and how each library is linked.
`ehem_global_init()` checks the loaded library before anything else uses
it, and refuses it with `EHEM_ERR_BACKEND_MISMATCH`:

- **wolfSSL** — the loaded version must equal the compiled one exactly,
  and a known-answer self-test runs every wolfCrypt struct the SDK
  allocates itself inside guard-banded buffers. wolfSSL's struct layouts
  depend on its build options, so a library with the same soname but a
  different version or configuration would otherwise corrupt memory (the
  1.1.0 hem-tool crashed that way on Ubuntu's `libwolfssl.so.42`).
- **OpenSSL 3** — the loaded major version must equal the compiled one
  (OpenSSL keeps its ABI within a major; its objects are opaque), and
  known answers (HMAC-SHA256, SHA-256) must come out of the library. An
  OpenSSL configuration that leaves the default provider unloaded fails
  this check.

The libcurl the SDK talks through is not checked; its version is reported
the same way.

### TLS trust

Three modes via `ehem_options.tls_mode`: `EHEM_TLS_SYSTEM` (default),
`EHEM_TLS_CA_FILE` (pinned CA via `ca_file`), `EHEM_TLS_INSECURE`
(explicit lab opt-in). Cloud legs (check-in relay, notification broker,
TLS recovery) are ALWAYS verified regardless of the mode — the relaxation
applies only to the device connection. An `http://` device URL is accepted,
but key management and crypto calls on it are refused locally (the device
serves them only over HTTPS — "Device request limits" in the error model);
every other call (status, version, the login, the check-in, the system,
logger and storage calls) works over plain HTTP. Firmware 1.3.x speaks TLS
1.3 only (suites `TLS_CHACHA20_POLY1305_SHA256` and
`TLS_AES_256_GCM_SHA384`), so the libcurl the SDK runs on needs a TLS
library with TLS 1.3 — every release package's does.

**Connections.** The default transport speaks HTTP/1.1 only (the device
accepts no other request line; libcurl builds that offer HTTP/2 by ALPN
are pinned to 1.1) and opens one connection per request. Firmware 1.3.x
keeps a connection open only when the request asks for it with
`Connection: keep-alive`; the SDK never asks, so each reply closes its
connection and the next call dials (and handshakes) again — the same
model as with firmware 1.2.2. A TLS front end in between (a virtual HEM)
may answer `Connection: keep-alive` on its own; the SDK closes anyway.

### Automatic recoveries

The SDK heals the known device pathologies with bounded, opt-out-able
retries (at most one each per request):

- **Expired device certificate** → check-in → single retry on a fresh
  connection (`no_auto_checkin` opts out; `ehem_cert_refreshed()` reports
  it happened — only when the retry verified). A failed check-in returns
  the original TLS error (`tls_expired` 1) with the check-in's error in the
  detail — except a busy device's 409 (below). Firmware 1.3.x stores a
  renewed certificate the check-in delivers but serves it only after a
  reboot, so the retry normally still meets the expired certificate: the
  original TLS error returns (`tls_expired` 1, `ehem_cert_refreshed()`
  false) with a detail that says what the check-in's leg 3 answered —
  "…; check-in completed: the device accepted the renewed certificate;
  reboot required to apply (ehem_system_reboot)" (`newcrt` `OK`), "…;
  check-in completed, but the device refused the delivered certificate"
  (`ERROR`), or "…; check-in completed, but the cloud delivered no
  certificate" (no `newcrt`). The SDK never reboots the device itself: a
  reboot ends every token of every user of the module, so calling
  `ehem_system_reboot()` (then repeating the request) is the caller's
  decision.
- **Device clock drift / unset RTC** (the firmware 1.2.2 development
  unit's RTC ran ~8 % fast; firmware 1.3.x with `trusted_ts` off also sets
  its clock from each login's `iat` — KNOWN-ISSUES) → drift-gated single check-in + retry on login 401 /
  challenge 403 / stale mobile authreq. The RTC 403 of the login challenge
  `GET` and of `ext/request` / `ext/token` gets one check-in + retry; when
  the 403 stands (recovery off with `no_auto_checkin`, already spent, the
  check-in failed other than with a busy device's 409 (below), or a second
  403) the call fails `EHEM_ERR_DEVICE` "device RTC not set"
  (`http_status` 403). The token `POST` has no
  recovery of its own: its 403 is that `EHEM_ERR_DEVICE` at once.
  `ehem_device_init()` never checks in by itself: its 403 is the same
  `EHEM_ERR_DEVICE`. A drift recovery whose check-in fails keeps
  `EHEM_ERR_AUTH_FAILED` — except a busy device's 409 (below). A device
  whose clock is still its uptime (RTC not set, `trusted_ts` off: the
  challenge `exp` is below 1631050000) shows no drift: its login 401 is
  `EHEM_ERR_AUTH_FAILED` at once, with no check-in. The mobile drift
  recovery reads the authreq's `iat` whatever the authreq's size.
- **Proactive**: `checkin_on_login` runs one best-effort check-in before
  the first token acquisition — recommended for session-oriented
  consumers (a PKCS#11 module).
- 401 on a scoped request → invalidate + re-acquire + retry once.

None of them loops: a 409 (busy) met during a recovery surfaces as
`EHEM_ERR_STATE` once. Firmware 1.3.1 answers 409 on check-in too while a
software install or the post-init disk format runs, so a certificate, RTC
or drift recovery whose check-in the device refuses with 409 ends in
`EHEM_ERR_STATE`, `http_status` 409, the original cause kept in the
detail (`tls_expired` stays 1 for the certificate case); a 409 on the
retried request maps through the table to the same value. The login's own
409 (challenge `GET` or token `POST`) runs no check-in at all (a check-in
cures neither "not initialised" nor "busy").

Anything beyond these is the caller's policy: the SDK does no generic
retries (`request_pace_ms` offers optional client-side pacing for
rate-sensitive devices).

### Firmware compatibility

**Supported firmware.** encedo-hem 2.x speaks the HEM REST API of firmware 1.3.x and supports
**firmware 1.3.0 and newer**; a device that stays on firmware 1.2.x needs
encedo-hem 1.2.1 (or older). The SDK never probes the firmware by itself —
no other call, `ehem_ctx_create()` and `ehem_login()` included, sends the
request — so a consumer calls **`ehem_system_check_firmware(ctx, out)`**
once per session, at connect, before any cryptographic work (the example
above does). It sends one unauthenticated `GET /api/system/version` (any
device state, plain HTTP allowed) — plus, as for every call, the
expired-certificate recovery of [Automatic recoveries](#automatic-recoveries)
when the device's TLS certificate has expired and `no_auto_checkin` is off
(the three check-in legs, then the `GET` once more) — and reads the version
from `fwv` — the last `v<major>.<minor>.<patch>` token (each number a run of
1 to 9 decimal digits), an optional `-<suffix>` such as `-DIAG`, `-DEBUG` or
the virtual HEM's `-sim` allowed:

| `fwv` | Result |
|---|---|
| 1.3.0 or newer (`… v1.3.1`, `… v1.3.1-DIAG`, `… v1.3.2-sim`, `… v1.4.0`, `… v2.0.0`) | `EHEM_OK`; with a non-NULL `out`, `*out` is the `ehem_version_info` (free with `ehem_system_version_free`) — a newer firmware than the SDK knows is the caller's risk |
| below 1.3.0 (`… v1.2.2-DIAG`) | `EHEM_ERR_UNSUPPORTED`, the detail naming both versions: "device firmware v1.2.2 is not supported by encedo-hem 2.x (requires v1.3.0 or newer; encedo-hem 1.2.1 supports 1.2.x); fwv '…'" |
| no version token (`garbage`, `… v1.3`, an empty string) | `EHEM_ERR_PROTOCOL`, "system/version: cannot read a firmware version from '<fwv>'" |

Every failure leaves `*out` NULL; a NULL `ctx` is `EHEM_ERR_ARG` with no
I/O, and a transport or device failure of the request returns as
`ehem_system_version()` returns it. Why check: against firmware 1.2.x most
2.x bindings fail loudly (no `verified` member, raw `r || s` signatures
refused), but an ECDH-derived encryption or wrap would silently run
without the caller's HKDF context, because 1.2.2 ignores the unknown
field. Every `ehem_system_version()` reply carries the same parsed numbers
(`fw_major` / `fw_minor` / `fw_patch`, -1 when `fwv` has no token). The
live test suite's own firmware gate is stricter — 1.3.x only
(tests/README.md).

**Upgrading a device to firmware 1.3.1** (REQ-SYS-014). Firmware 1.3.1
cannot read a key storage written by an earlier firmware — its own master
key, a 32-bit type field and a CRC32 record check; there is no migration —
so after the upgrade the stored keys, the TLS key and certificate included,
are unreadable and the device serves no HTTPS. The configuration (the user
key) still reads, so the way back is a wipe over plain HTTP and a new
initialisation:

1. create a context on the device's `http://` URL and `ehem_login()` with
   the existing passphrase — the login and `POST /api/system/config` are
   not TLS-only (REQ-NET-007 refuses only `/api/keymgmt/` and
   `/api/crypto/` on an `http://` context);
2. `ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC)` — 1.3.1 accepts it in a
   failure (FLS) state too (not under a remote lock or soft brick: the
   passphrase login, or every request, is refused there until the next
   power-up); the device answers 200, wipes ~2 s later and restarts
   uninitialised (`EHEM_WIPE_FACTORY` also formats a PPA's internal disk,
   web UI included — only for a change of owner or a device in a bad
   state);
3. `ehem_system_checkin()` when the device clock is unset, then
   `ehem_device_init()` with the new personalisation (a PPA formats its
   disks afterwards and answers 409 until `ehem_system_status()` `format`
   reads `done`);
4. HTTPS: a PPA's classic wipe keeps the `/tmp` TLS files, which serve
   HTTPS only while the device is uninitialised; after the init it loads
   its TLS material from the key storage, which is empty — restore it with
   `ehem_tls_recover()` over the `http://` URL and reboot
   (`ehem_system_reboot()`).

## Migrating from 1.x

2.0.0 is a major version: the HEM firmware 1.3.x API changes public
structs, limits, encodings and outcomes, so the 1.0 ABI freeze ends with
1.2.1 and 2.0.0 starts the 2.x promise above. This section lists every
removal, rename, signature change and changed outcome between 1.2.1 and
2.0.0; each 2.0 change adds its rows here with the change itself.

| Area | 1.x (up to 1.2.1) | 2.0.0 | What to do |
|---|---|---|---|
| Version | `ehem_version()` `"1.2.1"`; the CMake package and `encedo-hem.pc` at 1.2.1 | `"2.0.0"` (also in the `User-Agent`, `encedo-hem/2.0.0`); package and `encedo-hem.pc` at 2.0.0 | The CMake package version file is `SameMajorVersion`: `find_package(encedo-hem 1.2 …)` does not find 2.x — ask for `find_package(encedo-hem 2 …)` (or `2.0.0 EXACT`) |
| Shared library | `libencedo-hem.so.1` (SONAME 1) | `libencedo-hem.so.2` / `.so.2.0.0` (SONAME 2); the Windows DLL stays `libencedo-hem.dll` | Rebuild and relink against the 2.0 headers: a program linked to `.so.1` keeps needing `.so.1`; on Windows there is no side-by-side install — ship the 2.0 DLL with the program built against it |
| Supported firmware | HEM firmware 1.2.2 | HEM firmware 1.3.x only | Devices that stay on 1.2.2 stay on encedo-hem 1.2.1 or older |
| ABI promise | the 1.x promise (REQ-API-008, frozen at 1.0.0) | the 2.x promise (REQ-API-012; "Options and the ABI" above) | Code built against a 2.x header runs against any later 2.x library |
| Error enum | 15 values, `EHEM_OK` … `EHEM_ERR_BACKEND_MISMATCH` (14) | `EHEM_ERR_STATE` (15) and `EHEM_ERR_VERIFY_FAILED` (16) appended; no value renumbered | Add both to your error table (a `switch` over `ehem_rc` without `default` now warns); `ehem_rc_str()` names them |
| Device HTTP 400 | `EHEM_ERR_DEVICE` | `EHEM_ERR_ARG`, `http_status` 400 | Treat it as rejected input; `http_status` 0 vs 400 tells the SDK's own validation from the device's (encedo-hem-tool maps `EHEM_ERR_ARG` to its usage exit code until it refines by `http_status`) |
| Device HTTP 409 / 503 | `EHEM_ERR_DEVICE` | `EHEM_ERR_STATE` (409 state conflict, 503 remote soft brick) | Retry later, initialise, wipe or wait — not a device fault |
| Device HTTP 413 / 418 | `EHEM_ERR_DEVICE` | `EHEM_ERR_ARG` (and refused locally first — next two rows) | Shorten the request; use an `https://` URL |
| Key get / delete / update of an unknown KID | the device's 406 → `EHEM_ERR_NOT_FOUND` (`map_406_not_found`) | the device's 404 → `EHEM_ERR_NOT_FOUND`; a 406 is now a storage failure → `EHEM_ERR_DEVICE` | Nothing for "not found"; a 406 from these calls is no longer "not found" |
| 403 from the four RTC-checking auth endpoints | `EHEM_ERR_SCOPE_DENIED` on the login and the ext login (`ehem_device_init` already said `EHEM_ERR_DEVICE`) | `EHEM_ERR_DEVICE` "device RTC not set" on all four (`auth/token`, `auth/init`, `ext/request`, `ext/token`); the login challenge `GET` and `ext/request` / `ext/token` first run their one check-in + retry, the token `POST` and `ehem_device_init()` do not | Run `ehem_system_checkin()`; for the challenge `GET`, `ext/request` and `ext/token`, leaving `no_auto_checkin` off does that for you. A 403 from `ext/init` / `validate` / `mac` and every other endpoint stays `EHEM_ERR_SCOPE_DENIED` |
| Login 409 (challenge `GET` or token `POST`) | `EHEM_ERR_DEVICE` | `EHEM_ERR_STATE`, "device not initialised, or busy (software install / disk format after init)" | Initialise the device, or wait for the install / format to end |
| Automatic recovery whose check-in the device refuses with 409 (busy; 1.3.1 checks busy on check-in) | the original outcome: `EHEM_ERR_NETWORK` (expired certificate), `EHEM_ERR_SCOPE_DENIED` (RTC 403), `EHEM_ERR_AUTH_FAILED` (drift 401) | `EHEM_ERR_STATE`, `http_status` 409, the original cause in the detail (`tls_expired` stays 1 for the certificate); any other failed check-in keeps the original outcome (the RTC 403's now `EHEM_ERR_DEVICE`) | Wait for the install / format to end and repeat the call |
| Automatic certificate recovery whose retry still meets the expired certificate | the original TLS error (`tls_expired` 1) with "… check-in completed and the device accepted a certificate update, but it still serves the old certificate - a device reboot may be required to apply it", whatever the check-in answered (firmware 1.2.2 never installed a check-in certificate) | the same rc and `tls_expired` 1, `ehem_cert_refreshed()` false; the detail follows the check-in's leg-3 `newcrt`: "…; check-in completed: the device accepted the renewed certificate; reboot required to apply (ehem_system_reboot)" (`OK`), "…; check-in completed, but the device refused the delivered certificate" (`ERROR`), "…; check-in completed, but the cloud delivered no certificate" (absent); still no automatic reboot | On "reboot required to apply" call `ehem_system_reboot()` when a reboot suits every user of the module, then repeat the request; a refused or undelivered certificate needs `ehem_system_checkin()` later or a manual install (`newcrt_chain`, `ehem_system_config_install_cert()`); match on `tls_expired`, not on the text |
| JSON body over 7300 B | sent; the device answered 413 (`EHEM_ERR_DEVICE`) | refused locally: `EHEM_ERR_ARG`, `http_status` 0, nothing sent and no login | Keep per-call inputs within the limit (for example the message of an ML-DSA-87 verify) |
| `/api/keymgmt/` or `/api/crypto/` on an `http://` context | sent with the bearer; the device answered 418 (`EHEM_ERR_DEVICE`) | refused locally: `EHEM_ERR_ARG`, `http_status` 0, no bearer acquired or sent | Use the `https://` URL; auth and system calls (status, login, wipeout) still work over `http://` |
| A requested scope the firmware 1.3.x rules reject (any authenticated binding, `ehem_ext_request`, `ehem_ext_confirm_begin`) | sent: firmware 1.2.2 copied any string; on 1.3.x the login (passphrase mode) consumed its challenge first and the device's 400 surfaced as `EHEM_ERR_DEVICE` "HTTP 400" (counting toward the device-wide login failure delay); `ehem_ext_request`, `ehem_ext_confirm_begin` and mobile mode got a plain device 400 from `ext/request` — `EHEM_ERR_DEVICE` "HTTP 400", no challenge consumed, no delay count (the confirm paths after opening the broker session) | `EHEM_ERR_ARG`, `http_status` 0, the value named in the detail, before any I/O — no challenge, no broker leg, no push ([Scopes](#scopes)); a device 400 that still arrives names the requested scope (`http_status` 400) | Request exact values only: a fixed name, `keymgmt:use:<32 hex>`, `storage:disk<0\|1>[:ro\|:rw]` |
| `ehem_ext_request()` / `ehem_ext_confirm_begin()` `scope` | free text of at most 1023 bytes, sent as one JSON string | one value or a scope set of up to 8 values separated by single spaces, by the grammar above (a 45-character value, another case, an x509 scope, nine values, a duplicate, a double space → `EHEM_ERR_ARG`); a set goes out as a JSON array, so one push asks for all of it and the approval serves every member | Pass exact values; join several with single spaces to get them approved at once (signatures unchanged) |
| Fewer logins and pushes | "request broader scopes": firmware 1.2.2 matched a required scope by prefix, so a wider scope served narrower calls | firmware 1.3.x matches exactly — a wider scope no longer serves anything else (a 403); new `ehem_auth_prefetch(ctx, "a b c")` acquires ONE bearer for up to 8 values (one passphrase login, or one phone push in mobile mode) and the cache serves every member from it; the mobile bearer lives as long as the phone's authreply `exp` (15 min from the Encedo app; device cap 12 h) | Replace broader-scope requests by a prefetched set of the exact values the session will use (encedo-pkcs11 / encedo-hem-tool mobile users get fewer pushes at their pin bumps) |
| ExtAuth `epk` / `pid` (`ehem_ext_init`, `_validate`, `_mac`, `_request`) | standard base64 decoding to 32 bytes: 43..46 characters, the unpadded or a non-canonical form accepted and sent — firmware 1.3.x answers those with 400 | strict standard base64 of exactly 32 bytes — 44 characters ending in one `=`, canonical, no whitespace; anything else (unpadded, a URL-safe `-` / `_`, a non-canonical last character such as `…B=` for `…A=`) is `EHEM_ERR_ARG`, `http_status` 0, nothing sent (no login either) | Pass the padded standard base64 the device and the broker emit; re-encode the 32 decoded bytes when in doubt |
| `ehem_ext_validate()` outcomes | 406 → `EHEM_ERR_DEVICE` "ExtAuth slots full (max 8) or this authenticator key is already paired" (firmware 1.2.2 answered 406 for every import failure) | a re-pair of the same authenticator key (or key storage full / not ready, or the device state) is 409 → `EHEM_ERR_STATE`; 406 → `EHEM_ERR_DEVICE` means storing failed (flash write / repository read); 400 → `EHEM_ERR_ARG`, `http_status` 400: the reply was rejected (pid, label 1..64 printable, `epk` claim, authenticator key) — a bad `epk` claim is found after the key was stored; 500 → `EHEM_ERR_DEVICE`, the key may be stored. No pairing cap at validate | Unpair (`ehem_key_delete`) before pairing the same key again; after a 400 or 500, check the `EXTAID` keys and delete a stray pairing — the SDK deletes nothing on its own |
| `ehem_ext_request()` / `ehem_ext_confirm_begin()` `ctx_str` / `note` | documented as 1..64 / 1..128 characters (the check counted bytes); firmware 1.2.2 dropped an out-of-range value | 1..64 / 1..128 BYTES (UTF-8), refused before any I/O with `EHEM_ERR_ARG`, `http_status` 0, the byte count in the detail (firmware 1.3.x would answer 400) — by `ehem_ext_confirm_begin()` too, before its broker session, like an invalid scope; `ctx` is bound into the authreq | Count bytes: a `ctx` of multi-byte characters holds fewer than 64 of them |
| `ehem_ext_token()` with an authreply whose `ctx` differs from the request's (another value, missing, added) | accepted by firmware 1.2.2 (`ctx` was only copied) | 401 → `EHEM_ERR_AUTH_FAILED`, the detail naming the `ctx` mismatch; the nonce is not consumed, so the right authreply still redeems | An authenticator echoes the request's `ctx` exactly (none when none was requested) |
| `ehem_ext_token()` bearer lifetime and failures | the authreply's `exp` verbatim (1.2.2); a token build failure was a 200 without `token` → `EHEM_ERR_PROTOCOL` | `exp` = the authreply's, capped at now + 12 h; absent (or -1) → now + 5 min; any other value ≤ 0 → 401; 406 also for an approved scope that breaks the scope rules (still `EHEM_ERR_AUTH_FAILED`); 500 → `EHEM_ERR_DEVICE` | Nothing for the confirm engine (the cache reads the bearer's own `exp`); an authenticator that wants more than 12 h confirms again |
| `ehem_storage_unlock()` / `ehem_storage_lock()` disk 2 | accepted (disks 0..2); sent with scope `storage:disk2` | `EHEM_ERR_ARG`, nothing sent: disk 2 exists only on DEBUG firmware builds, whose scope the grammar refuses | Use disk 0 (plaintext) or 1 (encrypted) |
| `ehem_storage_unlock()` / `ehem_storage_lock()` refusals | firmware 1.2.2: a disk or mode the build does not support → 406 → `EHEM_ERR_DEVICE`; 409 (FLS state, not initialised, formatting) → `EHEM_ERR_DEVICE`; documented as lasting until a lock | firmware 1.3.x: 403 → `EHEM_ERR_SCOPE_DENIED` (no `storage:disk` scope value, role M, a disk digit the build lacks); 409 → `EHEM_ERR_STATE` — unlock: FLS state, not initialised, busy; lock: not initialised, busy (a lock in an FLS state is allowed); an unlock is not lasting — an FLS state, a USB bus reset or a new USB configuration locks disk 1 again | Read `EHEM_ERR_SCOPE_DENIED` from these calls as "this disk / mode is not available"; unlock again after a USB reset or re-plug |
| `ehem_logger_list()` signature | `ehem_logger_list(ctx, offset, out)` — the device's page of up to 128 ids | `ehem_logger_list(ctx, offset, limit, out)`: `limit` 0 = the device default (sent as `/api/logger/list/<offset>`), else `/api/logger/list/<offset>/<limit>` (the device caps it at 128); an offset or limit above 999999999 → `EHEM_ERR_ARG`, nothing sent | Pass 0 as `limit` for the 1.x behaviour (encedo-hem-tool's `logs` command included) |
| `ehem_logger_page` members and `total` | `total`, `count`, `ids`; `total` counted every file in the log directory (firmware 1.2.2); a malformed offset was 406 → `EHEM_ERR_DEVICE` | new members `offset`, `listed` (-1 when absent) and `oldest` / `newest` / `current` (8-hex ids, NULL when absent, freed by `ehem_logger_page_free()`; one that is not 8 hex → `EHEM_ERR_PROTOCOL`) after the 1.x ones (a library-allocated struct — never size it); `total` counts the downloadable files only — `log.tmp` and the open file of the current session are never listed, the current id is `current`; a bad offset or limit is the device's 400 → `EHEM_ERR_ARG` | Page until `offset` reaches `total`; take the current session's id from `current` |
| `ehem_logger_key_info` and the key proof | `uint8_t nonce[EHEM_LOGGER_NONCE_SIZE]` (32 B); `nonce_signed` documented as the Ed25519 signature over the raw nonce; no check in the SDK | `uint8_t nonce[EHEM_LOGGER_NONCE_MAX]` (64 B) followed by `size_t nonce_len` (32 from `ehem_logger_key()`), then `nonce_signed` — the layout changed; firmware 1.3.1 signs `EHEM_LOGGER_KEY_PROOF_LABEL` (`"encedo-logger-key:v1:"`, 21 bytes) followed by the nonce, so a check over the raw nonce always fails; new `ehem_logger_key_verify()` (local: `EHEM_OK`, or `EHEM_ERR_VERIFY_FAILED` "logger key proof does not verify") | Recompile; use `nonce_len` bytes of `nonce`; replace your own raw-nonce Ed25519 check by `ehem_logger_key_verify()` |
| `ehem_logger_get()` ids, the open file and the format | ids of 1..31 hex digits sent (the device answered 404 for the others); the open file of the current session (FR_LOCKED) → 406 → `EHEM_ERR_DEVICE`; files documented as pipe-delimited records with a per-record signature and an HMAC chain link | exactly 8 hex digits (either case), anything else `EHEM_ERR_ARG`, nothing sent (the device's 400); the open file → 409 → `EHEM_ERR_STATE`, detail "log file in use by the current session"; the body is the v2 format — a `# <firmware name>` line, then lines signed by a per-file key that each header line certifies with the device log key, no HMAC chain | Pass the ids `ehem_logger_list()` returns; read `EHEM_ERR_STATE` from get as "the current session's file" (download it after the next power-up); update log parsers for format v2 |
| A seeded bearer whose `exp` cannot be read (mobile confirm, `ehem_device_init`) | cached for 3600 s (served past its real expiry until a 401 retry) | cached for 300 s, the firmware's default lifetime; any bearer's `exp` is now read from payloads of any size up to 2048 characters (1.x gave up past 1024 and fell back) | Nothing — fewer stale-bearer 401 retries |
| Login 401 on a device whose clock is its uptime (RTC not set, `trusted_ts` off) | read as clock drift: one check-in and a second login before `EHEM_ERR_AUTH_FAILED` | `EHEM_ERR_AUTH_FAILED` at once, no check-in (a challenge `exp` below 1631050000 is no drift evidence) | Nothing — a wrong passphrase on such a device costs one login, not two plus a check-in |
| `ehem_config_info.devid` | `char *devid`, a required field: on a firmware 1.3.x device every `ehem_system_config()` failed `EHEM_ERR_PROTOCOL` "missing required field 'devid'" | **removed** — firmware 1.3.0 dropped `devid` (the full HKDF of the MCU UID, low entropy); the required core is `hostname` + `user`; a `devid` in a reply is ignored | Use `instanceid` (present on an initialised device) as the device identity; code that reads `devid` no longer compiles |
| Firmware check | none | `ehem_system_check_firmware()` — `EHEM_OK` from firmware 1.3.0, `EHEM_ERR_UNSUPPORTED` below, `EHEM_ERR_PROTOCOL` for an unreadable `fwv`; never called automatically ([Firmware compatibility](#firmware-compatibility)) | Call it once per session at connect, before cryptographic work (encedo-hem-tool's `status` / login and an encedo-pkcs11 slot open do) |
| Status / version / config structs | the firmware 1.2.2 field sets | new members (all library-allocated structs — never size them): `ehem_status_info` `has_cc_mode` / `cc_mode`, `logger`, `defrag`, `keystore`; `ehem_version_info` `fwc`, `blc`, `fw_major` / `fw_minor` / `fw_patch` (its member order changed too: `fwk` / `fws` now follow `fwv`, ahead of the bootloader group `blv` / `blk` / `bls`); `ehem_config_info` `has_policy` / `policy`, `eid_sign`, `has_http_dosprot_mode` / `http_dosprot_mode`; new constants `EHEM_FLS_*` (the `fls_state` bits) and `EHEM_POLICY_*` (the device policy bits); the header comments follow the 1.3.1 contract (`storage` is `"<sectors-1>:<rw\|ro\|->"`, PPA only; `fwk` is the footer's X25519 key) | Recompile; read the new members where they help (`has_policy` and `policy` tell whether raw ECDH and public keys in list / search replies are available) |
| `ehem_checkin_info.cert_updated` and the check-in detail | true for any non-empty leg-3 `newcrt` — also `"ERROR"`; firmware 1.2.2 answered `"OK"` without installing anything; a failed leg's detail was the request's own (`/api/system/checkin: HTTP …` for legs 1 and 3 alike); an expired cloud certificate on leg 2 set `tls_expired` 1 | true exactly for `newcrt` `"OK"` (decision D17): the stored certificate was replaced or already current, served after the next reboot; `"ERROR"` (refused) and an absent `newcrt` are false; `status` documented (`OK` / `L` / `W` / `R` / `B` / `U` / `???`); a failure of `ehem_system_checkin()` names its leg first ("system/checkin leg 1 (device challenge): …", "leg 2 (cloud relay)", "leg 3 (device apply)"); an expired cloud certificate on leg 2 leaves `tls_expired` 0 (the flag means the device certificate) | Read `cert_updated` as "accepted, applies at the next reboot" and reboot (`ehem_system_reboot()`) when that suits every user of the module; a test of `newcrt != NULL` meant to say "updated" now needs `cert_updated`; after a failed `ehem_system_checkin()` the leg named in the detail says what failed — `tls_expired` no longer reports the cloud's certificate |
| `ehem_selftest_info` members and `ehem_system_selftest()` outcomes | the firmware 1.2.2 reply; documented as a synchronous battery, "any valid bearer, no scope check"; a 409 → `EHEM_ERR_DEVICE` | new members (library-allocated, appended — never size the struct): `cc_mode` and `fls_raw` (-1 when absent), `has_selftests` with `st_kat`, `st_trng`, `st_temp`, `st_integrity`; firmware 1.3.1 demands the exact scope `system:config` (the scope the SDK already requested), runs the KAT in the background (`kat_busy` = one was already running) and allows one on-demand run at a time: a 409 — busy, or another run in progress — → `EHEM_ERR_STATE`, not retried; `repo_fragmented` is a percentage, `repo_freeslots` counts free 32-byte chunks | Recompile; repeat a self-test refused with `EHEM_ERR_STATE` later (a concurrent run elsewhere on the module); read `fls_raw` for the failures of tests `cc_mode` disables |
| `ehem_system_config_install_cert()` input | `crt_b64` sent as given — firmware 1.3.x demands strict base64 for `crt`, so a line-wrapped chain (the check-in's `newcrt` may be one) would be its 400 | every CR, LF and space removed, then strict standard base64 required (padded, canonical) — otherwise `EHEM_ERR_ARG`, `http_status` 0, nothing sent | Pass the harvested `newcrt_chain` unchanged; other input must be padded standard base64 |
| `ehem_system_config_install_cert()` refusals | a 400 carried the validator's payload in `device_payload`; 409 = an install in progress | a 400 arrives with an EMPTY body (`device_payload` NULL): not a certificate, issued for another host name, not matching the stored key, or no stored TLS key; 409 = busy (software install, PPA disk format) or a concurrent configuration save (`{"updated":false}`, the certificate stays imported) → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE` | Report the cause from the call's documentation, not from the payload; repeat after a 409 |
| `ehem_cert_inspect()` input | lenient base64 (unpadded or non-canonical accepted; a line break refused) | CR, LF and space removed, then strict base64 — the same reading as the install: an unpadded or non-canonical string is `EHEM_ERR_PROTOCOL` | Pass chains in the form the device accepts |
| `ehem_attestation_info.csr_pem` and the attestation outcomes | `char *csr_pem`, documented as a "PEM CSR" (firmware 1.2.2 sent base64 DER too); the route documented PPA-only, an EPA build's 404 → `EHEM_ERR_NOT_FOUND`; 409 (install, FLS) → `EHEM_ERR_DEVICE`; the `genuine` SIG a DER ECDSA signature | **renamed** `char *csr_b64`: standard base64 DER PKCS#10 v1 with no PEM armour, the bytes unchanged; every build answers — an EPA (since DEV-505) with its EPA attestation key: `crt_b64` or `csr_b64`, never `key_b64`; 409 → `EHEM_ERR_STATE` (software install or disk format busy, an FLS state, an EPA without its attestation key); 500 `atecc_1` … `atecc_5` → `EHEM_ERR_DEVICE` with the tag in `device_payload` as before; the `genuine` SIG is raw r‖s, 64 bytes (DEV-484) | Rename the member; base64-decode `csr_b64` to DER (add the `-----BEGIN CERTIFICATE REQUEST-----` lines yourself where PEM is needed); drop the "404 = EPA" branch and read `EHEM_ERR_STATE` as busy / FLS / no attestation key; verify a `genuine` SIG as raw r‖s |
| Fresh attestation and log-key proofs | only the nonce-less `ehem_system_attestation()` (its token replayable while valid) and `ehem_logger_key()` (a device-chosen nonce) | new `ehem_system_attestation_nonce()` (the `genuine` token bound to a 32..64-byte caller challenge, the binding checked), `ehem_system_attest()` with `ehem_attest_params` / `ehem_attest_params_init()`, `ehem_attest_pop` and `ehem_attest_token` / `ehem_attest_token_free()` (the signed attestation JWT of firmware 1.3.x, optionally with a proof of possession of one stored key — returned verbatim with its decoded header and payload, not verified) and `ehem_logger_key_challenge()` (the log-key proof over a caller challenge, the echo checked; verify it with `ehem_logger_key_verify()`) | Use the challenge forms where a verifier needs freshness; the attestation signatures and claims are the verifier's to check (verification helpers are a backlog item) |
| `ehem_system_wipeout()` signature | `ehem_system_wipeout(ctx)` — always `{"wipeout":true}` | `ehem_system_wipeout(ctx, ehem_wipe_mode mode)`: `EHEM_WIPE_CLASSIC` (0) sends the 1.x body `{"wipeout":true}`, the new `EHEM_WIPE_FACTORY` (1) sends `{"wipeout":"factory"}` (the classic wipe plus, on a PPA, a format of the internal disk — the web UI and the `/tmp` TLS files go); any other value → `EHEM_ERR_ARG`, `http_status` 0, nothing sent. The symbol name is unchanged — the name-only export gate cannot see this break; the SONAME bump does | Pass `EHEM_WIPE_CLASSIC` (a 1.x call does not compile against the 2.0 header). encedo-hem-tool's `wipe-device` changes the same way and can offer the factory wipe for a change of owner |
| `ehem_system_wipeout()` refusal and effects | a refused value was firmware 1.2.2's 406 (the `wipeout:false` sentinel) → `EHEM_ERR_DEVICE`; the 1.2.2 wipe emptied a PPA's `/tmp`, so the device was HTTP-only right after it | a refused value (`false`, another string — the SDK sends neither) is 400 → `EHEM_ERR_ARG`, `http_status` 400, the session kept; 409 → `EHEM_ERR_STATE`; firmware 1.3.1 wipes in a failure (FLS) state (a remote lock refuses the passphrase login and a soft brick every request until power-up) and over `http://`; only its 200 is a success (another 2xx → `EHEM_ERR_PROTOCOL`, session kept); a PPA's classic wipe keeps `/tmp`: HTTPS answers until the re-initialisation, after which `ehem_tls_recover()` restores it | Read a wipe refusal from `EHEM_ERR_ARG` / `EHEM_ERR_STATE`; follow the [1.3.1 upgrade procedure](#firmware-compatibility) after a firmware upgrade |
| Key-storage reclaim | not bound (firmware 1.2.2 had no reclaim) | new `ehem_system_defrag_check()` (the dry-run report `ehem_defrag_report`, free with `ehem_defrag_report_free()`) and `ehem_system_defrag_start()` (`started`: 202 → the reclaim is requested and the device reboots, the token cache dropped; 200 → nothing to reclaim; a 409 with the report → `EHEM_ERR_STATE`) | On long-lived devices whose deleted-record count grows, read the report and request the reclaim in a maintenance window — it reboots the device for every user |
| Verify result: `ehem_verify`, `ehem_hmac_verify`, `ehem_mldsa_verify` | `EHEM_OK` for an empty 200 (firmware 1.2.2's "valid"); an invalid signature or MAC was the device's 406 → `EHEM_ERR_DEVICE` (ML-DSA: a raw crypto code in the status line → `EHEM_ERR_DEVICE`); against firmware 1.3.x the 1.x binding returns `EHEM_OK` for **every** 200, `{"verified": false}` included — it accepts forged signatures there | `EHEM_OK` only for `{"verified": true}`; `{"verified": false}` → `EHEM_ERR_VERIFY_FAILED`, `http_status` 200 ("signature not valid", "MAC does not match"; ML-DSA: "… or not the key's signature size, or the device could not run the check"); any other 200 → `EHEM_ERR_PROTOCOL`; a malformed request → `EHEM_ERR_ARG` (400). `ehem_verify`, `ehem_mldsa_verify`: a kid the device does not hold → `EHEM_ERR_NOT_FOUND` (404; was one 406 with "invalid"), a key (or, for `ehem_verify`, an `alg`) that does not fit → `EHEM_ERR_ARG` (400). `ehem_hmac_verify`, mode 0: a kid the device does not hold or an AES / `SHA1` key → `EHEM_ERR_NOT_FOUND` (404), an asymmetric key → `false` → `EHEM_ERR_VERIFY_FAILED`; modes 1 / 2: every key or ECDH failure, an unknown `kid` / `ext_kid` included → `false` → `EHEM_ERR_VERIFY_FAILED` | Treat `EHEM_ERR_VERIFY_FAILED` as "signature / MAC invalid" (PKCS#11 `CKR_SIGNATURE_INVALID`) and stop reading `EHEM_ERR_DEVICE` as "invalid"; keep accepting only `EHEM_OK`. A 1.x consumer that maps only `EHEM_OK` to "valid" stays fail closed, but reports a rejected signature as an error. For `ehem_hmac_verify` in the ECDH-derived modes (and for an asymmetric kid in mode 0) `EHEM_ERR_VERIFY_FAILED` also covers "no MAC could be computed" |
| `ehem_encrypt()` / `ehem_decrypt()` signatures | the ECDH-derived inputs as five positional parameters after `aad`: `ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len` (decrypt: 17 parameters) | one `const ehem_derive_args *derive` in their place — NULL = the stored key (mode 0), non-NULL = `{ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len, hkdf_salt, hkdf_salt_len}`; `ehem_derive_args` has no `abi_size` (its layout is fixed for 2.x) | Replace `NULL, NULL, 0, NULL, 0` by `NULL`; for a derived key zero an `ehem_derive_args`, set exactly one peer and the HKDF inputs, pass its address. encedo-hem-tool and encedo-pkcs11 callers of the two functions change the same way |
| ECDH-derived cipher key (modes 1 / 2) | HKDF-SHA256(Z, no salt, info `"encedo-aes"` ‖ ctx) on firmware 1.2.2, the context sent as `ctx` — which firmware 1.3.x ignores as an unknown field, so a 1.x binding against 1.3.x derives the key without the context and a decrypt with any context succeeds; context ≤ 64 B (`EHEM_CIPHER_HKDF_CTX_MAX`) | sent as `hkdf_ctx` (1..`EHEM_HKDF_CTX_MAX` = 128 B, the reserved prefix `encedo-` refused locally) plus the new `hkdf_salt` (1..`EHEM_HKDF_SALT_MAX` = 128 B); key = HKDF-SHA512(Z, `hkdf_salt` or none, `"encedo-encrypt:v1:<alg lowercase>:"` ‖ `hkdf_ctx`, 16 / 24 / 32 B, 32 for ChaCha20-Poly1305); `EHEM_CIPHER_HKDF_CTX_MAX` **removed** (`ehem_wrap()` / `ehem_unwrap()` take `EHEM_HKDF_CTX_MAX` too — rows below) | Ciphertexts made under a 1.2.2-derived key do not decrypt on 1.3.x (the 1.2.2 key storage is not readable by 1.3.x either, OAS 452-463): re-encrypt. A peer that computes the key itself switches to HKDF-SHA512 with the per-alg label and the same salt |
| Cipher algorithms | any 10-character string passed through; `EHEM_CIPHER_ALG_AES128_ECB`, `EHEM_CIPHER_ALG_AES192_ECB`, `EHEM_CIPHER_ALG_AES256_ECB` (ECB) | an allowlist of seven literals — `AES128/192/256-CBC`, `AES128/192/256-GCM` and the new `EHEM_CIPHER_ALG_CHACHA20_POLY1305` (`"CHACHA20-POLY1305"`); the three ECB macros **removed** (ECB is compiled out of firmware 1.3.x, its 400) — any other string, a lower-case spelling included, is `EHEM_ERR_ARG` with no I/O | Code that names an ECB macro no longer compiles: move to GCM or ChaCha20-Poly1305 (or CBC with your own integrity check) |
| `ehem_ciphertext` and the IV / tag macros | `has_iv` / `iv[EHEM_CIPHER_IV_LEN]` (16 B for CBC and GCM) and `has_tag` / `tag[16]`; against firmware 1.3.x every GCM encrypt failed `EHEM_ERR_PROTOCOL` (its 12-byte IV) | `iv[EHEM_CIPHER_IV_MAX]` + `iv_len` (CBC 16, GCM and ChaCha20-Poly1305 12) and `tag[EHEM_CIPHER_TAG_LEN]` + `tag_len` (16 for the AEAD algs, 0 for CBC); `has_iv` / `has_tag` and `EHEM_CIPHER_IV_LEN` **removed**; new `EHEM_CIPHER_IV_MAX`, `EHEM_CIPHER_CBC_IV_LEN`, `EHEM_CIPHER_GCM_IV_LEN`, `EHEM_CIPHER_CHACHA_NONCE_LEN`; a reply iv of another length or an AEAD reply without its 16-byte tag → `EHEM_ERR_PROTOCOL` | Read `iv_len` / `tag_len` and pass `ct->iv, ct->iv_len, ct->tag, ct->tag_len` to `ehem_decrypt()` — never a hard-coded 16. A stored IV must keep its length (a GCM IV is 12 B now) |
| `ehem_decrypt()` and `aad` inputs | `iv` / `tag` optional (exactly 16 B when given); `aad` ≤ 16 B with any alg | `iv` required — CBC 16 B, GCM 12 or 16 B (16 for ciphertexts made before firmware 1.3.x), ChaCha20-Poly1305 12 B; the 16-byte `tag` required for GCM / ChaCha20-Poly1305 and refused with CBC (a nonzero `tag_len`; with `tag_len` 0 the pointer is ignored, so a CBC `ehem_ciphertext`'s `tag` / `tag_len` pass unchanged); a CBC `msg` must be a multiple of 16; `aad` 1..`EHEM_CIPHER_AAD_MAX` = 256 B and refused with a CBC alg (the device validates it and then ignores it) — each `EHEM_ERR_ARG` with no I/O | Always pass the IV (and the AEAD tag); drop the `aad` of CBC calls |
| Stored-key size (mode 0) and the cipher statuses | a larger stored key served a smaller alg by truncation (AES128-GCM on an AES256 key worked); 400 and 406 (also "kid not found", "wrong width") → `EHEM_ERR_DEVICE` | the stored AES key's size must EQUAL the alg's (ChaCha20-Poly1305 needs an AES256 key): a mismatch is the device's 400 → `EHEM_ERR_ARG`; 404 (kid not found) → `EHEM_ERR_NOT_FOUND`; 406 = an AEAD / padding / library / HKDF / ECDH failure → `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE`. (`ehem_random()` no longer uses the cipher — row `ehem_random()` below) | Use the alg that matches the key (`ehem_key_get()` tells the key's type); keep a separate key per AES size |
| `ehem_wrap()` / `ehem_unwrap()` signatures | the ECDH-derived KEK inputs as five positional parameters after `msg_len`: `ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len` (13 parameters) | one `const ehem_derive_args *derive` in their place, as `ehem_encrypt()` / `ehem_decrypt()` — NULL = the stored KEK (mode 0), non-NULL = exactly one peer plus the optional `hkdf_ctx` and the new `hkdf_salt`; a non-NULL `derive` with neither peer is `EHEM_ERR_ARG` (1.x: no peer = the stored KEK, with the context silently unused) | Replace `NULL, NULL, 0, NULL, 0` by `NULL`; for a derived KEK zero an `ehem_derive_args`, set one peer and the HKDF inputs, pass its address |
| ECDH-derived KEK (wrap / unwrap modes 1 / 2) | firmware 1.2.2: HKDF-SHA256(Z, no salt, info `"encedo-kek"` ‖ ctx), the context sent as `ctx` (≤ 64 B) — firmware 1.3.x ignores `ctx` as an unknown field, so a 1.x binding against 1.3.x wraps without the context and an unwrap with any context succeeds | sent as `hkdf_ctx` (1..`EHEM_HKDF_CTX_MAX` = 128 B, the reserved prefix `encedo-` refused locally) plus `hkdf_salt` (1..`EHEM_HKDF_SALT_MAX` = 128 B); KEK = HKDF-SHA512(Z, `hkdf_salt` or none, `"encedo-wrap:v1:aes<bits>:"` ‖ `hkdf_ctx`, 16 / 24 / 32 B) with `<bits>` the KEK size of `alg` (256 when NULL) | Blobs wrapped under a 1.2.2-derived KEK (`"encedo-kek"`, HKDF-SHA256) or by firmware 1.3.0 in modes 1 / 2 (the label `"encedo-wrap:v1:"` without the size) do not unwrap on 1.3.1: unwrap them before the upgrade and wrap again. A peer that computes the KEK itself switches to HKDF-SHA512 with the sized label and the same salt |
| Wrap / unwrap stored KEK (mode 0), lengths and statuses | a larger stored key served a smaller `alg` by truncation (an AES256 key served an AES128 KEK); the unwrap input capped at 2048 B like the wrap's, so the 2056-byte blob of a 2048-byte wrap was refused locally; a misaligned `msg` → 406 and every 400 / 406 → `EHEM_ERR_DEVICE` | the stored key's size must EQUAL the KEK size of `alg`, and `alg` NULL means AES256 — an AES128 / AES192 key needs `alg` (a mismatch is the device's 400 → `EHEM_ERR_ARG`); unwrap takes 1..`EHEM_UNWRAP_MSG_MAX` = 2064 B (new macro; `EHEM_WRAP_MSG_MAX` 2048 stays for wrap); alignment stays the device's check: not whole 8-byte blocks → 400 → `EHEM_ERR_ARG`, a wrap of 8 B / an unwrap under 24 B → 406 → `EHEM_ERR_DEVICE`; 404 (kid not found) → `EHEM_ERR_NOT_FOUND`; 406 = the integrity check, HKDF or ECDH → `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE` | Pass the `alg` of the key's size for AES128 / AES192 KEKs; treat `EHEM_ERR_ARG` with `http_status` 400 as rejected input |
| `ehem_sign()` signature | `ehem_sign(ctx, kid, alg, msg, msg_len, sig_ctx, sig_ctx_len, out)` | `unsigned flags` before `out`: 0, or `EHEM_SIGN_DETERMINISTIC` (sends `"det": true` — the RFC 6979 nonce, same key + message = same signature); any other bit → `EHEM_ERR_ARG`, nothing sent. With 0 the request body is byte-identical to 1.x's | Insert `0` before `&sig` (a 1.x call does not compile against the 2.0 header); pass `EHEM_SIGN_DETERMINISTIC` where reproducible ECDSA signatures are wanted |
| ECDSA signature format (`ehem_sign()` output, `ehem_verify()` input) | DER `ECDSA-Sig-Value`, variable length (at most 72 / 104 / 141 B for P-256 and secp256k1 / P-384 / P-521); fixed-size `r ‖ s` was the consumer's conversion | raw `r ‖ s` (IEEE P1363 — JWS ES256/384/512, WebCrypto, PKCS#11 `CKM_ECDSA`), each half zero-padded big-endian to the curve size: exactly 64 / 96 / 132 / 64 B for P-256 / P-384 / P-521 / secp256k1. `ehem_verify()` takes exactly that length: a DER signature (or any other length) is the device's 400 → `EHEM_ERR_ARG`. EdDSA unchanged (Ed25519 64, Ed448 114 B) | Drop the DER ↔ `r ‖ s` conversion (a PKCS#11 `CKM_ECDSA` consumer returns the bytes as they are); convert stored DER signatures to raw before `ehem_verify()`; DER-encode the two halves yourself where a format needs DER (X.509, CMS) |
| `ehem_key_type_info` signature fields | `size_t sig_max_len` (for ECDSA the DER maximum, 72 / 104 / 141 / 72) and `int sig_der` (nonzero for ECDSA) | **`sig_der` removed**; `sig_max_len` **renamed** `sig_len`, now the EXACT signature length of every signing family — SECP256R1 64, SECP384R1 96, SECP521R1 132, SECP256K1 64, ED25519 64, ED448 114, MLDSA44 / 65 / 87 2420 / 3309 / 4627; 0 = the family cannot sign | Rename `sig_max_len` → `sig_len` and drop every `sig_der` branch (the 1.x names fail to compile on purpose — a silent format change is worse); "signable" is still `sig_len != 0` |
| `ehem_key_list()` / `ehem_key_list_all()` signatures | `ehem_key_list(ctx, offset, limit, out)`, `ehem_key_list_all(ctx, out)` | `unsigned flags` before `out` — 0, or `EHEM_KEY_LIST_PUBKEY` (the public keys, `/list/{offset}/{limit}/pubkey`; any other bit → `EHEM_ERR_ARG`, nothing sent); `offset` / `limit` above 999999999 (the device's path bound) → `EHEM_ERR_ARG`. With 0 the request paths are 1.x's | Insert `0` before `&page` (a 1.x call does not compile against the 2.0 header); pass `EHEM_KEY_LIST_PUBKEY` instead of a `ehem_key_get()` per key where the device policy `pubkey_in_list` is on |
| `ehem_key_page` fields and the full walk | `offset`, `total`, `listed` (the entries), `entries`; the walk advanced by the parsed entries — on a firmware 1.3.x storage with an unreadable (CRC-failed) record it listed entries twice, and a page of only unreadable records ended it early | new `slots` (the wire `listed`: entries + unreadable records of a list page), `deleted` (holes in the storage), `invalid` (unreadable records; list: on this page, search: from the start of the storage); `listed` keeps its meaning (the entries). `ehem_key_list_all()` advances by `slots` and ends on a page without slots or at `total`; its merged page sums `slots` / `invalid`, `ehem_key_search_all()`'s takes `invalid` from the latest page | Nothing for loops over `listed` / `entries`; page by hand with `offset + slots` (list) or `offset + listed` (search) |
| `ehem_key_entry` fields | `kid`, `type`, `label`, `descr` / `descr_len`, `created`, `updated` | new `pubkey` / `pubkey_len` (owned by the page, released by `ehem_key_page_free()`; NULL / 0 unless the call asked for public keys — `EHEM_KEY_LIST_PUBKEY`, the search `with_pubkey` — and the device policy allows them; never for symmetric or `GENERIC_DER` records; an undecodable value reads NULL / 0). The struct's size changes in 2.0.0 and stays fixed for 2.x (an array element, [Options and the ABI](#options-and-the-abi)) | Rebuild against the 2.0 header (loops over `page->entries` are unchanged); never free the field on its own; read `pubkey` instead of an `ehem_key_get()` per key where it is set |
| `ehem_key_search()` / `ehem_key_search_all()` signatures | `ehem_key_search(ctx, pattern, pattern_len, mode, offset, limit, out)`, `ehem_key_search_all(ctx, pattern, pattern_len, mode, out)` | `const ehem_key_search_params *params` in place of the pattern / mode arguments (`{pattern, pattern_len, match, type, mode, with_pubkey}`; zero the struct before setting it — the three filters read NULL / 0 as "not set", next row); the pattern must be 1..`EHEM_KEY_SEARCH_PATTERN_MAX` (128) bytes (an empty pattern listed every key under 1.x), `offset` / `limit` ≤ 65535 — otherwise `EHEM_ERR_ARG`, nothing sent | Fill an `ehem_key_search_params` (`pattern`, `pattern_len`, `match` = the old `mode`) and pass its address |
| `ehem_key_search_params` filters | — (1.x searched by the descr pattern only: the body was `{descr, offset, limit}`) | new members `type` (exact subtype, NULL = any), `mode` (every listed usage flag on the record, NULL = any — `ECDH` also matches `ECDH,ExDSA` and `ECDH_RAW` keys) and `with_pubkey` (nonzero → `"return_pubkey": true`: public keys in the entries with the device policy `pubkey_in_search`, none without it), appended `{descr, offset, limit[, type][, mode][, return_pubkey]}` only when set, verbatim (no SDK allowlist — an unknown type or mode, or `GENERIC_DER` as a type, is the device's 400 → `EHEM_ERR_ARG`); with none set the body is the 1.x one | Zero the struct before setting it (then no filter is sent); move client-side type / usage filtering of a search page to `type` / `mode` (encedo-pkcs11 `C_FindObjects` with `CKA_KEY_TYPE` / `CKA_SIGN` / `CKA_DERIVE`) |
| Key search with no match, and a search 404 | the device's 404 → `EHEM_OK` with an empty page (a remap); 400 / 406 / 410 → `EHEM_ERR_DEVICE` | no match is firmware 1.3.x's 200 with an empty list → `EHEM_OK`, an empty page (unchanged for the caller); a 404 is a route mismatch → `EHEM_ERR_NOT_FOUND` (the remap is gone); 400 → `EHEM_ERR_ARG`, 409 → `EHEM_ERR_STATE`, 500 (1.2.2's 410) → `EHEM_ERR_DEVICE`; `total` counts every record in the storage, not the matches | Do not read a search `EHEM_ERR_NOT_FOUND` as "no match"; count the matches from `listed` |
| Key labels and descrs (`ehem_key_create`, `_import`, `_derive`, `_update`) | label 1..32 printable bytes, descr ≤ 64 bytes | label 1..`EHEM_KEY_LABEL_MAX` (64) bytes of printable ASCII 0x20..0x7E, descr ≤ `EHEM_KEY_DESCR_MAX` (128) bytes — firmware 1.3.x's limits, read back in full; a descr starting with the 6 bytes `EXTAID` (a paired authenticator's record) → `EHEM_ERR_ARG`, `http_status` 0, nothing sent (the device would answer 400 and audit-log it) | Size label / descr buffers from the two macros; keep `EXTAID` for pairing records only |
| `ehem_key_get()` record (`ehem_key_details`) | `type` the bare name for asymmetric keys (`ED25519`), no label (firmware 1.2.2 omitted it, and the descr); `der` set for `CERT` and `DER_PKEY` (the private-key DER) | new `label` and `created` (freed by `ehem_key_details_free()`); `type` is the flag-set string list sends (`ATT,PKEY,ExDSA,ED25519`); `descr` is returned; a `CERT,GENERIC_DER` record sets `der`, a `PKEY,GENERIC_DER` record only `pubkey` — the compressed EC point (firmware 1.3.x exports no private key); 404 → `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE` | Classify `type` with `ehem_key_type_parse()` instead of comparing it with a bare name; read the label from get |
| `ehem_key_create()` modes and statuses | NIST-P keys defaulted to ECDH-only; modes `ECDH`, `ExDSA`, `ECDH,ExDSA`; a full storage was 406 → `EHEM_ERR_DEVICE`; 400 → `EHEM_ERR_DEVICE` | a NIST key created without a mode has NO usage flag (it can neither sign nor agree); the 1.3.1 literals add `ECDH_RAW`, `ECDH_RAW,ExDSA` and `HPKE` (still passed through, no allowlist); type `SHA1` creates the OTP seed (24 types); a full user storage → 409 → `EHEM_ERR_STATE`; 400 → `EHEM_ERR_ARG`; 406 (keygen / storage failure) and 500 → `EHEM_ERR_DEVICE` | Pass the mode you need (`ExDSA` to sign, `ECDH` to agree); treat `EHEM_ERR_STATE` from create as "storage full or device busy" |
| `ehem_key_create()` / `ehem_key_derive()` record (`record_out`, `return_pubkey`) | `ehem_key_create(ctx, params, kid_out)` (and derive likewise) read only the `kid`; the record firmware 1.3.x sends with it was ignored, so the public key of a new key pair cost a second round trip (`ehem_key_get()`, under its own `keymgmt:use:<kid>` token) | `ehem_key_create(ctx, params, kid_out, ehem_key_details **record_out)` and `ehem_key_derive(ctx, params, kid_out, record_out)`: `record_out` may be NULL (the 1.x request and result); non-NULL → `*record_out` = the record (`created`, flag-set `type`, `label`, `descr`, `updated`, `pubkey` on request; freed with `ehem_key_details_free()`), or NULL with `EHEM_OK` when the device sent the kid only (its read-back failed — the key is stored); `kid_out` is written before the record is built (an out-of-memory record leaves the KID); `ehem_key_create_params` gains `int return_pubkey` — its size changes in 2.0.0 (a caller-allocated struct: zero it, then set the fields) — and the new `ehem_key_derive_params` carries the same member (→ `"return_pubkey": true` last in the body; nonzero without a `record_out` → `EHEM_ERR_ARG`, nothing sent). The symbol names are unchanged — the name-only export gate cannot see this break; the SONAME bump does | Add `, NULL` to every 1.x `ehem_key_create()` call (a 1.x call does not compile against the 2.0 header) and zero the params structs (an unzeroed `return_pubkey` without a `record_out` is refused); to get a new key pair's public key, set `return_pubkey` and pass `&rec` instead of a following `ehem_key_get()` — encedo-pkcs11 (`C_GenerateKeyPair`) and encedo-hem-tool (`keys gen`) can drop that get at their pin bumps |
| `ehem_key_import()` statuses and the pubkey | the same public key twice → 406 → `EHEM_ERR_DEVICE`; 400 → `EHEM_ERR_DEVICE`; no client-side pubkey length cap; arbitrary ML-KEM bytes of the right length were stored | the same key twice (the same KID) → 409 → `EHEM_ERR_STATE`; 400 (a wrong length, a key the device's library or the X25519 check rejects — u = 0, u = 1 —, the modes `HPKE` / `ECDH_RAW` / `ECDH_RAW,ExDSA`) → `EHEM_ERR_ARG`; 406 (flash write / repository read) → `EHEM_ERR_DEVICE`; `pubkey_len` above `EHEM_KEY_PUBKEY_MAX` (2592) → `EHEM_ERR_ARG` before any I/O; an empty `type` → `EHEM_ERR_ARG`; `ED25519` takes mode `ECDH` | Treat `EHEM_ERR_STATE` from import as "already stored"; import real keys only |
| `ehem_key_update()` signature | `ehem_key_update(ctx, kid, label, descr, descr_len)` — `label` required (NULL → `EHEM_ERR_ARG`), `descr` optional | `ehem_key_update(ctx, kid, label, ehem_key_descr_op descr_op, descr, descr_len)`: a NULL `label` keeps the stored one; `descr_op` `EHEM_KEY_DESCR_KEEP` (0 — no descr sent, the stored one kept), `EHEM_KEY_DESCR_SET` (`descr` / `descr_len` 1..128 bytes) or `EHEM_KEY_DESCR_REMOVE` (`"descr":""`); `EHEM_ERR_ARG`, `http_status` 0, nothing sent for a NULL label with KEEP (nothing to change — the device would answer 400), a non-NULL `descr` or a nonzero `descr_len` with KEEP / REMOVE, SET with a NULL or empty `descr`, an op outside the enum. The symbol name is unchanged — the name-only export gate cannot see this break; the SONAME bump does | A 1.x call does not compile against the 2.0 header: `ehem_key_update(ctx, kid, label, descr, n)` becomes `…, label, EHEM_KEY_DESCR_SET, descr, n)`; a 1.x call with `descr` NULL meant "clear it" (next row) — pass `EHEM_KEY_DESCR_REMOVE` to keep that effect, `EHEM_KEY_DESCR_KEEP` to keep the descr. encedo-hem-tool's `keys update` (its REQ-TOOL-011 re-sends the descr) changes the same way at its pin bump and no longer needs the re-send |
| `ehem_key_update()` semantics | firmware 1.2.2 rewrote the whole record: an omitted descr CLEARED the stored one (kept only by read-then-resend), a descr-only update was impossible (label required), a descr could be removed only by omitting it; a kid the device did not hold was 406 | each field on its own (firmware 1.3.x, DEV-519): an omitted descr (KEEP) and a NULL label are KEPT, `EHEM_KEY_DESCR_REMOVE` removes the descr, a descr-only update works; the device appends the updated record and wipes the old one, so the old copy takes storage space until a reclaim and the key can change its position in `ehem_key_list()` (firmware 1.3.1 lists it last); 404 → `EHEM_ERR_NOT_FOUND`, 406 (storage failure) → `EHEM_ERR_DEVICE`, 409 → `EHEM_ERR_STATE` — also for a `GENERIC_DER` system record (the TLS and attestation records are read-only) and for any descr change, `""` included, on a paired authenticator's `EXTAID` record (it takes a new label; unpair with `ehem_key_delete()`); success is an empty 2xx of the update request itself, never a 2xx the bearer acquisition met (1.x read any `EHEM_ERR_PROTOCOL` / 200 as success, also a token-less login 200 — an update never sent) | Drop read-then-resend code that kept the descr; do not rely on the list order after an update; read `EHEM_ERR_STATE` from update as "device busy / storage full, or a record whose descr (or, for a system record, label) cannot change" |
| `ehem_key_derive()` signature | `ehem_key_derive(ctx, kid, label, type, ext_kid, pubkey, pubkey_len, mode, descr, descr_len, kid_out)` — ten positional inputs; EXACTLY one peer (neither was `EHEM_ERR_ARG`) | `ehem_key_derive(ctx, const ehem_key_derive_params *params, kid_out, record_out)`: `{kid, label, type, ext_kid, pubkey, pubkey_len, mode, descr, descr_len, hkdf_salt, hkdf_salt_len, return_pubkey}` (`record_out` / `return_pubkey`: the record row below); AT MOST one peer — neither selects an HMAC SHA2 parent (firmware 1.3.0); the new `hkdf_salt` (1..`EHEM_HKDF_SALT_MAX` = 128 B, NULL / 0 = none); `EHEM_ERR_ARG` before any I/O also for a NULL pubkey with a length, a given pubkey or salt of length 0, a salt above 128 B and a non-printable type; scope still `keymgmt:gen` | Zero an `ehem_key_derive_params`, move the ten arguments into it and pass its address, with `NULL` for the new `record_out` (row `ehem_key_create()` / `ehem_key_derive()` record below — zeroing keeps `return_pubkey` off). encedo-hem-tool `keys derive` changes the same way and can offer the salt and the peerless HMAC-parent form |
| `ehem_key_derive()` KDF and outcomes | firmware 1.2.2 documented HKDF-SHA256(the ECDH secret, no salt, info `"encedo-<type>"`), but the stored key was NOT reproducible off the device (live finding 2026-07-18: "device-side agreement only"); a secret shorter than the target (X25519 → SECP521R1) → 406; the same derive twice → 406 → `EHEM_ERR_DEVICE`; 400 → `EHEM_ERR_DEVICE`; 17 targets | HKDF-SHA512(salt = `hkdf_salt` or none, IKM = the full ECDH secret or the HMAC parent's secret, info `"encedo-derive:v1:<type lowercase>"`), stored as is (SECP*: reduced to a scalar, FIPS 186-5 A.2.1) — reproducible byte for byte; a secret shorter than the target derives (X25519 → SECP521R1); the same derive twice (the same KID) → 409 → `EHEM_ERR_STATE`; 400 (also an ML-KEM / ML-DSA / unknown target, `HPKE` with a target that does not take it) → `EHEM_ERR_ARG`; 406 (an unusable parent or peer — an HPKE-only, an imported or a non-HMAC-SHA2 peerless parent —, a storage failure) and 500 → `EHEM_ERR_DEVICE`; target `SHA1` added (18) | Keys derived on firmware 1.2.x are NOT reproduced by 1.3.x — re-derive them (and re-encrypt what they protect); a peer that computes the key itself switches to HKDF-SHA512 with the versioned info and the same salt; treat `EHEM_ERR_STATE` from derive as "this key already exists" (its KID is the one the inputs determine) |
| `ehem_key_family` and the classifier bits | 26 values, `EHEM_KEY_FAMILY_UNKNOWN` … `EHEM_KEY_FAMILY_DER_PKEY` (25); modes `EXDSA` / `ECDH`, roles `ATT` / `PKEY` / `CERT` / `GENERIC_DER`; the `PQC` token skipped | `EHEM_KEY_FAMILY_HMAC_SHA1` (26, `ehem_key_family_str()` "SHA1") appended — no value renumbered; new `EHEM_KEY_MODE_ECDH_RAW` (1 << 2), `EHEM_KEY_MODE_HPKE` (1 << 3), `EHEM_KEY_ROLE_PQC` (1 << 4), each set when its token is present — an ML-KEM / ML-DSA key's `roles` now include `EHEM_KEY_ROLE_PQC` | Add the SHA1 family to a `switch` over `ehem_key_family`; test role bits with `&`, not `==` |
| `ehem_sign()` statuses and the digest | 400 and 406 → `EHEM_ERR_DEVICE`; one 406 meant "kid not found", "wrong key type for `alg`" and a signing failure alike; the device always hashed `msg` (a digest-only consumer had to work around it) | 400 (a malformed field, not an ExDSA private key, an `alg` that does not fit the curve, a bad digest length, `Ed25519ctx` without a context) → `EHEM_ERR_ARG` (`http_status` 400); 404 → `EHEM_ERR_NOT_FOUND`; 406 = the signing library failed → `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE`. New prehashed selector `EHEM_SIGN_ALG_ECDSA` (`"ECDSA"`, all four ECDSA curves, sign and verify): `msg` is the host's digest of 20..64 B (32 / 48 / 64 with `EHEM_SIGN_DETERMINISTIC`) | Read "not found" from `EHEM_ERR_NOT_FOUND`; a PKCS#11 `CKM_ECDSA` (digest-in) consumer signs its digest with `EHEM_SIGN_ALG_ECDSA` |
| `ehem_mldsa_sign()` / `ehem_mldsa_verify()` signatures | `ehem_mldsa_sign(ctx, kid, msg, msg_len, sig_ctx, sig_ctx_len, out)`, `ehem_mldsa_verify(ctx, kid, msg, msg_len, sig_ctx, sig_ctx_len, sig, sig_len)`: pure ML-DSA only | `const char *mode` right after `kid`: NULL = pure ML-DSA (the request body byte-identical to 1.x), or one of `EHEM_MLDSA_MODE_PURE`, `_HASH_SHA256` / `_SHA384` / `_SHA512` (HashML-DSA: `msg` = the host's digest, exactly 32 / 48 / 64 B) and `EHEM_MLDSA_MODE_MU` (`msg` = mu, exactly 64 B, no `sig_ctx`); those lengths and an empty `mode` are `EHEM_ERR_ARG` with no I/O, any other string is sent verbatim. The symbol names are unchanged — the name-only export gate cannot see this break; the SONAME bump does | Insert `NULL` after `kid` (a 1.x call does not compile against the 2.0 header). A PKCS#11 `CKM_HASH_ML_DSA` consumer passes the HashML-DSA mode with its digest; messages over 2 KB (or over the verify body limit) go through mu |
| ML-DSA statuses and keys | sign: 400 and 406 (not ML-DSA / not found / signing failure, one 406) → `EHEM_ERR_DEVICE`; verify needed a device-generated key; a busy ML-DSA lock was `{"verified": false}` before firmware 1.3.1 | sign: 400 (bad input, a length that does not fit the mode, a context with mu, not an ATTESTED ML-DSA private key) → `EHEM_ERR_ARG`; 404 → `EHEM_ERR_NOT_FOUND` (also a seed-format key whose regeneration did not get the ML-DSA lock within 30 s); 406 = the signing call failed → `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE` (also the ML-DSA lock not obtained within 30 s); verify 409 → `EHEM_ERR_STATE` for the lock as well. Verify takes imported ML-DSA public keys (1312 / 1952 / 2592 B) | Read "not found" from `EHEM_ERR_NOT_FOUND` and "busy" from `EHEM_ERR_STATE` (retry later); with concurrent ML-DSA sessions raise `total_timeout_ms` to at least 65 s ([the ML-DSA lock](#error-model)) |
| `ehem_mlkem_decaps()` / `ehem_mlkem_encaps()` | decaps sent any `ct_len` of 1..1568 B; a ciphertext of the wrong size, a kid that does not exist and a wrong key type were all the device's 406 → `EHEM_ERR_DEVICE`; the decaps `alg` was unreliable on firmware 1.2.2 (an uninitialised buffer echoed); encaps needed a device-generated key | decaps `ct_len` must be 768, 1088 or 1568 B — any other length is `EHEM_ERR_ARG`, `http_status` 0, nothing sent; one of the three that is not the key's size, a wrong key type, an `HPKE`-mode or public-only key → 400 → `EHEM_ERR_ARG`; 404 → `EHEM_ERR_NOT_FOUND`; 406 now only means the KEM call failed (`EHEM_ERR_DEVICE`); 409 → `EHEM_ERR_STATE`. `alg` is reliable on both calls. Encaps also takes imported ML-KEM public keys (800 / 1184 / 1568 B) and `HPKE`-mode keys. The result types are shared with the new X-Wing calls | Pass the ciphertext length you received; read "wrong size" from `EHEM_ERR_ARG` (`http_status` 0 local, 400 device), not from `EHEM_ERR_DEVICE`. Decaps still applies implicit rejection: authenticate what you derive from `ss` |
| `ehem_ecdh()` raw output length (`alg` NULL) | firmware 1.2.2 returned the raw Z TRUNCATED to 32 bytes for every curve (P-384, P-521 and X448 gave their first 32 bytes; the 1.x header advised a hashed alg for > 256-bit curves) | the full Z: 32 B for P-256, secp256k1 and X25519, 48 for P-384, 66 for P-521, 56 for X448 — equal to a local ECDH; `secret_len` says which | A caller that sized 32 bytes for P-384 / P-521 / X448 gets 48 / 66 / 56: read `secret_len`, and drop any local truncation done to match firmware 1.2.2. The hashed algs are unchanged (the digest of the full Z) |
| `ehem_ecdh()` raw output policy (`alg` NULL) | every ECDH key returned Z | Z only when the device has the policy `raw_ecdh_enabled` (`ehem_init_params.policy`, set once at the init; `ehem_config_info.policy` reads it) or the key was created / derived with mode `ECDH_RAW` / `ECDH_RAW,ExDSA`; otherwise the device's 403 → `EHEM_ERR_SCOPE_DENIED` (`http_status` 403), the detail adding "raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW"; the hashed algs are not gated | Create the keys whose raw Z you need with mode `ECDH_RAW`, initialise the device with `EHEM_POLICY_RAW_ECDH_ENABLED`, use a hashed `alg`, or derive keys inside the device with `ehem_ecdh_hkdf()` |
| `ehem_ecdh()` with an `HKDF-*` alg; the HKDF derivations | no HKDF on firmware 1.2.2 (an unknown alg was the device's error) | `ehem_ecdh()` refuses every `alg` starting with `HKDF-` with `EHEM_ERR_ARG`, `http_status` 0, nothing sent (it would send no HKDF inputs); new `ehem_ecdh_hkdf()` with `ehem_hkdf_item` / `ehem_hkdf_outputs` / `ehem_hkdf_outputs_free()` and `EHEM_ECDH_HKDF_SHA2_256` / `_384` / `_512`, `EHEM_ECDH_HKDF_ITEMS_MAX`, `EHEM_HKDF_LEN_MIN` / `_MAX`: 1..8 HKDF outputs of one ECDH, info used as is | Call `ehem_ecdh_hkdf()` for HKDF output; one derivation is one item |
| `ehem_ecdh()` statuses | 400 and 406 → `EHEM_ERR_DEVICE`; one 406 meant "kid not found", "not ECDH-capable", "peer of another curve family" and "computation failed" alike | 400 (a peer of another curve or without ECDH, a pubkey of the wrong length / not a point / low-order X25519 / X448, `kid` not an ECDH private key) → `EHEM_ERR_ARG`, `http_status` 400; 404 (kid not found, any `ext_kid` lookup failure) → `EHEM_ERR_NOT_FOUND`; 406 (the agreement or digest failed) → `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE` | Read "wrong peer" from `EHEM_ERR_ARG` and "no such key" from `EHEM_ERR_NOT_FOUND`, not from `EHEM_ERR_DEVICE` |
| `device_payload` of the secret-bearing calls (`ehem_ecdh`, `ehem_hmac`, `ehem_encrypt` / `_decrypt`, `ehem_unwrap`, `ehem_mlkem_encaps` / `_decaps`, `ehem_xwing_encaps` / `_decaps`, `ehem_random`, the login's token `POST`, `ehem_device_init`, `ehem_ext_token`) | a non-2xx or malformed reply was copied into `ehem_last_error()->device_payload` (a login 401 carried the device's body) | `device_payload` NULL: the reply may carry the secret, and it is wiped before release (REQ-API-014); `http_status` and the message are unchanged | Read `http_status` / the message — firmware 1.3.x error bodies are empty anyway (OAS 327) |
| `ehem_last_error()` after an argument refusal | many calls returned `EHEM_ERR_ARG` for a NULL argument before clearing the detail, so `ehem_last_error()` still described the PREVIOUS call (its `http_status`, `device_payload`, message) | every call clears first: a refusal reads `http_status` 0, no `device_payload` and a message naming the call | Nothing, unless your code read the earlier call's detail after a refused one |
| A token-less login 200 on `ehem_key_delete()`, `ehem_system_reboot()` / `_shutdown()`, `ehem_storage_unlock()` / `_lock()` | read as success: these calls took any `EHEM_ERR_PROTOCOL` with `http_status` 200 for the route's empty 200, so a 200 the bearer acquisition met without a token (the token `POST`, or an empty challenge `GET`) returned `EHEM_OK` although the operation was never sent — reboot / shutdown also dropped the token cache; an empty 2xx other than 200 from the route (a 204) was `EHEM_ERR_PROTOCOL` | `EHEM_OK` only for a 2xx of the operation's own reply, empty or with a body (a 204 included); a token-less or empty login 200 is that login's `EHEM_ERR_PROTOCOL`, `http_status` 200, the detail naming `/api/auth/token` — the operation not sent, the token cache kept | Nothing against a working device; read `EHEM_ERR_PROTOCOL` from these calls as "not done" (the key is still there, the device did not reboot) and retry once the login works |
| `ehem_init_params` layout and the device policy | the struct ended with `ctx_id`; no way to set the firmware 1.3.x device policy, so a device the 1.x SDK initialised can never return raw ECDH secrets for ordinary keys nor public keys in search / list replies | `unsigned policy` appended after `ctx_id` — the `EHEM_POLICY_*` bits of `<ehem/system.h>` (which `<ehem/auth.h>` now includes), the bits `ehem_config_info.policy` reads back: nonzero → `cfg.policy`, the set names in bit order (`raw_ecdh_enabled`, `pubkey_in_search`, `pubkey_in_list`); 0 → no member, all three off; an unknown bit → `EHEM_ERR_ARG`, `http_status` 0, nothing sent. Set once at the init and read-only afterwards. `cfg.cc_mode` is deliberately not sent (CC mode: every self-test runs). `abi_size` stamping is unchanged: `ehem_init_params_init()` zeroes `policy` | Recompile and keep preparing the struct with `ehem_init_params_init()`; set `policy` at the init when raw ECDH for keys without the `ECDH_RAW` mode (`EHEM_POLICY_RAW_ECDH_ENABLED`) or public keys in search / list replies are wanted — later only a wipe and a new init change it |
| `ehem_device_init()` outcomes | firmware 1.2.2's codes: 406 → `EHEM_ERR_DEVICE` "device already initialised - wipe it first", 409 → `EHEM_ERR_DEVICE` "device self-test state is not 0 (fls_state)", 400 → `EHEM_ERR_DEVICE`; a 200 without `token` → `EHEM_ERR_PROTOCOL` "init reply lacks token/instanceid" | firmware 1.3.1 answers 409 for already initialised, busy and a self-test failure state alike → `EHEM_ERR_STATE`, the cause named by ONE unauthenticated status probe (the remap table above); 406 → `EHEM_ERR_DEVICE` now means the flash write failed and the device stays uninitialised (retry); a commit 500 → `EHEM_ERR_DEVICE`, the device may already be initialised; 400 → `EHEM_ERR_ARG` (`http_status` 400); a 200 without `token` → `EHEM_OK` — the passphrase session is recorded, nothing is cached and the next authenticated call logs in; only a reply without `instanceid` is `EHEM_ERR_PROTOCOL` | Never wipe on a 406: repeat the call (it fetches a new challenge) before any reboot; after a commit 500 read `ehem_system_status()` before retrying (`has_inited` false = the device IS initialised; `has_inited` true with `inited` false = it is not); read "already initialised" from the `EHEM_ERR_STATE` detail |
| `ehem_device_init()` local refusals | `user`, `email`, `hostname` and `origin` sent at any length — the device cuts them silently to 63 / 63 / 55 / 127 bytes (a cut host name is a wrong TLS name); any positive `storage_mode` sent | `EHEM_ERR_ARG`, `http_status` 0, nothing sent: a `user` or `email` over 63, a `hostname` over 55, an `origin` over 127 bytes, a `storage_mode` other than 80, 81, 83, 160, 161, 163 (the device's 400), a `policy` bit other than the three `EHEM_POLICY_*` ones | Keep the strings within the limits; pick one of the six storage modes |
| `ehem_init_params.storage_disk0size`, `ehem_init_info.csr` | documented as a byte count / a "PEM TLS CSR" | the plain Disk0 size in SECTORS / base64 DER PKCS#10 (version 0) with no PEM armour, passed through as the device sends it — the documentation was wrong, the bytes on the wire are unchanged | Pass a sector count; base64-decode the CSR to DER (add the `-----BEGIN CERTIFICATE REQUEST-----` lines yourself where PEM is needed) |
| The calls right after `ehem_device_init()` (PPA) | documented: a following config write needs no login round-trip | a PPA formats its disks in the background and answers 409 → `EHEM_ERR_STATE` on every endpoint except status and version until `ehem_system_status()` `format` reads `done`; `ehem_device_init()` does not wait; the cached `system:config` bearer (when the reply carried one) stays valid meanwhile | Poll `ehem_system_status()` until `format` is `done` before the next call, `ehem_system_reboot()` included (it is refused with 409 while the format runs) |
| `ehem_random()` | `ehem_random(ctx, kid, buf, len)`: "device hardware RNG" harvested from the IVs of AES128-CBC encryptions under a caller-designated AES key `kid` (one authenticated round trip per 16 bytes, `keymgmt:use:<kid>`); on firmware 1.3.x it failed on every AES192 / AES256 key (the mode-0 exact-size rule); on a failure only the bytes filled so far were zeroed | `ehem_random(ctx, buf, len)` — **`kid` removed**: device DRBG output (the Hash_DRBG seeded from the TRNG, never raw TRNG bytes) from firmware 1.3.x's `GET /api/crypto/random/<n>`, at most `EHEM_RANDOM_MAX_PER_REQUEST` (8192) bytes per request; each reply must carry exactly `n` bytes (else `EHEM_ERR_PROTOCOL`) and on any failure the WHOLE of `buf` is zeroed; no AES key, no cipher request — the any-token rule of [Scopes](#scopes): a cached bearer of any scope, else one `keymgmt:search` login (one push in mobile mode), else no `Authorization` header (a never-logged-in context on an initialised device → 401 → `EHEM_ERR_AUTH_FAILED` "log in first") | Drop the `kid` argument and any AES key you created only for it (encedo-hem-tool's `random` follows at its pin bump); log in first on an initialised device; expect one round trip per 8192 bytes |

## Module index

### `<ehem/ehem.h>` — core

| Symbol | What it is |
|---|---|
| `EHEM_API` | export/visibility macro — `EHEM_USING_SHARED` selects dllimport when consuming the DLL on Windows: the CMake target `encedo-hem::encedo-hem` defines it for its consumers; with pkg-config, define it yourself (never for the static library) |
| `ehem_version` | runtime SDK version string |
| `ehem_rc`, `ehem_rc_str` | the error enum (append-only) + name lookup |
| `ehem_ctx`, `ehem_ctx_create`, `ehem_ctx_destroy` | opaque per-device context lifecycle |
| `ehem_options`, `ehem_options_init` | context options; init stamps `abi_size` |
| `ehem_tls_mode` | `EHEM_TLS_SYSTEM` / `EHEM_TLS_CA_FILE` / `EHEM_TLS_INSECURE` |
| `ehem_error`, `ehem_last_error` | last-call detail (http status, device payload, message) |
| `ehem_cert_refreshed` | sticky flag: automatic cert recovery took effect |
| `ehem_global_init`, `ehem_global_cleanup` | idempotent process-global backend setup; init refuses a foreign crypto library with `EHEM_ERR_BACKEND_MISMATCH` (1.2) |
| `ehem_build_info`, `ehem_build_info_get` | crypto + transport backend names, compiled-against vs loaded versions, link modes (1.2); caller-owned struct of fixed size, static strings, works before/without a successful init |
| `ehem_transport` | opaque transport-override slot in the options (testing seam) |
| `EHEM_DEFAULT_CONNECT_TIMEOUT_MS`, `EHEM_DEFAULT_TOTAL_TIMEOUT_MS`, `EHEM_DEFAULT_CONFIRM_TIMEOUT_MS` | documented option defaults |
| `EHEM_DEFAULT_CHECKIN_URL` | the Encedo cloud check-in endpoint |

### `<ehem/auth.h>` — sessions, ExtAuth, broker, confirm engine

| Symbol | What it is |
|---|---|
| `ehem_login`, `ehem_logout` | lazy passphrase session; logout scrubs credentials + cache |
| `ehem_login_mobile` | lazy mobile (push-confirm) session mode |
| `ehem_auth_prefetch` | one bearer for a scope set of up to 8 space-separated values — one login, or one push in mobile mode — cached for every member (`EHEM_OK` with no I/O when already covered; `EHEM_ERR_ARG` / `EHEM_ERR_AUTH_EXPIRED` before any I/O) |
| `ehem_device_init`, `ehem_init_params`, `ehem_init_params_init`, `ehem_init_info`, `ehem_init_info_free` | personalise a wiped device (`/api/auth/init`: init JWT signed by the master key; the device policy set once from `policy`, `EHEM_POLICY_*`; `cc_mode` never sent; the returned `system:config` bearer cached when the reply carries one; a 409 explained by one status probe; a PPA then formats its disks — poll `ehem_system_status()` until `format` is `done`) — verified attended on the hosted virtual HEM and by disposable-class tests on a module the run created (REQ-TEST-007 rev 3); not run on a physical 1.3.x device (KNOWN-ISSUES.md, "SDK 2.0.0") |
| `ehem_mnemonic_generate`, `ehem_mnemonic_free`, `ehem_master_secret_from_mnemonic`, `EHEM_MASTER_SECRET_SIZE` | Manager-compatible BIP39 master secret: 24 English words → 32 bytes, including the Manager's nibble-shift quirk |
| `ehem_ext_init`, `ehem_ext_init_info`, `ehem_ext_init_free` | begin pairing: device emits the request JWT (`epk` strict standard base64 of 32 bytes: 44 characters, one `=`, canonical — else `EHEM_ERR_ARG` before any I/O) |
| `ehem_ext_validate`, `ehem_ext_validate_info`, `ehem_ext_validate_free` | finalise pairing (imports the authenticator key under descr `EXTAID` + pid; strict `pid`; a re-pair of the same key is 409 → `EHEM_ERR_STATE`; no pairing cap — the first 8 pairings are offered at login) |
| `ehem_ext_mac`, `ehem_ext_mac_info`, `ehem_ext_mac_free` | stateless device liveness/identity proof (strict `epk`) |
| `ehem_ext_request`, `ehem_ext_request_info`, `ehem_ext_request_free` | unauthenticated: emit an `authreq` for paired phones (strict `epk`; one scope value or a set of up to 8, sent as a JSON array; `ctx` 1..64 and `note` 1..128 bytes; `ctx` bound into the authreq, so the authreply must echo it) |
| `ehem_ext_token`, `ehem_ext_token_free` | exchange the phone's `authreply` for a bearer (the one public token return; bearer `exp` = the authreply's, capped at 12 h, 5 min when absent) |
| `ehem_notify_session`, `ehem_notify_register_init`, `ehem_notify_register_info`, `ehem_notify_register_info_free` | broker session + pairing registration legs |
| `ehem_ext_qr_payload` | the QR payload the phone app scans — `{link, hash, user, email, hostname}` with `hash` = base64(SHA-256(request)), Manager-identical (free with `ehem_notify_string_free`) |
| `ehem_notify_register_check`, `ehem_notify_pairing_reply`, `ehem_notify_pairing_reply_free`, `ehem_notify_register_finalise` | pairing scan poll + completion |
| `ehem_notify_event_new`, `ehem_notify_event_check`, `ehem_notify_event_result`, `ehem_notify_event_result_free` | login push + answer poll |
| `ehem_notify_string_free` | free helper for broker strings |
| `ehem_ext_confirm_begin`, `ehem_ext_confirm_poll`, `ehem_ext_confirm_wait`, `ehem_ext_confirm_cancel` | pollable confirm engine (+ blocking wrapper) |
| `ehem_confirm_status` | pending / approved / rejected / expired |
| `EHEM_DEFAULT_NOTIFY_URL` | the cloud notification-broker base |

### `<ehem/keymgmt.h>` — key management

| Symbol | What it is |
|---|---|
| `ehem_key_list`, `ehem_key_list_all`, `ehem_key_page`, `ehem_key_entry`, `ehem_key_page_free` | one page / full walk of the key inventory; `flags` 0 or `EHEM_KEY_LIST_PUBKEY` (any other bit → `EHEM_ERR_ARG`), `offset` / `limit` ≤ 999999999. The page carries `listed` (entries), `slots` (the wire `listed`: entries + unreadable records), `deleted`, `invalid`, `total` (every valid record); the walk advances by `slots`, so the PQC page cut (a public-key page ends after 3 ML-KEM / ML-DSA keys) loses nothing. Each entry: `kid`, flag-set `type`, `label`, `descr`, `created`, `updated`, and `pubkey` / `pubkey_len` (NULL / 0 unless public keys were requested AND the device policy allows them; never for symmetric or `GENERIC_DER` records; an undecodable value reads NULL / 0) |
| `EHEM_KEY_LIST_PUBKEY` | `flags` bit (1 << 0) of `ehem_key_list()` / `ehem_key_list_all()`: `GET /api/keymgmt/list/{offset}/{limit}/pubkey` (a limit of 0 sends 15; the walk sends its page of 10) — each asymmetric record's public key in `ehem_key_entry.pubkey`, in `ehem_key_get()`'s format. Honoured only with the device policy `pubkey_in_list` (`EHEM_POLICY_PUBKEY_IN_LIST` of `ehem_system_config()`, set once at `ehem_device_init()`); without it the device answers the plain list and the call returns `EHEM_OK` with no public keys — the SDK does not probe the policy |
| `ehem_key_search`, `ehem_key_search_all`, `ehem_key_search_params`, `ehem_key_search_mode` | DESCR pattern search: the params struct carries `pattern` / `pattern_len` (1..128 raw bytes) and `match` (prefix / suffix / substring), plus the optional filters `type` (exact subtype, NULL = any), `mode` (every listed flag set on the record — `ECDH` also matches `ECDH,ExDSA` and `ECDH_RAW` keys; `ECDH_RAW` matches only raw keys; `HPKE` only HPKE keys; NULL = any) and `with_pubkey` (`"return_pubkey": true` — public keys in the entries only with the device policy `pubkey_in_search`, silently none otherwise), each sent only when set and passed verbatim (an unknown type or mode, `GENERIC_DER` as a type → the device's 400 → `EHEM_ERR_ARG`); `offset` / `limit` ≤ 65535; no match = an empty page (the device's 200), a 404 = `EHEM_ERR_NOT_FOUND`; `total` counts the storage, not the matches; the walk advances by the entries (the PQC cut of a public-key page loses nothing) |
| `ehem_key_get`, `ehem_key_details`, `ehem_key_details_free` | one key's list-style record by KID: flag-set `type`, `label`, `created`, `updated`, `descr`, and `pubkey` (asymmetric keys; the compressed EC point of a `PKEY,GENERIC_DER` record) or `der` (a `CERT,GENERIC_DER` certificate). The same struct (and `ehem_key_details_free()`) carries the record `ehem_key_create()` / `ehem_key_derive()` return through `record_out` |
| `ehem_key_create`, `ehem_key_create_params` | generate a key on the device: the 24 firmware 1.3.1 types (`SHA1` = the OTP seed), the six mode literals `ECDH`, `ExDSA`, `ECDH,ExDSA`, `ECDH_RAW`, `ECDH_RAW,ExDSA`, `HPKE` passed through (a NIST key without a mode has no usage flag); a full user storage → `EHEM_ERR_STATE`. `ehem_key_create(ctx, params, kid_out, record_out)`: with a non-NULL `record_out` the record the device sends with the new kid (`created`, flag-set `type`, `label`, `descr`, `updated`; `pubkey` with the params' `return_pubkey`) comes back as a caller-owned `ehem_key_details` — NULL with `EHEM_OK` when the reply carried the kid only (the key is stored; fall back to `ehem_key_get()`); `kid_out` is written before the record is built; `return_pubkey` without a `record_out` → `EHEM_ERR_ARG`, nothing sent; zero the params struct |
| `ehem_key_delete` | remove a key by KID |
| `ehem_key_update`, `ehem_key_descr_op` (`EHEM_KEY_DESCR_KEEP`, `EHEM_KEY_DESCR_SET`, `EHEM_KEY_DESCR_REMOVE`) | change a key's label and / or descr, each field on its own (firmware 1.3.x): a NULL `label` keeps the stored one; `descr_op` keeps the descr (`EHEM_KEY_DESCR_KEEP` = 0, no member sent), replaces it (`EHEM_KEY_DESCR_SET`, 1..`EHEM_KEY_DESCR_MAX` bytes, not `EXTAID…`) or removes it (`EHEM_KEY_DESCR_REMOVE`, `"descr":""`); a NULL label with KEEP (nothing to change), a descr with KEEP / REMOVE, SET without one or an op outside the enum → `EHEM_ERR_ARG` before any I/O. The device rewrites the record (firmware 1.3.1 then lists it last — do not rely on the list order). 404 → `EHEM_ERR_NOT_FOUND`; 409 → `EHEM_ERR_STATE`, also for a `GENERIC_DER` system record (read-only) and any descr change on a paired authenticator's `EXTAID` record (it takes a new label only) |
| `ehem_key_import`, `ehem_key_import_params` | import an external public key (≤ `EHEM_KEY_PUBKEY_MAX`; modes `ECDH` / `ExDSA` / `ECDH,ExDSA` — `HPKE` and `ECDH_RAW` are the device's 400); the same key twice → `EHEM_ERR_STATE` |
| `ehem_key_derive`, `ehem_key_derive_params` | derive a new stored key inside the device: IKM = the full ECDH secret of `kid` and AT MOST ONE peer (`ext_kid` or `pubkey`, ≤ `EHEM_ECDH_PUBKEY_MAX`), or — no peer — the secret of an HMAC SHA2-256 / 384 / 512 parent; key = HKDF-SHA512(`hkdf_salt` 1..`EHEM_HKDF_SALT_MAX` B or none, IKM, `"encedo-derive:v1:<type lowercase>"`) — REPRODUCIBLE off the device (SECP* targets reduce the output to a scalar); 18 targets (`SHA1` = the OTP seed); the same inputs twice → `EHEM_ERR_STATE` (409, the same KID); zero the params struct before setting it. `ehem_key_derive(ctx, params, kid_out, record_out)`: the derived key's record through `record_out` as `ehem_key_create()` (its `type` never carries `ATT`, a symmetric target's is the bare name; `pubkey` with `return_pubkey`; NULL when the reply carried the kid only; `return_pubkey` without `record_out` → `EHEM_ERR_ARG`) |
| `ehem_key_type_parse`, `ehem_key_type_info`, `ehem_key_family`, `ehem_key_family_str` | client-side classifier for device type strings (the flag-set form `ATT,PKEY,ECDH,ECDH_RAW,ExDSA,CERT,PQC,HPKE` + name, or a bare name): family — the 24 creatable types incl. `EHEM_KEY_FAMILY_HMAC_SHA1` ("SHA1", the HOTP / TOTP seed, appended after every 1.x value) plus `CERT` / `DER_PKEY` —, mode / role bits, `pubkey_len` and the EXACT signature length `sig_len` (ECDSA raw `r ‖ s` 64 / 96 / 132 / 64, Ed25519 64, Ed448 114, ML-DSA 2420 / 3309 / 4627; 0 = cannot sign) |
| `EHEM_KID_HEX_SIZE` | KID hex-string buffer size (32 chars + NUL) |
| `EHEM_KEY_LABEL_MAX`, `EHEM_KEY_DESCR_MAX` | record limits, checked before any I/O in create / import / derive / update: a label of 1..64 bytes of printable ASCII (0x20..0x7E), a descr of at most 128 raw bytes — and not starting with the 6 bytes `EXTAID`, reserved for paired authenticators (`EHEM_ERR_ARG`, `http_status` 0) |
| `EHEM_KEY_SEARCH_PATTERN_MAX` | the search pattern bound, 128 raw bytes (and at least 1) |
| `EHEM_KEY_PUBKEY_MAX` | the import pubkey ceiling, 2592 bytes (an ML-DSA-87 public key; the exact per-type length is the device's check) |
| `EHEM_KEY_MODE_ECDH`, `EHEM_KEY_MODE_EXDSA`, `EHEM_KEY_MODE_ECDH_RAW`, `EHEM_KEY_MODE_HPKE` | key-mode bit flags (1 << 0 .. 3): `ECDH_RAW` — the raw ECDH secret without the device policy, always with `ECDH`; `HPKE` — an HPKE-only key (neither ECDH nor ExDSA) |
| `EHEM_KEY_ROLE_ATT`, `EHEM_KEY_ROLE_PKEY`, `EHEM_KEY_ROLE_CERT`, `EHEM_KEY_ROLE_GENERIC_DER`, `EHEM_KEY_ROLE_PQC` | role bit flags (1 << 0 .. 4): `PQC` — a post-quantum key (ML-KEM, ML-DSA) |

### `<ehem/crypto.h>` — cryptographic operations (per-KID; `ehem_random` and the HPKE seal to a public key keyless)

| Symbol | What it is |
|---|---|
| `ehem_sign`, `ehem_signature`, `ehem_signature_free` | ECDSA signatures as raw `r ‖ s` (each half zero-padded to the curve size: 64 / 96 / 132 / 64 B for P-256 / P-384 / P-521 / secp256k1 — the PKCS#11 `CKM_ECDSA` form, not DER) and EdDSA (raw, 64 / 114 B); `flags` 0 or `EHEM_SIGN_DETERMINISTIC`, any other bit → `EHEM_ERR_ARG`; 400 → ARG, 404 → NOT_FOUND, 406 (signing failure) → DEVICE, 409 → STATE |
| `ehem_verify` | device-side ECDSA / EdDSA verification: `EHEM_OK` = `{"verified": true}`, `EHEM_ERR_VERIFY_FAILED` = checked and not valid, `EHEM_ERR_PROTOCOL` = no boolean result (fail closed); an ECDSA `sig` is raw `r ‖ s` of exactly 2 × the curve size (another length, DER included, is the device's 400 → ARG); 400 → ARG, 404 → NOT_FOUND, 409 → STATE |
| `ehem_ecdh`, `ehem_ecdh_secret`, `ehem_ecdh_secret_free` | ECDH of a device key with ONE peer (`ext_kid` — same curve, X25519 and Ed25519 + ECDH interchangeable — or a raw `pubkey`, ≤ `EHEM_ECDH_PUBKEY_MAX`; an Ed25519 + ECDH `kid` works as X25519): `alg` NULL = the raw Z at FULL length (32 / 48 / 66 / 32 / 32 / 56 B for P-256 / P-384 / P-521 / secp256k1 / X25519 / X448 — firmware 1.2.2 truncated to 32), returned only with the device policy `raw_ecdh_enabled` or a key created with mode `ECDH_RAW` (else the device's 403 → `EHEM_ERR_SCOPE_DENIED`, the detail adding "raw ECDH needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW"); an `EHEM_HASH_ALG_*` alg = that digest of Z, not gated; an `HKDF-*` alg → `EHEM_ERR_ARG` before any I/O (use `ehem_ecdh_hkdf`). 400 (a bad / low-order peer, a peer of another curve, `kid` not an ECDH key) → ARG, 404 (kid or any `ext_kid` lookup) → NOT_FOUND, 406 → DEVICE, 409 → STATE; the secret is zeroized on free |
| `ehem_ecdh_hkdf`, `ehem_hkdf_item`, `ehem_hkdf_outputs`, `ehem_hkdf_outputs_free` | ECDH, then HKDF (RFC 5869) inside the device over `hkdf_args`: 1..`EHEM_ECDH_HKDF_ITEMS_MAX` caller-allocated `ehem_hkdf_item`s `{salt, salt_len, info, info_len, len}` (salt / info 1..128 B or NULL / 0, `len` 0 = the alg default or `EHEM_HKDF_LEN_MIN`..`EHEM_HKDF_LEN_MAX`; no `abi_size` — zero it), each giving HKDF(IKM = the full Z, salt, info AS IS — no Encedo label, unlike cipher / wrap / derive —, len); the outputs come back in item order in a library-allocated `ehem_hkdf_outputs` (`count`, `okm[i]`, `okm_len[i]`), zeroized by `ehem_hkdf_outputs_free`. Z never leaves the device, so plain `ECDH`-mode keys work without `raw_ecdh_enabled`. The peer and scope rules of `ehem_ecdh`; an alg other than the three literals, 0 or 9+ items, an info starting with `encedo-` and the length rules → `EHEM_ERR_ARG` before any I/O; a reply that is not exactly `n_items` outputs of their lengths (or carries `ecdh`) → `EHEM_ERR_PROTOCOL`, `*out` NULL; 400 → ARG, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 (ECDH / HKDF failure) → DEVICE, 409 → STATE |
| `EHEM_ECDH_HKDF_SHA2_256`, `EHEM_ECDH_HKDF_SHA2_384`, `EHEM_ECDH_HKDF_SHA2_512` | the `ehem_ecdh_hkdf` alg literals `"HKDF-SHA2-256"` / `-384` / `-512` (default output 32 / 48 / 64 B) |
| `EHEM_ECDH_HKDF_ITEMS_MAX`, `EHEM_HKDF_LEN_MIN`, `EHEM_HKDF_LEN_MAX` | at most 8 derivations per `ehem_ecdh_hkdf` call; one output's length 16..128 B |
| `ehem_hmac`, `ehem_mac`, `ehem_mac_free`, `ehem_hmac_verify` | HMAC by a stored HMAC key (mode 0) or the raw ECDH secret (modes 1 / 2); `ehem_hmac_verify` reads `verified` like `ehem_verify` (in modes 1 / 2 `EHEM_ERR_VERIFY_FAILED` also covers a key or ECDH failure); hash: every failure, "not found" included, is the device's 406 → `EHEM_ERR_DEVICE`; verify, mode 0: kid not found or an AES / SHA1 key → 404 → `EHEM_ERR_NOT_FOUND` |
| `ehem_encrypt`, `ehem_ciphertext`, `ehem_ciphertext_free` | AES-CBC / AES-GCM / ChaCha20-Poly1305 encrypt; the IV / nonce is always device-generated and comes back as `iv` / `iv_len` (CBC 16 B, GCM and ChaCha20-Poly1305 12 B — any other reply length is `EHEM_ERR_PROTOCOL`) with `tag` / `tag_len` (16 B for the AEAD algs, 0 for CBC). `derive` NULL = the stored AES key, whose size must EQUAL the alg's (ChaCha20-Poly1305 needs an AES256 key; a mismatch is the device's 400 → `EHEM_ERR_ARG`); `derive` non-NULL = the ECDH-derived key HKDF-SHA512(Z, `hkdf_salt`, `"encedo-encrypt:v1:<alg lowercase>:"` ‖ `hkdf_ctx`, 16 / 24 / 32 B), reproducible off the device. `aad` (≤ 256 B) only with GCM / ChaCha20-Poly1305. 400 → ARG, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 (crypto / ECDH failure) → DEVICE, 409 → STATE |
| `ehem_decrypt`, `ehem_plaintext`, `ehem_plaintext_free` | the mirror decrypt (plaintext zeroized on free): `iv` required (CBC 16 B, GCM 12 or 16 B — the 16-byte form for ciphertexts made before firmware 1.3.x —, ChaCha20-Poly1305 12 B), the 16-byte `tag` required for the AEAD algs and refused with CBC (`tag_len` must be 0, the pointer is then ignored), a CBC `msg` a multiple of 16 B; an AEAD mismatch and a bad CBC padding are the device's 406 → `EHEM_ERR_DEVICE`. **CBC has no integrity**: modified blocks that keep a valid padding (or a wrong `iv`, which changes only the first block) decrypt with `EHEM_OK` |
| `ehem_derive_args`, `EHEM_HKDF_CTX_MAX`, `EHEM_HKDF_SALT_MAX` | the ECDH-derived key inputs of the cipher and wrap calls (exactly one peer — `ext_kid` or `pubkey` — plus the optional `hkdf_ctx` and `hkdf_salt`, 1..128 B each; an `hkdf_ctx` starting with the reserved `encedo-` is refused locally). Caller-allocated, no `abi_size`: its layout is fixed for 2.x; zero it and set the members you need. Wrap / unwrap take the same struct; the shared limits serve the ECDH HKDF and KDF bindings too |
| `ehem_wrap`, `ehem_wrapped`, `ehem_wrapped_free` | AES Key Wrap (RFC 3394) under a device-held KEK. `derive` NULL = the stored AES key `kid`, whose size must EQUAL the KEK size of `alg` — `"AES128"` / `"AES192"` / `"AES256"`, NULL = AES256 (the device default), so an AES128 / AES192 key needs `alg` (a mismatch is the device's 400 → ARG); non-NULL = an `ehem_derive_args` (exactly one peer, optional `hkdf_ctx` / `hkdf_salt`) and KEK = HKDF-SHA512(Z, `hkdf_salt` or none, `"encedo-wrap:v1:aes<bits>:"` ‖ `hkdf_ctx`, 16 / 24 / 32 B) — reproducible off the device. `msg` 1..`EHEM_WRAP_MSG_MAX` (2048) B, the blob `msg_len` + 8 B; optional `iv` exactly `EHEM_WRAP_IV_LEN` (8) B (NULL = the RFC 3394 default). RFC 3394 alignment is the device's check: not whole 8-byte blocks → 400 → ARG, 8 B → 406 → DEVICE. 400 → ARG, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE |
| `ehem_unwrap`, `ehem_unwrapped`, `ehem_unwrapped_free`, `EHEM_UNWRAP_MSG_MAX` | the mirror unwrap (the reply on the secret path, the output zeroized on free): the same KEK selection and `iv` (the wrap's); `msg` is the blob, 1..`EHEM_UNWRAP_MSG_MAX` (2064) B, so the 2056-byte blob of a 2048-byte wrap unwraps. Not whole 8-byte blocks → 400 → ARG; under 24 B, or the RFC 3394 integrity check failing (a wrong KEK, `alg`, `iv`, peer, `hkdf_ctx` or `hkdf_salt`, a modified blob) → 406 → DEVICE, the device wiping its output |
| `ehem_kdf`, `EHEM_KDF_ALG_HKDF`, `EHEM_KDF_ALG_SP800_108`, `EHEM_KDF_LEN_MIN`, `EHEM_KDF_LEN_MAX` | keying material from a stored HMAC SHA2-256 / 384 / 512 key, returned to the host (to keep it on the device use `ehem_key_derive`): `"HKDF"` (RFC 5869, IKM = the key, optional salt 1..`EHEM_HKDF_SALT_MAX` B and info) or `"SP800-108"` (NIST SP 800-108r1 counter mode, HMAC PRF: K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32), L = `okm_len` × 8, no salt; PKCS#11 `CKM_SP800_108_COUNTER_KDF`), the hash the key type's; `okm_len` 16..128 B written into YOUR buffer (`okm`) — on every failure, argument errors included (a refused `okm_len` too), all `okm_len` bytes are zeroed, so never pass a length larger than the buffer; `okm` is written only after the request went out, so it may share memory with salt or info; info 1..`EHEM_HKDF_CTX_MAX` B, not starting with the reserved `encedo-`; any other alg string, a salt with SP800-108 and the length rules → `EHEM_ERR_ARG` before any I/O; a reply that is not exactly `okm_len` bytes → `EHEM_ERR_PROTOCOL`; 400 (also a SHA3 / SHA1 / non-HMAC key) → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE |
| `ehem_otp_generate`, `ehem_otp_verify`, `ehem_otp_params`, `ehem_otp_mode` (`EHEM_OTP_TOTP` / `EHEM_OTP_HOTP`), `EHEM_OTP_CODE_SIZE`, `EHEM_OTP_WINDOW_MAX` | HOTP (RFC 4226) / TOTP (RFC 6238) on a stored `SHA1` key (the 20-byte seed, created or derived — it never leaves the device). `ehem_otp_params` (no `abi_size`, fixed for 2.x — zero it): `mode`, `digits` (0 = 6, or 8), `period` (TOTP; 0 = 30, or 15..300), `use_time` + `time` (TOTP; `use_time` 0 = the device clock — `time` is then not sent —, which needs a check-in, else 409 → `EHEM_ERR_STATE` with "… or the device clock is not set: run ehem_system_checkin or pass a time"), `counter` (HOTP); time / counter ≤ 2^53 - 1, sent as exact JSON integers. Generate fills a `char[EHEM_OTP_CODE_SIZE]` with exactly 6 / 8 digits (leading zeros kept; all zero on every failure) and the step (the HOTP counter or the TOTP step T); a reply step other than the one the request names (the counter, or time / period) is `EHEM_ERR_PROTOCOL` — the 1.3.1 firmware source prints the step as a 32-bit int, so keep HOTP counters below 2^31 there. Verify always sends `window` (0..`EHEM_OTP_WINDOW_MAX`; 0 = the exact step — TOTP T ± window, HOTP counter .. counter + window): `EHEM_OK` + the matching step, `EHEM_ERR_VERIFY_FAILED` (200) for no match, `EHEM_ERR_PROTOCOL` for anything else (a match outside the requested window included). **Replay protection is yours**: the device keeps no replay state — store the last accepted step per seed, refuse a step that is not larger, resynchronise a HOTP counter from the returned step. 400 (also a non-`SHA1` key) → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE |
| `ehem_mlkem_encaps`, `ehem_mlkem_encaps_result`, `ehem_mlkem_encaps_result_free` | ML-KEM encapsulate to any ML-KEM key with a public part — a key pair, an imported public key (800 / 1184 / 1568 B: someone else's key) or an `HPKE`-mode key; `ss` (32 B, zeroized on free), `ct` (768 / 1088 / 1568 B), `alg` (`"MLKEM768"` …, reliable on 1.3.x). The result type is shared with `ehem_xwing_encaps` (`alg` `"X-Wing"`). 400 (not an ML-KEM key with a public part) → ARG, 404 → NOT_FOUND, 406 (the KEM call failed) → DEVICE, 409 → STATE |
| `ehem_mlkem_decaps`, `ehem_mlkem_secret`, `ehem_mlkem_secret_free` | ML-KEM decapsulate with an ATTESTED private key without the `HPKE` flag (an imported public key or an `HPKE`-mode key → 400 → ARG); `ct_len` must be 768, 1088 or 1568 — any other length is refused locally (`EHEM_ERR_ARG`, `http_status` 0), another set's size is the device's 400. **Implicit rejection:** a right-sized wrong `ct` gives `EHEM_OK` with an unrelated `ss` — authenticate what you derive. The secret type is shared with `ehem_xwing_decaps` |
| `ehem_xwing_encaps`, `ehem_xwing_decaps` | X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) on a PAIR of device keys: `kid` an `MLKEM768` key, `ext_kid` a `CURVE25519` key with the `ECDH` flag (encaps also takes imported public keys and an `HPKE`-mode `kid`; decaps needs both private keys, no `HPKE` flag). One bearer for the scope set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` — one login (one push in mobile mode) for the pair, and that entry serves single-key calls on either key; `ehem_auth_prefetch` can seed it. Results in the ML-KEM types (`alg` `"X-Wing"`, `ss` 32 B, encaps `ct` exactly `EHEM_XWING_CT_LEN`); implicit rejection on `ct_M`, a low-order `ct_X` is the device's 406 → DEVICE. `kid` equal to `ext_kid` (ignoring case), malformed KIDs and a decaps `ct_len` other than 1120 → `EHEM_ERR_ARG` before any I/O |
| `EHEM_XWING_CT_LEN`, `EHEM_XWING_PUBKEY_LEN` | X-Wing sizes: the ciphertext `ct_M ‖ ct_X` (1088 + 32 = 1120 B) and the X-Wing public key `pk_M ‖ pk_X` (1184 + 32 = 1216 B) — the caller assembles it from the two keys' `ehem_key_get()` pubkeys (no helper in 2.0.0) |
| `ehem_mldsa_sign`, `ehem_mldsa_signature`, `ehem_mldsa_signature_free` | ML-DSA signatures (FIPS 204, hedged; 2420 / 3309 / 4627 B, `alg` `"MLDSA44"` …) with an ATTESTED ML-DSA private key; `mode` right after `kid` (NULL = pure, the 1.x body; else an `EHEM_MLDSA_MODE_*` literal, sent verbatim), optional FIPS 204 context. 400 (bad input, a length that does not fit the mode, a context with mu, not an ATTESTED ML-DSA private key) → ARG, 404 (not found; also a seed-format key whose regeneration did not get the ML-DSA lock in 30 s) → NOT_FOUND, 406 (signing failed) → DEVICE, 409 (incl. the ML-DSA lock at the signing step) → STATE, 500 → DEVICE. Concurrent ML-DSA use: `total_timeout_ms` ≥ 65 s (below) |
| `ehem_mldsa_verify` | ML-DSA verification with any ML-DSA key with a public part — a key pair or an imported public key (1312 / 1952 / 2592 B: signatures made elsewhere); `mode` as for sign (it, the context and the HashML-DSA hash must be the signing ones). Reads `verified` like `ehem_verify` (`false` also = not the key's signature size, or a check the device could not run); 400 → ARG, 404 → NOT_FOUND, 409 (incl. the ML-DSA lock) → STATE, no 406. Body limit: the largest pure message is 798 B with an ML-DSA-87 signature (726 / 537 B with a 64 / 255-byte context), 2048 / 2046 / 1857 B with ML-DSA-65; longer → `EHEM_ERR_ARG` locally, pointing to HashML-DSA or mu |
| `EHEM_MLDSA_MODE_PURE`, `EHEM_MLDSA_MODE_HASH_SHA256`, `EHEM_MLDSA_MODE_HASH_SHA384`, `EHEM_MLDSA_MODE_HASH_SHA512`, `EHEM_MLDSA_MODE_MU` | the ML-DSA `mode` literals: `"ML-DSA"` (pure, `msg` 1..2048 B); `"HashML-DSA-SHA256"` / `-SHA384` / `-SHA512` (HashML-DSA, PKCS#11 `CKM_HASH_ML_DSA`: `msg` = the host's digest, exactly 32 / 48 / 64 B; verifies only as HashML-DSA with the same hash); `"ML-DSA-mu"` (external mu: `msg` = mu = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ message, 64), exactly 64 B, no context — an ordinary pure signature, the way to sign or verify messages over 2 KB). The SDK checks these lengths before any I/O; any other non-empty string is sent verbatim (the device's 400 decides) |
| `ehem_hpke_seal`, `ehem_hpke_sealed`, `ehem_hpke_sealed_free` | HPKE (RFC 9180) seal, firmware 1.3.1: Base mode only, single shot (sequence 0), `info` the raw key-schedule info (no `encedo-` label), `ct` = ciphertext ‖ 16-byte tag (`msg_len` + 16). EXACTLY ONE recipient: a key in the HEM — `params->kid` (+ `ext_kid` for X-Wing: an MLKEM768 `kid` + a CURVE25519 `ext_kid`), a SECP256R1 / 384R1 / 521R1, CURVE25519, CURVE448 or MLKEM512 / 768 / 1024 key; a public-only (imported) key needs no flag, a KEY PAIR needs the `HPKE` mode flag (created / derived with mode `"HPKE"`, else the device's 403) — or an external key, `params->pubkey` (its HPKE SerializePublicKey: NIST uncompressed or compressed, X25519 / X448 little-endian, ML-KEM encoded, X-Wing pk_M ‖ pk_X) + `params->kem`. Scope: `keymgmt:use:<kid>`, the set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` with `ext_kid`, and for a `pubkey` the any-token rule of [Scopes](#scopes) (a never-logged-in context on an initialised device → 401 → `EHEM_ERR_AUTH_FAILED` "log in first"; an uninitialised device answers 409). The result (library-allocated, not secret) carries the suite (`ehem_hpke_suite`), `enc` (Nenc of the KEM) and `ct` — send them with `info` and `aad` to the recipient; any RFC 9180 implementation with the suite opens it. The request body (the plaintext) is wiped (REQ-API-014). A reply with another `mode`, a malformed `suite`, names that do not fit, an `enc` outside 1..1568 B or a `ct` other than `msg_len` + 16 B → `EHEM_ERR_PROTOCOL`, `*out` NULL. 400 (fields, recipient combination, a non-HPKE key type, an unknown name) → ARG, 403 → SCOPE_DENIED with "scope keymgmt:use of the recipient key missing, or the recipient key pair lacks the HPKE mode (create it with mode "HPKE")" (a `kid` recipient; a `pubkey` recipient's 403 is role `M` only, which the SDK never holds, so it keeps the [status table](#error-model)'s 403 detail, "declared scope 'any valid token'"), 404 → NOT_FOUND, 406 (an invalid / low-order point, an undecodable ML-KEM key) → DEVICE, 409 → STATE, 500 → DEVICE. `EHEM_ERR_ARG` before any I/O or token: neither / both recipients, `ext_kid` without `kid` or equal to it (ignoring case), `kem` with `kid`, `pubkey` without `kem`, malformed KIDs, `pubkey_len` outside 1..1568 or — for the nine known KEM names — not the KEM's Npk (NIST: uncompressed or compressed; an unknown `kem` is sent as it is), empty `kem` / `kdf` / `aead`, `msg_len` outside 1..2048, `info_len` > 128, `aad_len` > 256, a NULL pointer with a length, an `http://` context |
| `ehem_hpke_open`, `ehem_hpke_opened`, `ehem_hpke_opened_free` | HPKE open with `params->kid` (+ `ext_kid` for X-Wing): PRIVATE keys carrying the `HPKE` mode flag (such a key has no `ECDH` / `ExDSA` and every raw path refuses it, so the message opens only inside the HEM; without the flag → 403, a public-only key or a non-HPKE type → 400). `kdf` / `aead` (NULL = the KEM's defaults), `info` and `aad` must EQUAL the sealing values; `pubkey` / `kem` are seal's and refused here (`EHEM_ERR_ARG`). Scope `keymgmt:use:<kid>` or the pair's set — no any-token path. The result carries the suite and the plaintext (`ct_len` - 16 B; another length → `EHEM_ERR_PROTOCOL`, the decoded bytes wiped), zeroized by `ehem_hpke_opened_free`; the reply is on the secret path (REQ-API-014). 403 → SCOPE_DENIED with "scope keymgmt:use of the key missing, or the key lacks the HPKE mode (open needs a key created with mode "HPKE")", 406 → DEVICE with "HPKE open failed: authentication (ct, info, aad, kdf / aead or key differ from the sealing side) or an invalid enc" (ML-KEM / X-Wing implicit rejection shows as this tag failure), 400 → ARG (also an `enc` that is not the KEM's Nenc, checked after the key lookup), 404 → NOT_FOUND, 409 → STATE, 500 → DEVICE. `EHEM_ERR_ARG` before any I/O or token: no `kid`, `pubkey` / `kem` set, `ext_kid` = `kid`, malformed KIDs, `enc_len` outside 1..1568, `ct_len` outside 17..2064, the `info` / `aad` / `kdf` / `aead` rules of seal, an `http://` context |
| `ehem_hpke_params`, `ehem_hpke_params_init` | the one parameter struct of seal and open (`kid`, `ext_kid`, `pubkey` / `pubkey_len` and `kem` — seal only —, `kdf`, `aead`, `info` / `info_len`, `aad` / `aad_len`), so the suite, `info` and `aad` of a seal / open pair live in one value. Caller-allocated; `ehem_hpke_params_init()` zeroes it and stamps `abi_size` (the `ehem_init_params` discipline: an `abi_size` smaller than a `size_t` is `EHEM_ERR_ARG`, a member the caller's `abi_size` does not cover reads as zero / NULL — the struct can grow in a 2.x minor) |
| `ehem_hpke_suite` | the suite of a seal / open result: the device's names `kem` / `kdf` / `aead` (NUL-terminated, shorter than `EHEM_HPKE_NAME_SIZE`) and the IANA HPKE registry ids `kem_id` / `kdf_id` / `aead_id` (from the reply's `suite` `kkkk-dddd-aaaa`) — the form another RFC 9180 library takes |
| `EHEM_HPKE_KEM_P256`, `EHEM_HPKE_KEM_P384`, `EHEM_HPKE_KEM_P521`, `EHEM_HPKE_KEM_X25519`, `EHEM_HPKE_KEM_X448`, `EHEM_HPKE_KEM_MLKEM512`, `EHEM_HPKE_KEM_MLKEM768`, `EHEM_HPKE_KEM_MLKEM1024`, `EHEM_HPKE_KEM_XWING` | the HPKE KEM names (case-sensitive) and their IANA ids: `"DHKEM-P256"` 0x0010 (enc 65 B, recipient key 65 or 33 B), `"DHKEM-P384"` 0x0011 (97; 97 or 49), `"DHKEM-P521"` 0x0012 (133; 133 or 67), `"DHKEM-X25519"` 0x0020 (32; 32), `"DHKEM-X448"` 0x0021 (56; 56), `"MLKEM512"` 0x0040 (768; 800), `"MLKEM768"` 0x0041 (1088; 1184), `"MLKEM1024"` 0x0042 (1568; 1568), `"X-Wing"` 0x647A (1120; 1216). Each KEM's default KDF / AEAD (the MLS suites): SHA256 / AES128-GCM for P-256, X25519 and MLKEM512; SHA384 / AES256-GCM for P-384; SHA512 / AES256-GCM for P-521, X448 and MLKEM1024; SHA256 / AES256-GCM for MLKEM768 and X-Wing |
| `EHEM_HPKE_KDF_SHA256`, `EHEM_HPKE_KDF_SHA384`, `EHEM_HPKE_KDF_SHA512`, `EHEM_HPKE_AEAD_AES128_GCM`, `EHEM_HPKE_AEAD_AES256_GCM`, `EHEM_HPKE_AEAD_CHACHA20_POLY1305` | the HPKE KDF names `"HKDF-SHA256"` / `-SHA384` / `-SHA512` (0x0001-0x0003) and AEAD names `"AES128-GCM"`, `"AES256-GCM"`, `"CHACHA20-POLY1305"` (0x0001-0x0003); NULL in the params = the KEM's default; any other string is sent verbatim (the device's 400) |
| `EHEM_HPKE_MSG_MAX`, `EHEM_HPKE_INFO_MAX`, `EHEM_HPKE_AAD_MAX`, `EHEM_HPKE_TAG_LEN`, `EHEM_HPKE_CT_MAX`, `EHEM_HPKE_ENC_MAX`, `EHEM_HPKE_PUBKEY_MAX`, `EHEM_HPKE_NAME_SIZE` | HPKE limits: `msg` 1..2048 B, `info` ≤ 128 B, `aad` ≤ 256 B, the 16-byte tag, `ct` ≤ 2064 B (= 2048 + 16), `enc` and an external `pubkey` ≤ 1568 B (ML-KEM-1024's), the 24-byte name buffers of `ehem_hpke_suite`. The largest seal body (a 1568-byte `pubkey`, 128-byte `info`, 256-byte `aad`, 2048-byte `msg`) is about 5.4 KB, inside the device's 7300-byte limit — larger data: seal a data key |
| `ehem_random` | `ehem_random(ctx, buf, len)`: exactly `len` bytes of device DRBG output (the device's Hash_DRBG seeded from its TRNG — not raw TRNG bytes) from `GET /api/crypto/random/<n>`, one request per 8192 bytes in order (8193 B = 8192 + 1); each reply must carry exactly `n` bytes, else `EHEM_ERR_PROTOCOL`; on ANY failure, in any chunk, the whole of `buf` is zeroed. No key: the any-token rule of [Scopes](#scopes) (a cached bearer, else one `keymgmt:search` login / push for a session, else no header — a never-logged-in context on an initialised device gets 401 → `EHEM_ERR_AUTH_FAILED` "log in first"). HTTPS only (`http://` → `EHEM_ERR_ARG` before any I/O); 409 → STATE, 418 → ARG, 500 → DEVICE; NULL `ctx` / `buf` or `len` 0 → `EHEM_ERR_ARG` with no I/O |
| `EHEM_RANDOM_MAX_PER_REQUEST` | 8192, the most bytes one `GET /api/crypto/random/<n>` returns — `ehem_random()` sends ⌈len / 8192⌉ requests |
| `EHEM_SIGN_ALG_ED25519`, `EHEM_SIGN_ALG_ED25519CTX`, `EHEM_SIGN_ALG_ED25519PH`, `EHEM_SIGN_ALG_ED448`, `EHEM_SIGN_ALG_ED448PH`, `EHEM_SIGN_ALG_SHA256_ECDSA`, `EHEM_SIGN_ALG_SHA384_ECDSA`, `EHEM_SIGN_ALG_SHA512_ECDSA`, `EHEM_SIGN_ALG_ECDSA` | ExDSA selectors, passed verbatim; `EHEM_SIGN_ALG_ECDSA` (`"ECDSA"`) is prehashed ECDSA on all four curves — `msg` is the host's digest, 20..64 B (32 / 48 / 64 with `EHEM_SIGN_DETERMINISTIC`; the device checks the length, 400 → ARG), for sign and verify |
| `EHEM_SIGN_DETERMINISTIC` | `ehem_sign()` flag: deterministic ECDSA, the RFC 6979 nonce (`"det": true`; ignored by the device for EdDSA) — one key and one message give the same signature; with `flags` 0 no `det` is sent |
| `EHEM_HASH_ALG_SHA2_256`, `EHEM_HASH_ALG_SHA2_384`, `EHEM_HASH_ALG_SHA2_512`, `EHEM_HASH_ALG_SHA3_256`, `EHEM_HASH_ALG_SHA3_384`, `EHEM_HASH_ALG_SHA3_512` | hash selectors (ecdh/hmac) |
| `EHEM_CIPHER_ALG_AES128_CBC`, `EHEM_CIPHER_ALG_AES192_CBC`, `EHEM_CIPHER_ALG_AES256_CBC`, `EHEM_CIPHER_ALG_AES128_GCM`, `EHEM_CIPHER_ALG_AES192_GCM`, `EHEM_CIPHER_ALG_AES256_GCM`, `EHEM_CIPHER_ALG_CHACHA20_POLY1305` | the seven cipher selectors of firmware 1.3.x — an allowlist: any other string (a lower-case spelling, the 1.x `AES*-ECB`) is `EHEM_ERR_ARG` with no I/O |
| `EHEM_CIPHER_IV_MAX`, `EHEM_CIPHER_CBC_IV_LEN`, `EHEM_CIPHER_GCM_IV_LEN`, `EHEM_CIPHER_CHACHA_NONCE_LEN`, `EHEM_CIPHER_TAG_LEN` | cipher IV / nonce / tag sizes: the `ehem_ciphertext.iv` buffer (16), CBC 16, GCM 12 (the device's; decrypt also takes 16), ChaCha20-Poly1305 12, tag 16 |
| `EHEM_SIGN_MSG_MAX`, `EHEM_SIGN_SIG_CTX_MAX`, `EHEM_VERIFY_SIG_MAX`, `EHEM_ECDH_PUBKEY_MAX`, `EHEM_HMAC_MAC_MAX`, `EHEM_CIPHER_MSG_MAX`, `EHEM_CIPHER_CT_MAX`, `EHEM_CIPHER_AAD_MAX`, `EHEM_WRAP_MSG_MAX`, `EHEM_UNWRAP_MSG_MAX`, `EHEM_WRAP_IV_LEN`, `EHEM_MLKEM_CT_MAX`, `EHEM_MLKEM_SS_LEN`, `EHEM_MLDSA_SIG_MAX`, `EHEM_PQC_ALG_SIZE` | wire-limit constants (device-enforced values pinned from firmware; `EHEM_CIPHER_AAD_MAX` 256; `EHEM_PQC_ALG_SIZE` 16, the PQC result `alg` buffer — `"X-Wing"` fits) |

### `<ehem/system.h>` — system, check-in, TLS lifecycle

| Symbol | What it is |
|---|---|
| `ehem_system_status`, `ehem_status_info`, `ehem_system_status_free` | device status (no auth, any device state; the soft brick's 503 → `EHEM_ERR_STATE`): FLS state, CC-mode mask (`has_cc_mode` / `cc_mode`), the 1.3.x fault strings `logger` / `defrag` / `keystore`, PPA disk state (`storage` `"<sectors-1>:<rw\|ro\|->"`, `format`) |
| `EHEM_FLS_KAT`, `EHEM_FLS_TRNG`, `EHEM_FLS_TEMP`, `EHEM_FLS_INTEGRITY`, `EHEM_FLS_MEMORY`, `EHEM_FLS_STACK`, `EHEM_FLS_REMOTE_LOCK`, `EHEM_FLS_SOFT_BRICK` | the `fls_state` bits (0x01 … 0x80) of status and self-test |
| `ehem_system_version`, `ehem_version_info`, `ehem_system_version_free` | hw/fw/bootloader identity (bootloader group `blv` / `blk` / `bls` / `blc` conditional; release CIDs `fwc` / `blc` on release builds only; the parsed `fw_major` / `fw_minor` / `fw_patch`, -1 when `fwv` has no version) |
| `ehem_system_check_firmware` | firmware compatibility check — `EHEM_OK` from 1.3.0, `EHEM_ERR_UNSUPPORTED` below, `EHEM_ERR_PROTOCOL` for an unreadable `fwv`; call once at connect, never automatic ([Firmware compatibility](#firmware-compatibility)) |
| `ehem_system_checkin`, `ehem_checkin_info`, `ehem_checkin_result_free` | 3-leg cloud check-in relay (sets the device clock when the cloud's `iat` is inside 1631050000..4102444800; harvests the delivered cert chain + current serial — `current_serial` only from a device named `<name>.ence.do` with a loaded certificate): `status` the remote action (`OK` / `L` / `W` / `R` / `B` / `U` / `???`; a `W` with `trusted_backend` on wipes before replying → `EHEM_ERR_NETWORK`), `newcrt` `OK` / `ERROR` (absent when the cloud sent no certificate), `cert_updated` exactly for `newcrt` `OK` — the certificate is stored and served after the next `ehem_system_reboot()`, which the call never sends; a failure names its leg ("system/checkin leg 1 (device challenge): …", leg 2 cloud relay, leg 3 device apply); a device leg's 409 (busy) → `EHEM_ERR_STATE`, leg 3's 400 / 401 → `EHEM_ERR_ARG` / `EHEM_ERR_AUTH_FAILED`, the cloud leg's 409 / 503 → `EHEM_ERR_DEVICE`, an expired cloud certificate on leg 2 → `EHEM_ERR_NETWORK` with `tls_expired` 0 (the flag means the device certificate) |
| `ehem_cert_inspect`, `ehem_cert_info`, `ehem_cert_info_free` | read a base64-DER chain's leaf identity (CR / LF / space removed, then strict base64) |
| `ehem_system_config`, `ehem_config_info`, `ehem_system_config_free` | typed config read of the firmware 1.3.x fields (`instanceid` is the device identity): device policy, `eid_sign`, DoS-protection mode; each call mints a single-use `nonce` on the device |
| `EHEM_POLICY_RAW_ECDH_ENABLED`, `EHEM_POLICY_PUBKEY_IN_SEARCH`, `EHEM_POLICY_PUBKEY_IN_LIST` | the device policy bits of `ehem_config_info.policy` (set once at personalisation) |
| `ehem_system_config_install_cert`, `ehem_cert_install_info`, `ehem_cert_install_free` | install a TLS certificate (chain canonicalised — CR / LF / space removed, strict base64 else `EHEM_ERR_ARG` with no I/O; reboot required to load it) |
| `ehem_tls_recover`, `EHEM_DEFAULT_REGISTER_URL` | full TLS restoration via the provisioning cloud (post-wipe) |
| `ehem_system_reboot` | reboot (drops the token cache) |
| `ehem_system_wipeout`, `ehem_wipe_mode` (`EHEM_WIPE_CLASSIC`, `EHEM_WIPE_FACTORY`) | device wipe — IRREVERSIBLE: `EHEM_WIPE_CLASSIC` (`{"wipeout":true}`) erases the configuration and the key storage — the device restarts uninitialised, a PPA keeps its `/tmp` TLS files and web UI (HTTPS until the re-initialisation, then `ehem_tls_recover`); `EHEM_WIPE_FACTORY` (`{"wipeout":"factory"}`) also formats a PPA's internal disk (web UI, `/tmp` TLS files, logs; EPA: as classic). Works in a failure (FLS) state — not under a remote lock or soft brick, which refuse the passphrase login or every request until power-up — and over `http://` (the [1.3.1 upgrade procedure](#firmware-compatibility)); 400 → `EHEM_ERR_ARG`; drops the session; verified attended on the hosted virtual HEM and by disposable-class tests on a module the run created (REQ-TEST-007 rev 3); not run on a physical 1.3.x device (KNOWN-ISSUES.md, "SDK 2.0.0") |
| `ehem_system_defrag_check`, `ehem_defrag_report`, `ehem_defrag_report_free` | the key-storage reclaim report (dry run: nothing written; holds the key-storage lock, ~144 KB of device heap): `keys`, `deleted`, `invalid`, `reclaimable` required, the other numbers -1 when absent (`broken` / `broken_size` since 1.3.1), `reserved` `idle` / `ours` / `erased` / `foreign`; `reclaimable` = no invalid records and duplicates or a feasible plan (at least 8 KB gain; any gain with broken ranges); `keystore` `"broken"` in `ehem_system_status` points here; 503 → `EHEM_ERR_STATE` "not enough free RAM … (retry later)" |
| `ehem_system_defrag_start` | request the reclaim — DISRUPTIVE: 202 → `EHEM_OK`, `started` true, the device reboots and rewrites the key storage at boot (keys keep their KIDs, labels and material; keys in broken ranges are lost), the token cache dropped; 200 → `started` false (nothing to reclaim); a 409 with the report → `EHEM_ERR_STATE`, the report in `device_payload` ("reclaim refused: <n> records fail the record check"); an empty 409 (FLS state, busy, not initialised) → `EHEM_ERR_STATE` |
| `ehem_system_selftest`, `ehem_selftest_info`, `ehem_selftest_free` | re-run the device self-tests + key-storage statistics (the firmware demands exactly `system:config` on an initialised device; the binding always acquires that bearer first, so it needs an initialised device — no login → `EHEM_ERR_AUTH_EXPIRED`, nothing sent; the login's 409 on a device that is not initialised → `EHEM_ERR_STATE`, the self-test not sent): `fls_state` (the one required field), `cc_mode` / `fls_raw` (-1 when absent), `has_selftests` with `st_kat` / `st_trng` / `st_temp` / `st_integrity` (true = runs at runtime, false = disabled by `cc_mode`), `kat_busy` (a KAT was already running — the KAT runs in the background, the other tests in the call), `repo_*` (-1 when absent; `repo_fragmented` a percentage of the deleted space, `repo_freeslots` free 32-byte chunks); 409 (busy, or another on-demand run in progress — one at a time) → `EHEM_ERR_STATE`, not retried; 403 → `EHEM_ERR_SCOPE_DENIED` |
| `ehem_system_attestation`, `ehem_attestation_info`, `ehem_attestation_free` | attestation material on every build (PPA; EPA since DEV-505): `crt_b64` / `csr_b64` (standard base64 DER PKCS#10) / `key_b64` (PPA only) per build and signer state, and `genuine` `<SKID>.<TS>.<SIG>` (SIG raw r‖s, 64 bytes, over SHA-256 of the TS string) — passed through, not verified; scope `system:config` requested (the device checks none and wants no token before the initialisation, but the SDK call needs a session or a cached bearer of that scope: without one it is `EHEM_ERR_AUTH_EXPIRED` with nothing sent, on an uninitialised device too — the same for the nonce form), plain HTTP allowed; 409 → `EHEM_ERR_STATE` (busy, an FLS state, an EPA without its attestation key), 500 `atecc_1` … `atecc_5` → `EHEM_ERR_DEVICE` with the bare tag in `device_payload`; the nonce-less token is the one provisioning and `ehem_tls_recover` take |
| `ehem_system_attestation_nonce`, `EHEM_ATTEST_NONCE_MIN`, `EHEM_ATTEST_NONCE_MAX` | the same bound to a caller challenge of `EHEM_ATTEST_NONCE_MIN` .. `EHEM_ATTEST_NONCE_MAX` (32..64) bytes, sent as unpadded base64url in the path (`GET /api/system/config/attestation/<nonce>`): `genuine` `<nonce>.<SKID>.<TS>.<SIG>`, SIG over SHA-256 of `<nonce>.<SKID>.<TS>`; the SDK checks the binding — the token begins with the sent challenge and a dot and has four non-empty segments, else `EHEM_ERR_PROTOCOL` "genuine token is not bound to the sent nonce" — and leaves SIG to the verifier (the P-256 key of `crt_b64` / `csr_b64`); a length outside 32..64 → `EHEM_ERR_ARG`, nothing sent; a device 400 → `EHEM_ERR_ARG` |
| `ehem_system_attest`, `ehem_attest_params`, `ehem_attest_params_init`, `ehem_attest_pop`, `ehem_attest_token`, `ehem_attest_token_free` | the signed attestation token (`POST /api/system/config/attestation`). Params prepared by `ehem_attest_params_init()` (the `abi_size` rule): `nonce` 32..64 bytes (standard base64 on the wire), `aud` 1..64 printable ASCII, optional `kid` with `include_metadata` and a proof-of-possession method `ehem_attest_pop` — `EHEM_ATTEST_POP_NONE`, `_SIGNATURE` (`"pop_args":{}`: ExDSA NIST, Ed25519 / Ed448, ML-DSA keys), `_ECDH` (`verifier_eph_pub`, ≤ 70 B), `_KEM` (`ciphertext`, ≤ 1568 B), `_HPKE` (`enc`, ≤ 1568 B), the `pop_arg` bytes in standard base64. Token: without `kid` the any-token rule ([Scopes](#scopes)); with `kid` exactly `keymgmt:use:<kid>` as given (hex case included) over HTTPS — an `http://` context is `EHEM_ERR_ARG` before any bearer. Every local refusal (the header lists them) is `EHEM_ERR_ARG`, nothing sent. Returns `ehem_attest_token`: the JWS verbatim (`jwt`) and its decoded `header_json` / `payload_json` (each a JSON object, else `EHEM_ERR_PROTOCOL`) — **not verified**: a verifier checks the ES256 signature with the header `jwk`, that its SHA-1 is the header `kid` and the attestation certificate's SKID, `iss`, its own `aud` and `nonce`, `exp` = `iat` + 300, `device.assurance` (`hard` PPA, `soft` EPA) and the `pop` over the canonical input in the header comment. 400 → `EHEM_ERR_ARG` (PoP arguments that do not fit the key, `pop_args` on an unknown key), 403 → `EHEM_ERR_SCOPE_DENIED` "attestation with kid needs a bearer scoped exactly keymgmt:use:<kid> from a non-master session on an initialised device", 409 → `EHEM_ERR_STATE`, 418 → `EHEM_ERR_ARG`, 500 `atecc_6` → `EHEM_ERR_DEVICE` with the tag; an unknown `kid` without a PoP is a token without a `key` block |
| `ehem_system_shutdown` | stop network/USB — recovery is a PHYSICAL power-cycle |

### `<ehem/logger.h>` — audit log (the key on all builds; list / get on PPA builds)

Every call needs `logger:get` (exact match, any role, TLS not required);
409 (not initialised / busy) → `EHEM_ERR_STATE`, 403 →
`EHEM_ERR_SCOPE_DENIED`. No reply of this group carries secret material.

| Symbol | What it is |
|---|---|
| `ehem_logger_key`, `ehem_logger_key_info`, `ehem_logger_key_free` | the device log key (Ed25519; the same key as `ehem_config_info.eid_sign`; it certifies the per-file keys of the v2 log) with a device nonce (`nonce_len` 32) signed over `EHEM_LOGGER_KEY_PROOF_LABEL` followed by the nonce — not checked by this call; the device chooses the nonce, so the proof is replayable; a key / nonce / signature that is not 32 / 32 / 64 bytes → `EHEM_ERR_PROTOCOL` |
| `ehem_logger_key_challenge` | the challenge form (`GET /api/logger/key/<nonce>`, `logger:get`, both builds): the device signs `EHEM_LOGGER_KEY_PROOF_LABEL` followed by a caller challenge of 32..`EHEM_LOGGER_NONCE_MAX` bytes (unpadded base64url in the path) instead of its own nonce — a fresh proof that it holds the log key; the echoed `nonce` (standard base64) must decode to exactly the challenge, else `EHEM_ERR_PROTOCOL` "logger/key: echoed nonce differs from the challenge"; `nonce_len` = the challenge length; the proof is not checked here — the sequence is `ehem_logger_key_challenge()` then `ehem_logger_key_verify()`; a length outside 32..64 → `EHEM_ERR_ARG`, nothing sent; 400 → `EHEM_ERR_ARG`, 500 → `EHEM_ERR_DEVICE` |
| `ehem_logger_key_verify`, `EHEM_LOGGER_KEY_PROOF_LABEL` | local check of the proof (no I/O, no token; both crypto backends): Ed25519 by `key` over the 21-byte ASCII label `"encedo-logger-key:v1:"` (no terminator) followed by `nonce[0 .. nonce_len)` — `EHEM_OK` when valid, else `EHEM_ERR_VERIFY_FAILED`, `http_status` 0, "logger key proof does not verify" (a proof over the raw nonce — firmware 1.2.2 — included); NULL, `nonce_len` 0 or above 64 → `EHEM_ERR_ARG`. It proves that the holder of the private half of `key` signed the nonce under the label — not that `key` belongs to a genuine device (attestation) |
| `ehem_logger_list`, `ehem_logger_page`, `ehem_logger_page_free` | log-file id listing (PPA): `limit` 0 = the device default (up to 128 ids, `/list/<offset>`), else `/list/<offset>/<limit>` (the device caps it at 128); offset or limit above 999999999 → `EHEM_ERR_ARG`, nothing sent; `total` counts the downloadable files (never `log.tmp` nor the open file of the current session); `offset` / `listed` (-1 when absent), `oldest` / `newest` / `current` (8-hex ids, NULL when absent; not 8 hex → `EHEM_ERR_PROTOCOL`); 400 → ARG, 404 (EPA, listing failure) → NOT_FOUND, 409 → STATE |
| `ehem_logger_get`, `ehem_logger_file_free` | raw log-file download (PPA): the id is exactly 8 hex digits (either case), else `EHEM_ERR_ARG`, nothing sent; the body verbatim, format v2 — a `# <firmware name>` line, then `<seq>\|<ts>\|<type>\|<result>\|<subject>\|<data>\|<sig>` CRLF lines, each signed by a per-file Ed25519 key that the header line (type 0, subject `v2`) certifies with the device log key; no HMAC chain; the SDK ships no verifier for it; the open file of the current session → 409 → `EHEM_ERR_STATE` ("log file in use by the current session"); 404 → NOT_FOUND |
| `EHEM_LOGGER_KEY_SIZE`, `EHEM_LOGGER_NONCE_SIZE`, `EHEM_LOGGER_NONCE_MAX`, `EHEM_LOGGER_SIG_SIZE` | field sizes: key 32, the device nonce 32, the nonce capacity 64 (a caller challenge is 32..64 bytes), signature 64 |

### `<ehem/storage.h>` — USB mass-storage visibility

| Symbol | What it is |
|---|---|
| `ehem_storage_unlock` | expose disk 0 (plaintext) or 1 (encrypted) over USB-MSC — the SCOPE carries disk + rw (`storage:disk<N>[:rw]`); any other disk, 2 (DEBUG builds) included → `EHEM_ERR_ARG`, nothing sent; NOT lasting: an FLS state, a USB bus reset or a new USB configuration locks disk 1 again; 403 (no `storage:disk` scope value, role M, a disk digit the build lacks) → `EHEM_ERR_SCOPE_DENIED`, 409 (FLS state, not initialised, busy) → `EHEM_ERR_STATE`, EPA 404 → `EHEM_ERR_NOT_FOUND` |
| `ehem_storage_lock` | hide disk 0 or 1 again (a locked disk reports no medium, raw `READ(10)` included); allowed in an FLS state; 403 → `EHEM_ERR_SCOPE_DENIED`, 409 (not initialised, busy) → `EHEM_ERR_STATE`, EPA 404 → `EHEM_ERR_NOT_FOUND` |

## Examples and hem-tool

Two small programs under `examples/` are the SDK's runnable examples
(REQ-API-007). They are consumers like yours — public API only — compiled
with the SDK whenever `EHEM_BUILD_EXAMPLES` is on (the default in a
top-level build; every CI leg compiles them under both crypto backends),
and never run by the build: they need a device.

- **`examples/status.c`** — `status [URL]` (URL from the argument, else
  `EHEM_URL`, else `https://my.ence.do`). The shape of every read-only
  call: `ehem_global_init()` once, `ehem_options_init()` and the defaults
  (system trust, automatic recoveries on), one context, `ehem_system_status()`,
  the fields printed, `ehem_system_status_free()`, `ehem_ctx_destroy()`.
  On failure it prints the `ehem_rc` name, `ehem_last_error()->message` and
  the HTTP status, and one more line when the failure was the expired
  device certificate (`tls_expired`, see "Automatic recoveries"). A refused
  `ehem_global_init()` is explained from `ehem_build_info_get()`.
- **`examples/sign.c`** — `sign LABEL [MESSAGE]` with `EHEM_PASSPHRASE`
  (and `EHEM_URL`). The 2.x connect step first: `ehem_system_check_firmware()`
  refuses a device below firmware 1.3.0 (`EHEM_ERR_UNSUPPORTED`) before any
  credential is used. Then the authenticated shape: `ehem_login()` records the
  credential; `ehem_key_list_all()` — the first authenticated call, scope
  `keymgmt:list` — acquires the bearer, so a wrong passphrase surfaces there
  as `EHEM_ERR_AUTH_FAILED`; the key is found by label, its `alg` selector
  chosen from `ehem_key_type_parse()` of its type (`Ed25519`,
  `SHA256WithECDSA`, …), and `ehem_sign()` runs under the per-key scope
  `keymgmt:use:<kid>` with `flags` 0; the signature — raw `r ‖ s` for
  ECDSA, raw RFC 8032 bytes for EdDSA — is printed as hex and released with
  `ehem_signature_free()`. The device decides whether the key may sign (a
  NIST key without the ExDSA mode is its 400, `EHEM_ERR_ARG`).

Build and run from a build directory:

```sh
cmake --build build --target ehem-example-status ehem-example-sign
build/examples/status https://my-hem.example
EHEM_URL=https://my-hem.example EHEM_PASSPHRASE='…' build/examples/sign my-signing-key "hello"
```

**hem-tool**, the full-featured command-line client, lives in
[encedo-hem-tool](https://github.com/KajtomatO/encedo-hem-tool) since the
SDK's 1.2.1, with versions of its own (`c-v1.3.0` and on) and built on the
plain, static SDK package of a release. It is a thin consumer of exactly
this public API — `hem-tool help <command>` documents each command with its
authentication requirement, every command takes `--mobile` where a bearer
suffices, and `hem-tool --version` prints the SDK version it embeds — and
remains the broadest living usage documentation of the SDK: every binding
is drivable from it.
