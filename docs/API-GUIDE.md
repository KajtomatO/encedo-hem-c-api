# Encedo HEM C SDK — API guide (1.2)

The public headers in `include/ehem/` are the **per-symbol reference**:
every function, struct, enum, and macro carries its full contract there —
parameters, ownership, defaults, error mapping, and the firmware quirks
that shaped it (format decision, REQ-API-007, 2026-08-06). This guide is
the cross-cutting layer the headers cannot give you: the conventions every
call follows, a symbol index per header, and worked examples. A scripted
completeness gate (`check_docs_coverage`, part of the unit suite) keeps
this index in sync with the headers — a new public symbol that is not
indexed here fails the build's test run.

Related documents: [COVERAGE.md](COVERAGE.md) maps every endpoint of the
device API documentation to its SDK binding (or records why it is
deliberately unbound); [KNOWN-ISSUES.md](../KNOWN-ISSUES.md) records the
firmware bugs and doc divergences the SDK works around; the two programs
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

    rc = ehem_login(ctx, "correct horse battery staple");   /* lazy: no I/O */
    if (rc == EHEM_OK) {
        rc = ehem_key_list_all(ctx, &keys);       /* auth happens HERE */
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
    rc = ehem_sign(ctx, kid_hex, msg, msg_len,
                   EHEM_SIGN_ALG_ED25519, NULL, 0, &sig);
    if (rc == EHEM_OK) {
        rc = ehem_verify(ctx, kid_hex, msg, msg_len, sig->sig, sig->len,
                         EHEM_SIGN_ALG_ED25519, NULL, 0);   /* EHEM_OK = valid */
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
init re-checks. In 2.x a context is used by one
thread at a time; internals keep all mutable state inside the context so a
per-context lock can be added later without redesign.

### Error model

Every fallible call returns `ehem_rc`. `EHEM_OK` is 0; the failure values
distinguish every condition a PKCS#11 backend must map: `EHEM_ERR_NETWORK`,
`EHEM_ERR_UNREACHABLE`, `EHEM_ERR_AUTH_EXPIRED`, `EHEM_ERR_AUTH_FAILED`,
`EHEM_ERR_SCOPE_DENIED`, `EHEM_ERR_USER_REJECTED`,
`EHEM_ERR_CONFIRM_TIMEOUT`, `EHEM_ERR_NOT_FOUND`, `EHEM_ERR_DEVICE`,
`EHEM_ERR_PROTOCOL`, `EHEM_ERR_ARG`, `EHEM_ERR_NOMEM`,
`EHEM_ERR_UNSUPPORTED`, `EHEM_ERR_BACKEND_MISMATCH`. The enum is append-only
— values never renumber. `EHEM_ERR_BACKEND_MISMATCH` (added in 1.2) is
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

HTTP mapping (shared by all bindings): 401 → `EHEM_ERR_AUTH_FAILED`
(after one silent re-acquisition retry on scoped requests), 403 →
`EHEM_ERR_SCOPE_DENIED`, 404 → `EHEM_ERR_NOT_FOUND`, other 4xx/5xx →
`EHEM_ERR_DEVICE` with the payload preserved. Where firmware conflates
conditions under one status (e.g. crypto 406 = not-found OR wrong type OR
crypto failure), the SDK deliberately maps to `EHEM_ERR_DEVICE`, never
guessing — the headers note each case.

### Memory and ownership

Output structs handed back through a `**out` parameter are heap-allocated
by the library and released with their matching `ehem_*_free()` — all
NULL-safe. Byte buffers are
`(uint8_t *ptr, size_t len)` pairs; strings are NUL-terminated UTF-8.
Secret material (passphrase-derived keys, shared secrets, plaintexts,
tokens) is zeroized on free. Strings returned by `ehem_version()` and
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
direction of the ABI. `ehem_init_params` (`ehem_init_params_init()`)
follows the same rule. Response parsing is tolerant everywhere: unknown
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
  `abi_size` and an `*_init()` function (`ehem_init_params`) follows the
  same rule;
- `ehem_rc` is append-only and never renumbered;
- a library-allocated output struct (one a call hands back through a
  `**out` parameter and that its own `ehem_*_free()` releases, and the
  context-owned `ehem_error`) may grow in minors — callers never size it;
  the element struct of an array it points to (`ehem_key_entry`) is
  indexed by the caller, so it keeps its size;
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
with expiry-aware silent refresh.

- `ehem_login(ctx, passphrase)`: eJWT challenge–response (PBKDF2-SHA256
  600k, salt = the challenge `eid`; X25519 ECDH; HMAC-SHA256-signed JWT).
  `ehem_options.no_credential_retention` scrubs the passphrase after the
  first acquisition; `ehem_logout()` drops credentials + the token cache.
- `ehem_login_mobile(ctx)`: push confirmation on a paired phone (the
  `auth/ext` flow + the cloud notification broker). Each scope's
  acquisition blocks up to `ehem_options.confirm_timeout_ms` (default
  60 s) and fails with `EHEM_ERR_USER_REJECTED` or
  `EHEM_ERR_CONFIRM_TIMEOUT` — distinct by design. Pairing management
  itself always needs a passphrase login (the device demands `sub="U"`).
  The SDK composes the QR payload the phone scans (`ehem_ext_qr_payload`:
  `hash` = base64(SHA-256(request)) — the app checks it against the request
  the pairing link serves); rendering it is the caller's (encedo-hem-tool's
  `ext pair` draws a terminal QR).
- The pollable confirm engine (`ehem_ext_confirm_begin/poll/wait/cancel`)
  serves consumers that cannot block.
- The optional `ehem_options.confirm_notice` hook fires once per
  DELIVERED push (scope + effective wait) so a UI can announce what is
  waiting on the phone — encedo-hem-tool's `mobile:` lines use it; the
  library itself never prints.

### Scopes

Bearer tokens are scope-bound. System/logger/storage bindings use
free-form scopes (`system:config`, `logger:get`,
`storage:disk<N>[:rw]` — the storage scope CARRIES its arguments);
key-management list/search/create/delete/update/import use their family
scopes; **every per-key crypto operation uses the exact scope
`keymgmt:use:<kid>`** — firmware matches it with a plain strcmp, so one
cached token per KID serves get + sign + verify + ECDH + cipher + PQC on
that key. The cache handles all of this transparently.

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
applies only to the device connection.

### Automatic recoveries

The SDK heals the known device pathologies with bounded, opt-out-able
retries (at most one each per request):

- **Expired device certificate** → check-in → single retry on a fresh
  connection (`no_auto_checkin` opts out; `ehem_cert_refreshed()` reports
  it happened).
- **Device clock drift / unset RTC** (the RTC gains ~8%/day-scale drift,
  see KNOWN-ISSUES) → drift-gated single check-in + retry on login 401 /
  challenge 403 / stale mobile authreq.
- **Proactive**: `checkin_on_login` runs one best-effort check-in before
  the first token acquisition — recommended for session-oriented
  consumers (a PKCS#11 module).
- 401 on a scoped request → invalidate + re-acquire + retry once.

Anything beyond these is the caller's policy: the SDK does no generic
retries (`request_pace_ms` offers optional client-side pacing for
rate-sensitive devices).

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
| `ehem_device_init`, `ehem_init_params`, `ehem_init_params_init`, `ehem_init_info`, `ehem_init_info_free` | personalise a wiped device (`/api/auth/init`: init JWT signed by the master key; the returned `system:config` bearer is cached) — attended-only verification |
| `ehem_mnemonic_generate`, `ehem_mnemonic_free`, `ehem_master_secret_from_mnemonic`, `EHEM_MASTER_SECRET_SIZE` | Manager-compatible BIP39 master secret: 24 English words → 32 bytes, including the Manager's nibble-shift quirk |
| `ehem_ext_init`, `ehem_ext_init_info`, `ehem_ext_init_free` | begin pairing: device emits the request JWT |
| `ehem_ext_validate`, `ehem_ext_validate_info`, `ehem_ext_validate_free` | finalise pairing (imports the authenticator key) |
| `ehem_ext_mac`, `ehem_ext_mac_info`, `ehem_ext_mac_free` | stateless device liveness/identity proof |
| `ehem_ext_request`, `ehem_ext_request_info`, `ehem_ext_request_free` | unauthenticated: emit an `authreq` for paired phones |
| `ehem_ext_token`, `ehem_ext_token_free` | exchange the phone's `authreply` for a bearer (the one public token return) |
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
| `ehem_key_list`, `ehem_key_list_all`, `ehem_key_page`, `ehem_key_entry`, `ehem_key_page_free` | one page / full walk of the key inventory |
| `ehem_key_search`, `ehem_key_search_all`, `ehem_key_search_mode` | DESCR pattern search (prefix/suffix/substring; no-match = empty page) |
| `ehem_key_get`, `ehem_key_details`, `ehem_key_details_free` | public material + metadata by KID |
| `ehem_key_create`, `ehem_key_create_params` | generate a key on the device |
| `ehem_key_delete` | remove a key by KID |
| `ehem_key_update` | rewrite label/descr (the device replaces the WHOLE record) |
| `ehem_key_import`, `ehem_key_import_params` | import an external public key |
| `ehem_key_derive` | ECDH+HKDF-derive a new stored key (device-side-only reproducibility) |
| `ehem_key_type_parse`, `ehem_key_type_info`, `ehem_key_family`, `ehem_key_family_str` | client-side classifier for device type strings |
| `EHEM_KID_HEX_SIZE` | KID hex-string buffer size (32 chars + NUL) |
| `EHEM_KEY_MODE_ECDH`, `EHEM_KEY_MODE_EXDSA` | key-mode bit flags |
| `EHEM_KEY_ROLE_ATT`, `EHEM_KEY_ROLE_PKEY`, `EHEM_KEY_ROLE_CERT`, `EHEM_KEY_ROLE_GENERIC_DER` | role bit flags |

### `<ehem/crypto.h>` — cryptographic operations (all per-KID)

| Symbol | What it is |
|---|---|
| `ehem_sign`, `ehem_signature`, `ehem_signature_free` | ECDSA (DER) / EdDSA (raw) signatures |
| `ehem_verify` | device-side verification (`EHEM_OK` = valid) |
| `ehem_ecdh`, `ehem_ecdh_secret`, `ehem_ecdh_secret_free` | ECDH shared secret (raw mode truncates to 32 B on fw v1.2.2 — use hashed algs for >256-bit curves) |
| `ehem_hmac`, `ehem_mac`, `ehem_mac_free`, `ehem_hmac_verify` | HMAC by stored or ECDH-derived key |
| `ehem_encrypt`, `ehem_ciphertext`, `ehem_ciphertext_free` | AES encrypt (IV always device-generated) |
| `ehem_decrypt`, `ehem_plaintext`, `ehem_plaintext_free` | AES decrypt (plaintext zeroized on free) |
| `ehem_wrap`, `ehem_wrapped`, `ehem_wrapped_free` | AES key wrap (RFC 3394/5649 style) |
| `ehem_unwrap`, `ehem_unwrapped`, `ehem_unwrapped_free` | AES key unwrap (output zeroized on free) |
| `ehem_mlkem_encaps`, `ehem_mlkem_encaps_result`, `ehem_mlkem_encaps_result_free` | ML-KEM encapsulate (ss zeroized) |
| `ehem_mlkem_decaps`, `ehem_mlkem_secret`, `ehem_mlkem_secret_free` | ML-KEM decapsulate |
| `ehem_mldsa_sign`, `ehem_mldsa_signature`, `ehem_mldsa_signature_free` | ML-DSA signatures |
| `ehem_mldsa_verify` | ML-DSA verification |
| `ehem_random` | device hardware RNG (harvested from AES-CBC IVs; needs a caller-designated AES key) |
| `EHEM_SIGN_ALG_ED25519`, `EHEM_SIGN_ALG_ED25519CTX`, `EHEM_SIGN_ALG_ED25519PH`, `EHEM_SIGN_ALG_ED448`, `EHEM_SIGN_ALG_ED448PH`, `EHEM_SIGN_ALG_SHA256_ECDSA`, `EHEM_SIGN_ALG_SHA384_ECDSA`, `EHEM_SIGN_ALG_SHA512_ECDSA` | ExDSA selectors |
| `EHEM_HASH_ALG_SHA2_256`, `EHEM_HASH_ALG_SHA2_384`, `EHEM_HASH_ALG_SHA2_512`, `EHEM_HASH_ALG_SHA3_256`, `EHEM_HASH_ALG_SHA3_384`, `EHEM_HASH_ALG_SHA3_512` | hash selectors (ecdh/hmac) |
| `EHEM_CIPHER_ALG_AES128_ECB`, `EHEM_CIPHER_ALG_AES128_CBC`, `EHEM_CIPHER_ALG_AES128_GCM`, `EHEM_CIPHER_ALG_AES192_ECB`, `EHEM_CIPHER_ALG_AES192_CBC`, `EHEM_CIPHER_ALG_AES192_GCM`, `EHEM_CIPHER_ALG_AES256_ECB`, `EHEM_CIPHER_ALG_AES256_CBC`, `EHEM_CIPHER_ALG_AES256_GCM` | cipher selectors (exactly 10 chars each, device-enforced) |
| `EHEM_SIGN_MSG_MAX`, `EHEM_SIGN_SIG_CTX_MAX`, `EHEM_VERIFY_SIG_MAX`, `EHEM_ECDH_PUBKEY_MAX`, `EHEM_HMAC_MAC_MAX`, `EHEM_CIPHER_MSG_MAX`, `EHEM_CIPHER_CT_MAX`, `EHEM_CIPHER_IV_LEN`, `EHEM_CIPHER_TAG_LEN`, `EHEM_CIPHER_AAD_MAX`, `EHEM_CIPHER_HKDF_CTX_MAX`, `EHEM_WRAP_MSG_MAX`, `EHEM_WRAP_IV_LEN`, `EHEM_MLKEM_CT_MAX`, `EHEM_MLKEM_SS_LEN`, `EHEM_MLDSA_SIG_MAX`, `EHEM_PQC_ALG_SIZE` | wire-limit constants (device-enforced values pinned from firmware) |

### `<ehem/system.h>` — system, check-in, TLS lifecycle

| Symbol | What it is |
|---|---|
| `ehem_system_status`, `ehem_status_info`, `ehem_system_status_free` | device status (no auth) |
| `ehem_system_version`, `ehem_version_info`, `ehem_system_version_free` | hw/fw/bootloader identity (bootloader triple conditional) |
| `ehem_system_checkin`, `ehem_checkin_info`, `ehem_checkin_result_free` | 3-leg cloud check-in relay (resyncs the device clock; harvests the delivered cert chain + current serial) |
| `ehem_cert_inspect`, `ehem_cert_info`, `ehem_cert_info_free` | read a base64-DER chain's leaf identity |
| `ehem_system_config`, `ehem_config_info`, `ehem_system_config_free` | typed config read |
| `ehem_system_config_install_cert`, `ehem_cert_install_info`, `ehem_cert_install_free` | install a TLS certificate (reboot required to load it) |
| `ehem_tls_recover`, `EHEM_DEFAULT_REGISTER_URL` | full TLS restoration via the provisioning cloud (post-wipe) |
| `ehem_system_reboot` | reboot (drops the token cache) |
| `ehem_system_wipeout` | factory reset — IRREVERSIBLE: erases config, keys, logs and TLS material; drops the session (attended-only verification) |
| `ehem_system_selftest`, `ehem_selftest_info`, `ehem_selftest_free` | self-test battery + key-repo statistics |
| `ehem_system_attestation`, `ehem_attestation_info`, `ehem_attestation_free` | ATECC attestation material (PPA builds) |
| `ehem_system_shutdown` | stop network/USB — recovery is a PHYSICAL power-cycle |

### `<ehem/logger.h>` — audit log (PPA builds)

| Symbol | What it is |
|---|---|
| `ehem_logger_key`, `ehem_logger_key_info`, `ehem_logger_key_free` | Ed25519 log-signing key + signed nonce |
| `ehem_logger_list`, `ehem_logger_page`, `ehem_logger_page_free` | log-file id listing |
| `ehem_logger_get`, `ehem_logger_file_free` | raw log-file download (pipe-delimited records) |
| `EHEM_LOGGER_KEY_SIZE`, `EHEM_LOGGER_NONCE_SIZE`, `EHEM_LOGGER_SIG_SIZE` | fixed field sizes |

### `<ehem/storage.h>` — USB mass-storage visibility

| Symbol | What it is |
|---|---|
| `ehem_storage_unlock` | expose disk N over USB-MSC (the SCOPE carries disk + rw) |
| `ehem_storage_lock` | hide disk N again |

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
  (and `EHEM_URL`). The authenticated shape: `ehem_login()` records the
  credential; `ehem_key_list_all()` — the first authenticated call, scope
  `keymgmt:list` — acquires the bearer, so a wrong passphrase surfaces there
  as `EHEM_ERR_AUTH_FAILED`; the key is found by label, its `alg` selector
  chosen from `ehem_key_type_parse()` of its type (`Ed25519`,
  `SHA256WithECDSA`, …), and `ehem_sign()` runs under the per-key scope
  `keymgmt:use:<kid>`; the signature is printed as hex and released with
  `ehem_signature_free()`. The device decides whether the key may sign (a
  NIST key without the ExDSA mode is its 406, `EHEM_ERR_DEVICE`).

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
