/*
 * ehem.h — Encedo HEM C SDK, top-level public header.
 *
 * Part of encedo-hem-c-api. MIT licensed, written from scratch
 * (ARCHITECTURE.md §1). Public symbols all carry the `ehem_` prefix.
 */
#ifndef EHEM_H
#define EHEM_H

#include <stddef.h>   /* size_t */

/*
 * EHEM_API — symbol-visibility / export-control macro.
 * implements: REQ-API-006
 *
 * Default visibility is hidden (the library is compiled with
 * -fvisibility=hidden / C_VISIBILITY_PRESET hidden); only symbols tagged
 * EHEM_API are exported from the shared library. On Windows the same macro
 * carries __declspec(dllexport/dllimport).
 *
 *   - Building the shared library : the build defines EHEM_BUILDING_SHARED.
 *   - Consuming the shared library on Windows: define EHEM_USING_SHARED.
 *   - Static library / internal TUs: EHEM_API expands to nothing.
 */
#if defined(_WIN32) || defined(__CYGWIN__)
#  if defined(EHEM_BUILDING_SHARED)
#    define EHEM_API __declspec(dllexport)
#  elif defined(EHEM_USING_SHARED)
#    define EHEM_API __declspec(dllimport)
#  else
#    define EHEM_API
#  endif
#else
#  if defined(EHEM_BUILDING_SHARED) && (defined(__GNUC__) || defined(__clang__))
#    define EHEM_API __attribute__((visibility("default")))
#  else
#    define EHEM_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Runtime library version, e.g. "2.0.0" (semantic versioning). The returned
 * pointer is a static string owned by the library; the caller must not
 * free it.
 *
 * THE 2.x ABI PROMISE (REQ-API-012; shared library SONAME
 * libencedo-hem.so.2): within the 2.x line,
 *   - exported symbols are never removed and never change signature
 *     (additions are minor versions; the export gate enforces the 2.0
 *     baseline);
 *   - ehem_options keeps abi_size as its first field, stamped by
 *     ehem_options_init(), and grows append-only under the abi_size
 *     discipline below (zero always means "default" for every scalar), so
 *     binaries built against an older minor keep working in both
 *     directions; every other caller-allocated input struct that carries
 *     abi_size and an *_init() function (ehem_init_params in
 *     <ehem/auth.h>, ehem_hpke_params in <ehem/crypto.h>,
 *     ehem_attest_params in <ehem/system.h>) follows the same rule;
 *   - ehem_rc values are append-only, never renumbered;
 *   - a library-allocated output struct (one a call hands back through a
 *     **out parameter and that its own ehem_*_free() releases, and the
 *     context-owned ehem_error) may grow in minors — callers never size
 *     it; the element struct of an array it points to (ehem_key_entry) is
 *     indexed by the caller, so it keeps its size, and so does
 *     ehem_logger_key_info, which ehem_logger_key() hands back but
 *     ehem_logger_key_verify() also takes as a struct the caller filled
 *     (its layout too);
 *   - ehem_build_info, a caller-allocated output struct, keeps its size
 *     for the whole 2.x line — a new fact takes a reserved slot;
 *   - every other caller-allocated public struct without abi_size, input
 *     (for example ehem_key_create_params, ehem_key_import_params) or
 *     output (ehem_key_type_info, which ehem_key_type_parse() fills
 *     whole), and every public macro that sizes a member of a public
 *     struct, keeps its size and layout for the whole 2.x line.
 * Anything breaking these rules is a MAJOR version. The 2.x line targets
 * HEM firmware 1.3.x only; devices on firmware 1.2.2 stay on encedo-hem
 * 1.2.1 or older. The changes since 1.2.1: docs/API-GUIDE.md, "Migrating
 * from 1.x".
 * implements: REQ-API-012
 */
EHEM_API const char *ehem_version(void);

/* ==========================================================================
 * Error / return codes
 * implements: REQ-API-003
 *
 * Every fallible public function returns an ehem_rc. EHEM_OK is 0; a caller
 * may test `if (rc != EHEM_OK)`. The full set ships now even though several
 * values only become producible in later milestones (auth, scope, confirm) —
 * the ABI surface is fixed early so the PKCS#11 backend can build its error
 * table against a stable enum. Do not renumber or reorder: append only.
 * ========================================================================== */
typedef enum ehem_rc {
    EHEM_OK = 0,               /* success */
    EHEM_ERR_NETWORK,          /* connection established but the exchange failed */
    EHEM_ERR_UNREACHABLE,      /* could not connect (refused, DNS, connect timeout) */
    EHEM_ERR_AUTH_EXPIRED,     /* bearer token / credential expired */
    EHEM_ERR_AUTH_FAILED,      /* authentication rejected (bad passphrase, ...) */
    EHEM_ERR_SCOPE_DENIED,     /* authenticated but not authorized for the scope */
    EHEM_ERR_USER_REJECTED,    /* mobile-app confirmation rejected by the user */
    EHEM_ERR_CONFIRM_TIMEOUT,  /* mobile-app confirmation not answered in time */
    EHEM_ERR_NOT_FOUND,        /* addressed object (e.g. key) does not exist */
    EHEM_ERR_DEVICE,           /* device reported an error not covered above */
    EHEM_ERR_PROTOCOL,         /* malformed/unparseable response or missing field */
    EHEM_ERR_ARG,              /* invalid argument from the caller */
    EHEM_ERR_NOMEM,            /* out of memory */
    EHEM_ERR_UNSUPPORTED,      /* operation/parameter not supported by this build,
                                * or (2.0) a device firmware this SDK does not
                                * support (ehem_system_check_firmware) */
    EHEM_ERR_BACKEND_MISMATCH, /* the crypto library loaded at run time is not the
                                * one this SDK was built against (1.2, REQ-API-010)
                                * — ehem_global_init() refused it; no SDK call can
                                * proceed until the right library is installed */
    EHEM_ERR_STATE,            /* (2.0) the device state forbids the operation now
                                * — HTTP 409 / 503: not initialised, already
                                * initialised, busy (software install or the
                                * post-init disk format), self-test failure (FLS),
                                * object already exists, read-only record,
                                * repository not ready or full, ML-DSA lock,
                                * remote soft brick (REQ-API-013) */
    EHEM_ERR_VERIFY_FAILED     /* (2.0) a verification ran and its result is "not
                                * valid" — verified:false, an OTP mismatch, a
                                * logger proof mismatch (the verify bindings) */
} ehem_rc;

/*
 * Map any ehem_rc to a stable, static, human-readable identifier string
 * (e.g. "EHEM_ERR_NETWORK"). The returned pointer is owned by the library and
 * must not be freed; it is never NULL, even for an out-of-range value.
 */
EHEM_API const char *ehem_rc_str(ehem_rc rc);

/* ==========================================================================
 * Transport override (forward declaration)
 *
 * The transport vtable type is defined by the transport header (added with the
 * vtable itself). Options below reserve a typed slot for a caller-supplied
 * transport now so the ABI is fixed; until a caller has a concrete transport,
 * leave ehem_options.transport NULL to use the built-in default.
 * implements: REQ-NET-001 (options carry the override slot)
 * ========================================================================== */
typedef struct ehem_transport ehem_transport;

/* ==========================================================================
 * Context options
 * implements: REQ-API-001, REQ-NET-003, REQ-NET-004
 *
 * Size/version discipline (ARCHITECTURE.md §4): `abi_size` is the first field
 * and MUST be stamped by ehem_options_init(). The library reads only the
 * fields the caller's abi_size covers, so the struct can grow (append-only)
 * without breaking either direction of the ABI. Zero is always a valid
 * "use the default" for every scalar field.
 * ========================================================================== */

/* TLS trust modes (REQ-NET-003) — exactly three. */
typedef enum ehem_tls_mode {
    EHEM_TLS_SYSTEM = 0,   /* default: verify against the system trust store */
    EHEM_TLS_CA_FILE,      /* verify against a caller-supplied CA/pinned cert */
    EHEM_TLS_INSECURE      /* explicit opt-in: skip verification (lab use only) */
} ehem_tls_mode;

/* Documented defaults applied by ehem_options_init() / a NULL options arg. */
#define EHEM_DEFAULT_CONNECT_TIMEOUT_MS 10000L   /* 10 s to establish a connection */
#define EHEM_DEFAULT_TOTAL_TIMEOUT_MS   30000L   /* 30 s for the whole request */
#define EHEM_DEFAULT_CONFIRM_TIMEOUT_MS 60000L   /* 60 s for a mobile confirmation */

/* Default cloud endpoint for the check-in handshake (see ehem_system_checkin
 * in <ehem/system.h> and the automatic recovery notes below). */
#define EHEM_DEFAULT_CHECKIN_URL "https://api.encedo.com/checkin"

typedef struct ehem_options {
    size_t         abi_size;            /* set by ehem_options_init(); do not touch */
    long           connect_timeout_ms;  /* connect timeout; <=0 → default */
    long           total_timeout_ms;    /* whole-request timeout; <=0 → default */
    ehem_tls_mode  tls_mode;            /* default EHEM_TLS_SYSTEM */
    const char    *ca_file;             /* CA bundle / pinned cert path for CA_FILE mode */
    const ehem_transport *transport;    /* transport override; NULL → built-in default */

    /*
     * Automatic certificate recovery. When a device request fails TLS
     * verification because the device certificate has EXPIRED (the one
     * classifiable, check-in-recoverable failure), the SDK runs the check-in
     * handshake to refresh the certificate and retries the request once on a
     * fresh connection. Enabled by default; set no_auto_checkin to a nonzero
     * value to opt out (zero keeps the default, per the abi_size discipline).
     * A performed refresh is reported by ehem_cert_refreshed(). A failed
     * check-in returns the original TLS error; one the device refuses with
     * 409 (busy with a software install or the post-init disk format)
     * returns EHEM_ERR_STATE, http_status 409 (tls_expired stays 1). When
     * the check-in completes but the retry still meets the expired
     * certificate — firmware 1.3.x serves a renewed certificate only after
     * a reboot — the original TLS error returns (tls_expired 1) with a
     * detail naming what the check-in delivered: "the device accepted the
     * renewed certificate; reboot required to apply (ehem_system_reboot)",
     * "the device refused the delivered certificate" or "the cloud
     * delivered no certificate". The SDK never reboots the device itself.
     */
    int            no_auto_checkin;     /* 0 = automatic recovery on (default) */
    const char    *checkin_url;         /* cloud check-in endpoint override;
                                         * NULL → EHEM_DEFAULT_CHECKIN_URL */

    /*
     * Credential retention (REQ-AUTH-002). By default ehem_login() keeps a
     * zeroized copy of the passphrase inside the context so the session engine
     * can silently re-acquire bearer tokens for the context's lifetime (silent
     * refresh). Set no_credential_retention to a nonzero value to keep only the
     * tokens already acquired: the passphrase is scrubbed as soon as it has
     * been used, and a later cache miss/expiry then fails with
     * EHEM_ERR_AUTH_EXPIRED until the caller calls ehem_login() again (zero
     * keeps the default retaining behavior, per the abi_size discipline).
     */
    int            no_credential_retention; /* 0 = retain passphrase (default) */

    /*
     * Client-side request pacing (REQ-NET-006). Minimum delay, in milliseconds,
     * the SDK waits before dispatching each HTTP request — a throttle for
     * rate-sensitive or resource-constrained devices that misbehave when
     * requests arrive back-to-back. 0 (the default, per the abi_size discipline)
     * disables pacing; the SDK never delays on its own. Applied per request,
     * including retries. This is a timing knob like the timeouts above, not a
     * retry policy (retries remain the caller's job, §7).
     */
    long           request_pace_ms;     /* 0 = no pacing (default) */

    /*
     * Proactive check-in at session start (REQ-AUTH-005). When nonzero, the
     * session engine runs one best-effort check-in handshake (see
     * <ehem/system.h>) immediately before the FIRST bearer-token acquisition
     * on this context, and never again for the context's lifetime. The
     * check-in resynchronizes the device clock and refreshes an expired TLS
     * certificate as firmware side effects — one unauthenticated round-trip
     * that heals both known device pathologies at a predictable moment
     * (intended for session-oriented consumers such as a PKCS#11 module).
     * A failed check-in never fails the login: the token acquisition
     * proceeds regardless (the drift recovery below remains the backstop).
     * Independent of no_auto_checkin, which governs only the automatic
     * RECOVERY check-ins (expired-cert, RTC-unset, clock-drift); this option
     * is an explicit request. 0 (the default) disables it.
     */
    int            checkin_on_login;    /* 0 = no proactive check-in (default) */

    /*
     * Mobile confirmation timeout (REQ-AUTH-010). How long, in milliseconds,
     * a mobile-mode token acquisition (see ehem_login_mobile in
     * <ehem/auth.h>) blocks waiting for the user to answer the push on their
     * phone before failing with EHEM_ERR_CONFIRM_TIMEOUT. Applies per
     * acquisition, not per API call: one push for one scope value, or for a
     * whole scope set (ehem_auth_prefetch, or an operation that needs two
     * scopes in one token). 0 (the default, per the abi_size discipline)
     * selects the built-in 60 000 ms.
     */
    long           confirm_timeout_ms;  /* 0 = default 60 s */

    /*
     * Mobile push notice (REQ-AUTH-010, append-only). When confirm_notice
     * is non-NULL the confirm engine calls it once per DELIVERED push —
     * right after the notification broker accepted the confirmation
     * request, before the wait begins — with the scope being confirmed
     * (the space-separated set string when a scope set is acquired), the
     * effective wait bound in milliseconds, and confirm_notice_arg
     * verbatim. One call per delivered push, i.e. per acquisition: a
     * command that acquires several scopes one by one triggers one notice
     * per push, a prefetched set one notice for all of its values. UI hook
     * only: called synchronously on
     * the requesting thread; it must not call back into the SDK. NULL
     * (the default) disables it.
     */
    void (*confirm_notice)(const char *scope, long timeout_ms, void *arg);
    void  *confirm_notice_arg;
} ehem_options;

/*
 * Initialize `opts` to library defaults and stamp abi_size. Call this before
 * overriding individual fields; it is the only supported way to prepare an
 * ehem_options for ehem_ctx_create(). No-op if `opts` is NULL.
 */
EHEM_API void ehem_options_init(ehem_options *opts);

/* ==========================================================================
 * Context lifecycle
 * implements: REQ-API-001, REQ-API-002
 *
 * ehem_ctx is opaque. One context == one HEM instance; there is no global
 * mutable state beyond the ehem_global_init/cleanup pair below. In 2.x a
 * context is used by one thread at a time (callers serialize).
 * ========================================================================== */
typedef struct ehem_ctx ehem_ctx;

/*
 * Create a context for the HEM at `url` (must be an http:// or https:// URL).
 * `opts` may be NULL for all defaults; otherwise it must have been prepared
 * with ehem_options_init(). On success writes *out and returns EHEM_OK. On
 * invalid arguments returns EHEM_ERR_ARG (and sets *out to NULL when out is
 * non-NULL); on allocation failure returns EHEM_ERR_NOMEM.
 */
EHEM_API ehem_rc ehem_ctx_create(const char *url,
                                 const ehem_options *opts,
                                 ehem_ctx **out);

/*
 * Destroy a context and release everything it owns, zeroizing credential
 * material. Passing NULL is a safe no-op.
 */
EHEM_API void ehem_ctx_destroy(ehem_ctx *ctx);

/* ==========================================================================
 * Last-error detail
 * implements: REQ-API-004
 * ========================================================================== */
typedef struct ehem_error {
    long        http_status;     /* HTTP status of the last call, or 0 if none */
    const char *device_payload;  /* device error body (NUL-terminated), or NULL */
    const char *message;         /* human-readable message; never NULL */
    /*
     * 1 when the last call failed TLS verification because the DEVICE
     * CERTIFICATE HAS EXPIRED — the one classifiable, check-in-recoverable
     * failure (REQ-NET-005); 0 for every other outcome. Set whether or not
     * the automatic recovery ran (it stays 1 when the recovery itself failed
     * or the device kept serving the old certificate). Lets a caller pick the
     * right remediation (hem-tool `recovery`). Appended in 1.1 — the struct
     * is context-owned, so the addition is ABI-safe (library-owned outputs
     * may grow, REQ-API-012).
     */
    int         tls_expired;
} ehem_error;

/*
 * Return detail about the most recent call on `ctx`. The returned struct and
 * its strings are owned by the context and remain valid only until the next
 * API call on the same context — copy anything that must outlive that. After a
 * successful call the detail is reset (http_status 0, device_payload NULL,
 * message ""). Returns NULL only if `ctx` is NULL.
 */
EHEM_API const ehem_error *ehem_last_error(const ehem_ctx *ctx);

/*
 * True once an automatic certificate recovery (expired device cert →
 * check-in → retry; see ehem_options.no_auto_checkin) has taken effect on
 * this context — i.e. the check-in completed AND the retried request then
 * verified against the device. Sticky for the context's lifetime, so a
 * consumer can inform the user after its operations completed. False for a
 * NULL ctx.
 */
EHEM_API int ehem_cert_refreshed(const ehem_ctx *ctx);

/* ==========================================================================
 * Process-global init / cleanup
 * implements: REQ-API-002
 *
 * The library keeps no mutable global state except this pair, which wraps the
 * backends' process-global initialization (libcurl's curl_global_init and
 * wolfCrypt_Init — the latter is mandatory on Windows, where wolfSSL's global
 * RNG mutex has no static initializer). Both are idempotent: calling init or
 * cleanup more than once is safe, and init may be called again after cleanup.
 * Calling ehem_global_init() once at program start is recommended for
 * deterministic setup but is not required — a context initializes what it
 * needs, and the login flow self-initializes. Not thread-safe against
 * concurrent context creation (2.x single-thread-per-context model); call at
 * startup.
 *
 * Two internal exceptions hold no per-connection state (REQ-API-002): the
 * vendored cJSON's write-only parse-error record, which two contexts parsing
 * on two threads at once may both write (harmless - the SDK never reads it -
 * but a thread sanitizer may report it), and test-only hooks whose defaults
 * the library itself never changes.
 *
 * Init also checks the crypto library loaded at run time against the one this
 * SDK was built with (1.2, REQ-API-010): a different one is refused with
 * EHEM_ERR_BACKEND_MISMATCH before anything else touches it, and the implicit
 * init paths return that same code. The refusal leaves the process-global
 * state untouched — cleanup is then a no-op and a later init re-checks.
 * ========================================================================== */
EHEM_API ehem_rc ehem_global_init(void);
EHEM_API void ehem_global_cleanup(void);

/* ==========================================================================
 * Build information (1.2)
 * implements: REQ-API-011
 *
 * Which libraries this SDK runs on: the crypto and transport backends, the
 * version of each it was compiled against, the version the process actually
 * loaded (the library's own run-time report) and how the build links it.
 * Meant for diagnostics — hem-tool --version, a consumer's log, the message
 * that explains an EHEM_ERR_BACKEND_MISMATCH refusal.
 *
 * Every string is static, owned by the library (never free it) and never
 * NULL. The struct itself is the CALLER's (a local is fine) and keeps its size
 * for the whole 2.x line: a future fact takes one of the `reserved` slots,
 * which read NULL until then.
 * ========================================================================== */
typedef struct ehem_build_info {
    const char *crypto_backend;              /* "wolfSSL" or "OpenSSL" */
    const char *crypto_version_compiled;     /* from its headers, e.g. "5.7.2" */
    const char *crypto_version_loaded;       /* reported by the loaded library */
    const char *crypto_link;                 /* "dynamic" or "static" */
    const char *transport_backend;           /* "libcurl" */
    const char *transport_version_compiled;
    const char *transport_version_loaded;
    const char *transport_link;              /* "dynamic" or "static" */
    const char *reserved[8];                 /* future facts; NULL today */
} ehem_build_info;

/*
 * Fill *out. Cannot fail and needs no ehem_global_init(): the values are the
 * same before init, after it and after a refused one (REQ-API-010) — when they
 * matter most. A NULL `out` is a no-op. Call it from one thread at a time,
 * like ehem_global_init() (libcurl's version query fills static data of its
 * own).
 */
EHEM_API void ehem_build_info_get(ehem_build_info *out);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_H */
