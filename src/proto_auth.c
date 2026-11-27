/*
 * proto_auth.c — the session engine: passphrase login, the eJWT challenge
 * exchange, and a bearer-token cache keyed by scope SET with silent refresh.
 *
 * implements: REQ-AUTH-001, REQ-AUTH-002, REQ-AUTH-004, REQ-AUTH-005,
 *             REQ-AUTH-010, REQ-AUTH-011, REQ-AUTH-012, REQ-AUTH-013,
 *             REQ-AUTH-014, REQ-OPS-010 (the any-token posture)
 *
 * Mirrors the reference python client's Auth (encedo-hem-python-api auth.py):
 * ehem_login() records the credential (lazily, no network); the first
 * authenticated call funnels through ehem_auth_ensure_token(), which returns a
 * cached token or runs GET /api/auth/token → derive → POST /api/auth/token.
 * All secret intermediates (KDF output, private scalar, shared secret, the
 * signed eJWT) are zeroized after use, and the retained passphrase is scrubbed
 * on logout / destroy (and after first use when retention is disabled).
 */
#include "ehem/auth.h"
#include "proto_auth.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bip39.h"           /* REQ-AUTH-012 master mnemonic (M10) */
#include "crypto_shim.h"
#include "ejwt.h"
#include "json.h"
#include "proto_common.h"
#include "transport.h"

/* Login parameters pinned by REQ-AUTH-001 / REQ-AUTH-002. */
#define AUTH_PBKDF2_ITERS   600000        /* PBKDF2-HMAC-SHA256 rounds        */
#define AUTH_TOKEN_LIFETIME 3600          /* seconds; token lifetime we ask   */
#define AUTH_TOKEN_SKEW     60            /* treat as expired this early      */
#define AUTH_TOKEN_PATH     "/api/auth/token"
/* The fallback lifetime of a SEEDED bearer (not from the passphrase exchange)
 * whose exp cannot be read: the firmware's default token lifetime of 5 min
 * (AUTH_TOKEN_DEFAULT_LIFETIME, main.h:147; OAS 231, 1455-1458) — never the
 * 3600 s a login requests (REQ-AUTH-002 rev 2, user decision D10). */
#define AUTH_SEEDED_LIFETIME 300

/* -------------------------------------------------------------------------- */
/* Session state                                                              */
/* -------------------------------------------------------------------------- */

/* One cached bearer token, keyed by the scope SET it was requested for
 * (REQ-AUTH-014): 1..8 values joined by single spaces, in the order they were
 * requested. The entry serves every lookup whose values are all members. */
struct token_entry {
    char               *scope;   /* owned: the set as requested */
    char               *token;   /* owned, NUL-terminated */
    int64_t             exp;     /* cache expiry (unix), skew already applied */
    struct token_entry *next;    /* newest first */
};

struct ehem_auth {
    char   *passphrase;       /* retained copy (NUL-terminated), or NULL */
    size_t  passphrase_len;   /* length excluding the NUL */
    bool    retain;           /* false → scrub passphrase after first use */
    char   *username;         /* last challenge `lbl`, or NULL (debug only) */
    bool    mobile;           /* REQ-AUTH-010: acquire via push-confirm */
    bool    session;          /* ehem_login / _mobile since create / logout
                               * (the any-token rule 2, REQ-OPS-010) */
    unsigned long acquisitions;   /* bearers the engine acquired (test seam) */
    struct token_entry *cache;
};

/* -------------------------------------------------------------------------- */
/* Clock seam (test-overridable)                                              */
/* -------------------------------------------------------------------------- */

static int64_t (*g_now_fn)(void) = NULL;

static int64_t auth_now(void)
{
    return (g_now_fn != NULL) ? g_now_fn() : (int64_t)time(NULL);
}

void ehem_auth_test_set_clock(int64_t (*fn)(void))
{
    g_now_fn = fn;
}

/* PBKDF2 iteration count, test-overridable. 0 → the pinned production value. */
static uint32_t g_kdf_iters = 0;

static uint32_t auth_kdf_iters(void)
{
    return (g_kdf_iters != 0) ? g_kdf_iters : (uint32_t)AUTH_PBKDF2_ITERS;
}

void ehem_auth_test_set_kdf_iters(uint32_t iters)
{
    g_kdf_iters = iters;
}

/* -------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* -------------------------------------------------------------------------- */

static char *auth_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

/* Scrub + free the retained passphrase (idempotent). */
static void scrub_passphrase(struct ehem_auth *a)
{
    if (a->passphrase != NULL) {
        ehem_zeroize(a->passphrase, a->passphrase_len);
        free(a->passphrase);
        a->passphrase = NULL;
    }
    a->passphrase_len = 0;
}

/* -------------------------------------------------------------------------- */
/* Token cache (keyed by scope set, REQ-AUTH-014)                             */
/* -------------------------------------------------------------------------- */

/* True iff the value `v` (`vlen` bytes, no space) is a member of `set` (values
 * joined by single spaces) — an exact, case-sensitive comparison. */
static bool set_has(const char *set, const char *v, size_t vlen)
{
    const char *p = set;
    for (;;) {
        const char *sp = strchr(p, ' ');
        size_t len = (sp != NULL) ? (size_t)(sp - p) : strlen(p);
        if (len == vlen && memcmp(p, v, vlen) == 0) {
            return true;
        }
        if (sp == NULL) {
            return false;
        }
        p = sp + 1;
    }
}

/* True iff every value of `lookup` is a member of `set`, in any order (a
 * superset match — lead decision L5). */
static bool set_covers(const char *set, const char *lookup)
{
    const char *p = lookup;
    for (;;) {
        const char *sp = strchr(p, ' ');
        size_t len = (sp != NULL) ? (size_t)(sp - p) : strlen(p);
        if (!set_has(set, p, len)) {
            return false;
        }
        if (sp == NULL) {
            return true;
        }
        p = sp + 1;
    }
}

/* The same members in any order (a valid set holds no value twice, so the
 * mutual cover is equality). */
static bool set_equal(const char *a, const char *b)
{
    return set_covers(a, b) && set_covers(b, a);
}

/* Scrub and free one entry (a bearer token is sensitive material). */
static void entry_free(struct token_entry *e)
{
    free(e->scope);
    if (e->token != NULL) {
        ehem_zeroize(e->token, strlen(e->token));
        free(e->token);
    }
    free(e);
}

/*
 * The newest unexpired entry whose set contains every value of `lookup` (one
 * value or a set, any order), or NULL — so one bearer serves every member of
 * the set it was acquired for, and a value may belong to several entries.
 * implements: REQ-AUTH-002 (the set-keyed lookup), REQ-AUTH-014
 */
static struct token_entry *cache_find(struct ehem_auth *a, const char *lookup,
                                      int64_t now)
{
    struct token_entry *e;
    for (e = a->cache; e != NULL; e = e->next) {
        if (e->exp > now && set_covers(e->scope, lookup)) {
            return e;
        }
    }
    return NULL;
}

/* The entry acquired for exactly the set `set` (any order), expired or not. */
static struct token_entry *cache_find_set(struct ehem_auth *a, const char *set)
{
    struct token_entry *e;
    for (e = a->cache; e != NULL; e = e->next) {
        if (set_equal(e->scope, set)) {
            return e;
        }
    }
    return NULL;
}

static void cache_clear(struct ehem_auth *a)
{
    struct token_entry *e = a->cache;
    while (e != NULL) {
        struct token_entry *next = e->next;
        entry_free(e);
        e = next;
    }
    a->cache = NULL;
}

/*
 * Cache `token` as the NEWEST entry for the set `set` (head of the list): an
 * entry for the same set in any order is replaced, and entries already
 * expired at `now` are scrubbed — they can serve nothing. Returns the stored
 * entry, or NULL on allocation failure (the cache is left unchanged then).
 */
static struct token_entry *cache_put(struct ehem_auth *a, const char *set,
                                     const char *token, int64_t exp,
                                     int64_t now)
{
    struct token_entry *e, **pp;

    e = calloc(1, sizeof *e);
    if (e == NULL) {
        return NULL;
    }
    e->scope = auth_strdup(set);
    e->token = auth_strdup(token);
    if (e->scope == NULL || e->token == NULL) {
        entry_free(e);
        return NULL;
    }
    e->exp = exp;

    pp = &a->cache;
    while (*pp != NULL) {
        struct token_entry *cur = *pp;
        if (cur->exp <= now || set_equal(cur->scope, set)) {
            *pp = cur->next;
            entry_free(cur);
        } else {
            pp = &cur->next;
        }
    }
    e->next  = a->cache;
    a->cache = e;
    return e;
}

/* -------------------------------------------------------------------------- */
/* Scope grammar (REQ-AUTH-013)                                               */
/* -------------------------------------------------------------------------- */

/* The fourteen fixed scope values, exact and case-sensitive (firmware
 * scope_fixed, api.c:78-82; OAS 9199-9207). x509 scopes are not among them:
 * their routes are disabled and the device refuses them (OAS 410). */
static const char *const scope_fixed[] = {
    "auth:ext:pair", "system:config", "system:upgrade", "system:shutdown",
    "logger:get", "logger:del",
    "keymgmt:list", "keymgmt:search", "keymgmt:get", "keymgmt:del",
    "keymgmt:gen", "keymgmt:upd", "keymgmt:imp", "keymgmt:derive"
};

#define SCOPE_USE_PREFIX     "keymgmt:use:"   /* + exactly 32 hex digits */
#define SCOPE_STORAGE_PREFIX "storage:disk"   /* + 0 | 1, then [:ro | :rw] */
#define SCOPE_STORAGE_FAMILY "storage:"       /* at most one per list */

/*
 * One scope value: mirrors the release build of the firmware's isvalid_scope
 * (api.c:86-130) — length 1..44, a fixed name, keymgmt:use:<kid> with a kid
 * of exactly 32 hex digits of either case (isvalid_kid, misc.c:1144-1151; the
 * key need not exist, OAS 286), or storage:disk0 / storage:disk1 with an
 * optional :ro / :rw. Disk 2 passes only a DEBUG firmware build (api.c:
 * 114-120, OAS 287) and is refused here (user decision D8).
 * implements: REQ-AUTH-013 (the value grammar)
 */
bool ehem_scope_value_is_valid(const char *v)
{
    size_t i, len;
    const char *p;

    if (v == NULL) {
        return false;
    }
    len = strlen(v);
    if (len == 0 || len > EHEM_SCOPE_VALUE_MAX) {
        return false;
    }
    for (i = 0; i < sizeof scope_fixed / sizeof scope_fixed[0]; i++) {
        if (strcmp(v, scope_fixed[i]) == 0) {
            return true;
        }
    }
    if (strncmp(v, SCOPE_USE_PREFIX, sizeof SCOPE_USE_PREFIX - 1) == 0) {
        return ehem_proto_is_kid_hex(v + (sizeof SCOPE_USE_PREFIX - 1));
    }
    if (strncmp(v, SCOPE_STORAGE_PREFIX, sizeof SCOPE_STORAGE_PREFIX - 1) == 0) {
        p = v + (sizeof SCOPE_STORAGE_PREFIX - 1);
        if (*p != '0' && *p != '1') {
            return false;
        }
        p++;
        return *p == '\0' || strcmp(p, ":ro") == 0 || strcmp(p, ":rw") == 0;
    }
    return false;
}

/* Why a scope list fails the grammar (SCOPE_OK: it does not). */
enum scope_fault {
    SCOPE_OK = 0,
    SCOPE_BAD_VALUE,     /* NULL, "" or a value outside the value grammar */
    SCOPE_SPACING,       /* an empty value: leading, trailing, double space */
    SCOPE_TOO_MANY,      /* more than EHEM_SCOPE_LIST_MAX values */
    SCOPE_DUPLICATE,     /* a value twice */
    SCOPE_TWO_STORAGE    /* more than one storage:* value */
};

/*
 * A scope list: 1..8 values joined by exactly one ASCII space — the form
 * ext/request seals (OAS 1342, 9983-9985) — each a valid value, none twice,
 * at most one storage:* value (scope_parse, api_auth.c:223-274; AuthScope,
 * OAS 9209-9226). The longest valid list is 8 x 44 + 7 = 359 bytes. On a
 * fault naming one value, *bad / *bad_len point at it inside `s`.
 */
static enum scope_fault scope_list_diagnose(const char *s, const char **bad,
                                            size_t *bad_len)
{
    char vals[EHEM_SCOPE_LIST_MAX][EHEM_SCOPE_VALUE_MAX + 1];
    size_t n = 0, i, len;
    int storage = 0;
    const char *p, *sp;

    *bad = s;
    *bad_len = 0;
    if (s == NULL || s[0] == '\0') {
        return SCOPE_BAD_VALUE;
    }
    p = s;
    for (;;) {
        sp = strchr(p, ' ');
        len = (sp != NULL) ? (size_t)(sp - p) : strlen(p);
        *bad = p;
        *bad_len = len;
        if (len == 0) {
            return SCOPE_SPACING;
        }
        if (n == EHEM_SCOPE_LIST_MAX) {
            return SCOPE_TOO_MANY;
        }
        if (len > EHEM_SCOPE_VALUE_MAX) {
            return SCOPE_BAD_VALUE;
        }
        memcpy(vals[n], p, len);
        vals[n][len] = '\0';
        if (!ehem_scope_value_is_valid(vals[n])) {
            return SCOPE_BAD_VALUE;
        }
        for (i = 0; i < n; i++) {
            if (strcmp(vals[i], vals[n]) == 0) {
                return SCOPE_DUPLICATE;
            }
        }
        if (strncmp(vals[n], SCOPE_STORAGE_FAMILY,
                    sizeof SCOPE_STORAGE_FAMILY - 1) == 0 && storage++ > 0) {
            return SCOPE_TWO_STORAGE;   /* one disk per token */
        }
        n++;
        if (sp == NULL) {
            return SCOPE_OK;
        }
        p = sp + 1;
    }
}

/* implements: REQ-AUTH-013 (the list grammar) */
bool ehem_scope_list_is_valid(const char *s)
{
    const char *bad;
    size_t bad_len;
    return scope_list_diagnose(s, &bad, &bad_len) == SCOPE_OK;
}

/* The value rule every refusal of a value explains (REQ-AUTH-013). */
#define SCOPE_VALUE_RULE "a fixed name such as keymgmt:list, " \
                         "keymgmt:use:<32 hex> or storage:disk<0|1>[:ro|:rw] " \
                         "(at most 44 chars)"

/*
 * The check before any I/O: on the login the device detects a refused scope
 * only after the challenge's jti is consumed (OAS 812-817), and every non-200
 * login counts toward the device-wide login failure delay (OAS 734-739);
 * ext/request (not delayed, no challenge, OAS 1309) would still answer 400
 * after the confirm paths opened a broker session — so a scope the firmware
 * rules reject never leaves the SDK. Every entry point takes one value or a
 * set (the list grammar); the wire form of a set — a JSON array — is
 * REQ-AUTH-014's. The detail quotes the scope as given (its first 48
 * characters) and, for a list, names the offending value — the invalid
 * member, the repeated value, the ninth value or the second storage:* value
 * — or, for a spacing fault (an empty value), the spacing rule.
 * implements: REQ-AUTH-013 (EHEM_ERR_ARG before any network I/O)
 */
ehem_rc ehem_scope_check(ehem_ctx *ctx, const char *what, const char *scope)
{
    const char *bad;
    size_t bad_len, len;
    int cut;
    enum scope_fault f = scope_list_diagnose(scope, &bad, &bad_len);
    const char *shown = (scope != NULL) ? scope : "(null)";
    const char *more;

    if (f == SCOPE_OK) {
        return EHEM_OK;
    }
    len = (scope != NULL) ? strlen(scope) : 0;
    more = (len > 48) ? "..." : "";
    cut = (int)(bad_len > EHEM_SCOPE_VALUE_MAX ? EHEM_SCOPE_VALUE_MAX : bad_len);

    switch (f) {
    case SCOPE_SPACING:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: invalid scope '%.48s%s' - values are "
                             "separated by exactly one space (no leading, "
                             "trailing or double space)", what, shown, more);
    case SCOPE_TOO_MANY:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: invalid scope '%.48s%s' - value '%.*s%s' "
                             "is a ninth value (at most 8)", what, shown,
                             more, cut, bad,
                             bad_len > EHEM_SCOPE_VALUE_MAX ? "..." : "");
    case SCOPE_DUPLICATE:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: invalid scope '%.48s%s' - value '%.*s' "
                             "appears twice", what, shown, more, cut, bad);
    case SCOPE_TWO_STORAGE:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: invalid scope '%.48s%s' - value '%.*s' is "
                             "a second storage:* value (one disk per token)",
                             what, shown, more, cut, bad);
    default:
        break;
    }
    if (scope != NULL && strchr(scope, ' ') != NULL) {
        /* One value of a list: name it. */
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: invalid scope '%.48s%s' - value '%.*s%s' is "
                             "not " SCOPE_VALUE_RULE, what, shown, more, cut,
                             bad, bad_len > EHEM_SCOPE_VALUE_MAX ? "..." : "");
    }
    return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                         "%s: invalid scope '%.48s%s' - expected 1..8 values "
                         "separated by single spaces, each " SCOPE_VALUE_RULE,
                         what, shown, more);
}

/* -------------------------------------------------------------------------- */
/* JWT payload claims                                                         */
/* -------------------------------------------------------------------------- */

/*
 * Decode the payload segment into a buffer sized from the segment (1.3.1
 * bearers reach ~1.3 KB, OAS 240-243, and an authreq grows with up to 8
 * sealed entries, OAS 9892-9940 — the 1.x fixed 1024-byte buffer gave up on
 * both). The decoded bytes are scrubbed before release.
 */
bool ehem_jwt_payload_int64(const char *jwt, const char *claim,
                            size_t max_seg, int64_t *out)
{
    const char *d1, *d2;
    uint8_t *raw;
    size_t seg_len, cap, n;
    ehem_json *payload;
    bool ok = false;

    if (jwt == NULL || claim == NULL || out == NULL) {
        return false;
    }
    d1 = strchr(jwt, '.');
    if (d1 == NULL) {
        return false;
    }
    d2 = strchr(d1 + 1, '.');
    if (d2 == NULL) {
        return false;
    }
    seg_len = (size_t)(d2 - (d1 + 1));
    if (seg_len == 0 || (max_seg != 0 && seg_len > max_seg)) {
        return false;
    }
    cap = (seg_len / 4) * 3 + 3;   /* >= the decoded size of seg_len chars */
    raw = malloc(cap);
    if (raw == NULL) {
        return false;
    }
    n = ehem_b64url_decode(d1 + 1, seg_len, raw, cap);
    if (n != (size_t)-1) {
        payload = ehem_json_parse((const char *)raw, n);
        if (payload != NULL) {
            ok = ehem_json_get_int64(payload, claim, out);
            ehem_json_free(payload);
        }
    }
    ehem_zeroize(raw, cap);
    free(raw);
    return ok;
}

/* Read the `exp` claim (seconds) from a bearer JWT's payload segment, of any
 * length up to the device's 2048-character bearer cap (OAS 209). Best effort:
 * a missing/malformed value returns false and the caller applies its fallback
 * lifetime (matches the python client's _decode_bearer_exp).
 * implements: REQ-AUTH-002 (the payload decode sized from the segment) */
static bool decode_bearer_exp(const char *token, int64_t *out)
{
    return ehem_jwt_payload_int64(token, "exp", EHEM_BEARER_MAX, out);
}

/*
 * Seed the cache with an externally-acquired bearer (the ExtAuth confirm
 * engine, REQ-AUTH-009; the ehem_device_init bearer, REQ-AUTH-011): the
 * mobile flow mints its bearer via /api/auth/ext/token rather than the
 * passphrase exchange, but the cache — and therefore every authenticated
 * binding — treats it identically. Creates the auth state if the context has
 * none (mobile mode holds no passphrase). Entry expiry honors the bearer's own
 * exp claim minus skew; an unreadable exp falls back to the firmware default
 * of 300 s (an ext/token bearer lives as long as the authreply's exp — 5 min
 * when absent, OAS 1455-1458), so an unreadable mobile bearer is never served
 * past its likely expiry. The entry is keyed by `scope` — the REQUESTED value
 * or set (the device does not compare the approved scope with the request,
 * OAS 1452-1454), so one confirmation of a set serves every member.
 * implements: REQ-AUTH-002 (the 300 s seeded fallback), REQ-AUTH-014 (the
 *             bearer seeded under the requested set)
 */
ehem_rc ehem_auth_cache_seed(ehem_ctx *ctx, const char *scope,
                             const char *token)
{
    struct ehem_auth *a;
    int64_t real_exp, now;

    if (ctx == NULL || scope == NULL || token == NULL) {
        return EHEM_ERR_ARG;
    }
    if (ctx->auth == NULL) {
        ctx->auth = calloc(1, sizeof *ctx->auth);
        if (ctx->auth == NULL) {
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                 "out of memory");
        }
    }
    a = ctx->auth;
    now = auth_now();
    if (!decode_bearer_exp(token, &real_exp)) {
        real_exp = now + AUTH_SEEDED_LIFETIME;
    }
    if (cache_put(a, scope, token, real_exp - AUTH_TOKEN_SKEW, now) == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return EHEM_OK;
}

/* Serialize the login POST body: {"auth":"<ejwt>"}. The eJWT is a single-use
 * credential, so the tree and the printed body go through the secret JSON
 * helpers (REQ-API-014). Returns a cJSON-allocated string (free with
 * ehem_json_string_free_secret), or NULL on allocation failure.
 * implements: REQ-API-014 (the auth/token request body) */
static char *build_auth_body(const char *ejwt)
{
    ehem_json *obj = ehem_json_new_object();
    char *body;
    if (obj == NULL) {
        return NULL;
    }
    if (!ehem_json_add_string(obj, "auth", ejwt)) {
        ehem_json_free_secret(obj);
        return NULL;
    }
    body = ehem_json_print_secret(obj, NULL);
    ehem_json_free_secret(obj);
    return body;
}

/* -------------------------------------------------------------------------- */
/* Challenge fetch (with RTC-unset recovery)                                  */
/* -------------------------------------------------------------------------- */

/* A 409 on the login exchange — the challenge GET (OAS 643-646) and the token
 * POST (OAS 716-717) both check "not initialised", then "busy", right after
 * the RTC: EHEM_ERR_STATE with the cause a caller can act on, and no check-in
 * (a check-in cures neither).
 * implements: REQ-AUTH-003 (the login 409) */
static ehem_rc fail_login_409(ehem_ctx *ctx)
{
    return ehem_ctx_fail(ctx, EHEM_ERR_STATE, 409, NULL,
                         AUTH_TOKEN_PATH ": HTTP 409 (device not "
                         "initialised, or busy (software install / disk "
                         "format after init))");
}

/*
 * GET the login challenge. A 403 means the device RTC is unset — it cannot
 * issue time-bounded tokens yet. Reuse the check-in machinery (REQ-SYS-003) to
 * set the clock, then retry the challenge once, unless auto check-in is
 * disabled, we are already inside a check-in (recursion guard), or this
 * ensure-token call has already spent its one recovery check-in
 * (*recovery_spent — shared with the REQ-AUTH-004 drift recovery so the two
 * paths compose instead of multiplying) — mirrors the REQ-NET-005 expired-cert
 * recovery, keyed on 403 instead of a TLS failure. Whenever the 403 stands
 * (recovery off or spent, a second 403, a failed check-in) the outcome is the
 * device table's EHEM_ERR_DEVICE "device RTC not set" (REQ-API-013) — except
 * a check-in the device itself refuses for its state (409: busy with a
 * software install or the post-init disk format, OAS 157-166), which ends the
 * recovery in that EHEM_ERR_STATE (REQ-API-013: a 409 met during a recovery
 * surfaces as STATE, nothing loops). A 409 is the device not initialised or
 * busy (OAS 643-646): EHEM_ERR_STATE with that cause, and no check-in — a
 * check-in cures neither.
 * implements: REQ-AUTH-003 (the RTC 403 and the challenge 409 of the login),
 *             REQ-API-013 (a busy 409 met by the recovery's check-in)
 */
static ehem_rc fetch_challenge(ehem_ctx *ctx, bool *recovery_spent,
                               ehem_json **out)
{
    /* The login exchange is itself unauthenticated (scope NULL) — it is how a
     * bearer is obtained in the first place. */
    ehem_rc rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, AUTH_TOKEN_PATH,
                                         NULL, NULL, EHEM_TLS_REQ_DEFAULT, out);
    if (rc == EHEM_OK) {
        return EHEM_OK;
    }
    if (ehem_last_error(ctx)->http_status == 403 &&
        !*recovery_spent && !ctx->no_auto_checkin && !ctx->in_checkin) {
        *recovery_spent = true;
        /* Device legs run relaxed: an RTC-broken device's own view of its
         * certificate validity is unreliable, and the check-in payloads are
         * cloud-signed (same posture as the explicit ehem_system_checkin). */
        ehem_rc crc = ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL);
        if (crc != EHEM_OK) {
            /* Copy the check-in's message out before ehem_ctx_fail overwrites
             * the shared last-error buffer it lives in (no aliasing). A
             * check-in refused for the device state (EHEM_ERR_STATE, a device
             * leg's 409) is the outcome: STATE with the check-in's status, the
             * RTC cause kept in the detail; any other failure keeps the
             * table's rc for the 403. */
            char checkin_detail[EHEM_ERR_MSG_MAX];
            bool busy = (crc == EHEM_ERR_STATE);
            long checkin_status = ehem_last_error(ctx)->http_status;
            snprintf(checkin_detail, sizeof checkin_detail, "%s",
                     ehem_last_error(ctx)->message);
            return ehem_ctx_fail(ctx, busy ? EHEM_ERR_STATE : rc,
                                 busy ? checkin_status : 403, NULL,
                                 AUTH_TOKEN_PATH ": HTTP 403 (device RTC not "
                                 "set; automatic check-in failed: %s)",
                                 checkin_detail);
        }
        rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, AUTH_TOKEN_PATH,
                                     NULL, NULL, EHEM_TLS_REQ_DEFAULT, out);
    }
    if (rc == EHEM_ERR_STATE && ehem_last_error(ctx)->http_status == 409) {
        return fail_login_409(ctx);
    }
    return rc;
}

/*
 * Clock-drift evidence (REQ-AUTH-004). The challenge `exp` is the device-side
 * submit deadline, device_now + 60 s (firmware gen_auth_token) — the one place
 * the device's clock shows through the login flow. When |device_now − local
 * now| exceeds the eJWT skew margin, a 401 on the token POST is treated as
 * drift-induced (the device RTC runs ~8% fast; past the requested TTL every
 * login 401s because the requested exp is already past device-side) rather
 * than as a bad credential. A missing/unreadable exp yields no evidence.
 *
 * Uptime clock (REQ-AUTH-004 rev 2): while the RTC is not set (possible only
 * with trusted_ts off) the device clock is its uptime, so the challenge exp
 * is uptime + 60 — e.g. 101 (OAS 741-749, 9387-9390). Such a device accepts
 * every epoch exp by design, so a 401 there is never drift: an exp below the
 * firmware's own epoch floor (a login iat above 1631050000 sets the RTC,
 * api_auth.c:480) is no evidence, and a wrong passphrase costs no check-in.
 * implements: REQ-AUTH-004 (the uptime-clock rule)
 */
#define AUTH_CHALLENGE_DEADLINE 60            /* challenge exp = device_now + this */
#define AUTH_EPOCH_FLOOR ((int64_t)1631050000) /* below: the clock is the uptime */

static bool challenge_drift_evident(const ehem_json *challenge, int64_t now)
{
    int64_t exp, drift;
    if (!ehem_json_get_int64(challenge, "exp", &exp)) {
        return false;
    }
    if (exp < AUTH_EPOCH_FLOOR) {
        return false;   /* device clock is still the uptime: no evidence */
    }
    drift = (exp - AUTH_CHALLENGE_DEADLINE) - now;
    return drift > AUTH_TOKEN_SKEW || drift < -AUTH_TOKEN_SKEW;
}

/* -------------------------------------------------------------------------- */
/* Token acquisition (the REQ-AUTH-001 flow)                                  */
/* -------------------------------------------------------------------------- */

static ehem_rc acquire_token(ehem_ctx *ctx, struct ehem_auth *a,
                             const char *scope, int64_t now,
                             bool *recovery_spent, bool *drift_evident,
                             const char **token_out)
{
    ehem_json *challenge = NULL;
    ehem_json *result = NULL;
    const char *eid, *spk, *jti, *lbl, *token;
    int64_t real_exp;
    uint8_t peer_pub[EHEM_X25519_KEYSIZE];
    uint8_t seed[EHEM_X25519_KEYSIZE];
    uint8_t priv[EHEM_X25519_KEYSIZE];
    uint8_t user_pub[EHEM_X25519_KEYSIZE];
    uint8_t shared[EHEM_X25519_KEYSIZE];
    char *ejwt = NULL;
    char *body = NULL;
    struct token_entry *entry;
    ehem_rc rc;

    /* The derivation below needs wolfCrypt's process-global init (the RNG
     * behind X25519 blinding). The default transport factory already runs
     * ehem_global_init(), but a caller-supplied transport reaches this point
     * without it; idempotent, so effectively free after the first call. */
    rc = ehem_global_init();
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, 0, NULL,
                             AUTH_TOKEN_PATH ": process-global init failed");
    }

    rc = fetch_challenge(ctx, recovery_spent, &challenge);
    if (rc != EHEM_OK) {
        return rc;   /* last-error already recorded by the request path */
    }

    /* The challenge `exp` is read ONLY as drift evidence for the REQ-AUTH-004
     * recovery decision — it is the response deadline (enforced server-side by
     * the `jti` nonce), never a token-lifetime input (STEP-M2-045). */
    *drift_evident = challenge_drift_evident(challenge, now);

    /* Required challenge fields. */
    if (!ehem_json_get_string(challenge, "eid", &eid) ||
        !ehem_json_get_string(challenge, "spk", &spk) ||
        !ehem_json_get_string(challenge, "jti", &jti)) {
        ehem_json_free(challenge);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             AUTH_TOKEN_PATH ": malformed challenge "
                             "(need eid, spk, jti)");
    }
    /* Optional username, kept for debugging / last-error context. */
    if (ehem_json_get_string(challenge, "lbl", &lbl)) {
        char *u = auth_strdup(lbl);
        if (u != NULL) {
            free(a->username);
            a->username = u;
        }
    }

    /* spk is the device session public key in standard base64 → 32 raw bytes. */
    if (ehem_b64_std_decode(spk, strlen(spk), peer_pub, sizeof peer_pub)
            != EHEM_X25519_KEYSIZE) {
        ehem_json_free(challenge);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             AUTH_TOKEN_PATH ": challenge spk is not a "
                             "32-byte X25519 key");
    }

    /* Derive: PBKDF2(passphrase, salt=eid) → seed → X25519 keypair → ECDH. */
    rc = ehem_kdf_pbkdf2_sha256((const uint8_t *)a->passphrase, a->passphrase_len,
                                (const uint8_t *)eid, strlen(eid),
                                auth_kdf_iters(), seed, sizeof seed);
    if (rc == EHEM_OK) {
        rc = ehem_x25519_keypair_from_seed(seed, priv, user_pub);
    }
    if (rc == EHEM_OK) {
        rc = ehem_x25519_shared(priv, peer_pub, shared);
    }
    if (rc == EHEM_OK) {
        rc = ehem_ejwt_build(jti, spk, scope, user_pub, shared,
                             now, now + AUTH_TOKEN_LIFETIME, &ejwt);
    }
    /* Secret intermediates are done with — scrub regardless of success. */
    ehem_zeroize(seed, sizeof seed);
    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(shared, sizeof shared);
    ehem_json_free(challenge);
    challenge = NULL;
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             AUTH_TOKEN_PATH ": credential derivation failed");
    }

    body = build_auth_body(ejwt);
    /* The signed eJWT is a single-use credential — scrub the copies. */
    ehem_zeroize(ejwt, strlen(ejwt));
    ehem_ejwt_free(ejwt);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* The reply carries the bearer (REQ-API-014): parsed, kept out of
     * device_payload and wiped through the secret path; the cache keeps its
     * own copy (scrubbed by cache_clear / entry_free). */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST, AUTH_TOKEN_PATH,
                                       body, NULL, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &result);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        /* POST 401 → EHEM_ERR_AUTH_FAILED, already in last-error
         * (proto_common mapping; no device_payload — a secret-bearing
         * request, REQ-API-014); pass it through. A 409 gets the
         * login-exchange detail (not initialised, then busy, OAS 716-717);
         * a 403 is the table's RTC row as it stands — the POST has no
         * recovery of its own. A 400 is the residual scope refusal: after
         * the JWT checks the scope is its only cause (OAS 812-817) — a
         * target whose rules are narrower than the client check — so the
         * detail names the requested scope (the table's ARG, http 400).
         * implements: REQ-AUTH-013 (the residual device 400) */
        if (rc == EHEM_ERR_STATE && ehem_last_error(ctx)->http_status == 409) {
            return fail_login_409(ctx);
        }
        if (rc == EHEM_ERR_ARG && ehem_last_error(ctx)->http_status == 400) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 400, NULL,
                                 AUTH_TOKEN_PATH ": HTTP 400 (device refused "
                                 "the requested scope '%s')", scope);
        }
        return rc;
    }

    if (!ehem_json_get_string(result, "token", &token)) {
        ehem_json_free_secret(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             AUTH_TOKEN_PATH ": response has no 'token'");
    }

    /* Cache the token honoring its own exp claim when readable (the device
     * shortens some scopes), else the requested lifetime; minus the skew.
     * One entry for the whole requested set: it serves every member. */
    if (!decode_bearer_exp(token, &real_exp)) {
        real_exp = now + AUTH_TOKEN_LIFETIME;
    }
    entry = cache_put(a, scope, token, real_exp - AUTH_TOKEN_SKEW, now);
    ehem_json_free_secret(result);
    if (entry == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Retention opt-out: the passphrase has served its purpose — scrub it, so a
     * later miss/expiry fails AUTH_EXPIRED rather than re-deriving. */
    if (!a->retain) {
        scrub_passphrase(a);
    }

    *token_out = entry->token;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* Acquisition and the ensure-token chokepoint                                */
/* -------------------------------------------------------------------------- */

/*
 * ONE acquisition for exactly the value or set `scope` (already validated),
 * whatever the cache holds: passphrase mode runs the REQ-AUTH-001 exchange
 * once — one challenge GET and one token POST, with the REQ-AUTH-004 /
 * REQ-AUTH-005 check-ins — and mobile mode one confirmation (REQ-AUTH-009
 * begin / wait / cancel; one ext/request for the whole set, so one push and
 * one confirm_notice call with the set string). The bearer lands in the
 * cache as ONE entry for the whole set, serving every member.
 * implements: REQ-AUTH-014 (one acquisition per set), REQ-AUTH-010 (the
 *             mobile set path: one push per set)
 */
static ehem_rc acquire_set(ehem_ctx *ctx, const char *scope,
                           const char **token_out)
{
    struct ehem_auth *a = ctx->auth;
    struct token_entry *e;
    int64_t now = auth_now();
    bool recovery_spent = false;   /* one recovery check-in per call, total */
    bool drift_evident  = false;
    bool proactive_failed = false;
    ehem_rc rc;

    *token_out = NULL;

    /*
     * Mobile mode (REQ-AUTH-010): a miss acquires via the push-confirm
     * engine — the user answers on their phone within confirm_timeout_ms and
     * the minted bearer lands in this same cache; rejection/timeout surface
     * from whatever binding triggered the acquisition. The proactive
     * session-start check-in applies here exactly as it does below (the
     * ext endpoints need the RTC set just like the challenge GET).
     */
    if (a != NULL && a->mobile) {
        ehem_ext_confirm *confirm = NULL;

        if (ctx->checkin_on_login && !ctx->checkin_on_login_done &&
            !ctx->in_checkin) {
            ctx->checkin_on_login_done = true;
            proactive_failed =
                (ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL)
                 != EHEM_OK);
            (void)proactive_failed;   /* breadcrumb below is passphrase-path */
        }

        rc = ehem_ext_confirm_begin(ctx, NULL, scope, NULL, NULL, &confirm);
        if (rc != EHEM_OK) {
            return rc;
        }
        rc = ehem_ext_confirm_wait(ctx, confirm, ctx->confirm_timeout_ms);
        ehem_ext_confirm_cancel(confirm);
        if (rc != EHEM_OK) {
            return rc;   /* USER_REJECTED / CONFIRM_TIMEOUT / broker error */
        }
        /* The approval seeded one entry under the REQUESTED set. */
        e = cache_find_set(a, scope);
        if (e == NULL) {
            return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                                 "mobile login: confirmation succeeded but "
                                 "no bearer was cached for scope '%s'", scope);
        }
        a->acquisitions++;
        *token_out = e->token;
        return EHEM_OK;
    }

    /* Need to acquire; only possible while a credential is retained. */
    if (a == NULL || a->passphrase == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_AUTH_EXPIRED, 0, NULL,
                             "no credential retained for scope '%s' - call "
                             "ehem_login()", scope);
    }

    /* Proactive session-start check-in (REQ-AUTH-005): once per context,
     * before the first acquisition, best-effort — a failure never blocks the
     * login (and the REQ-AUTH-004 recovery below stays the backstop). The
     * `done` latch is set before the attempt so even a failing check-in is
     * never repeated. */
    if (ctx->checkin_on_login && !ctx->checkin_on_login_done &&
        !ctx->in_checkin) {
        ctx->checkin_on_login_done = true;
        proactive_failed = (ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL)
                            != EHEM_OK);
    }

    rc = acquire_token(ctx, a, scope, now, &recovery_spent, &drift_evident,
                       token_out);

    /* Clock-drift login recovery (REQ-AUTH-004): a 401 on the token POST with
     * measured drift in the challenge is the device rejecting our requested
     * exp as already past, not a bad credential — run ONE check-in (the
     * firmware resynchronizes its RTC as a side effect) and retry the whole
     * flow once (the jti nonce is single-use, so the retry re-fetches a fresh
     * challenge). Without drift evidence a 401 stays AUTH_FAILED immediately:
     * a wrong passphrase must not cost a check-in round-trip. Shares the
     * one-recovery budget with the challenge-403 path via recovery_spent.
     * implements: REQ-API-013 (a busy 409 met by the recovery's check-in) */
    if (rc == EHEM_ERR_AUTH_FAILED && drift_evident &&
        ehem_last_error(ctx)->http_status == 401 &&
        !recovery_spent && !ctx->no_auto_checkin && !ctx->in_checkin) {
        ehem_rc crc;
        recovery_spent = true;
        crc = ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL);
        if (crc == EHEM_OK) {
            now = auth_now();
            rc = acquire_token(ctx, a, scope, now, &recovery_spent,
                               &drift_evident, token_out);
        } else {
            /* Keep the login failure as the outcome; note the failed rescue
             * (the message copied out first — no aliasing). Exception
             * (REQ-API-013): a check-in the device refused for its state
             * (EHEM_ERR_STATE, a device leg's 409 — busy) surfaces as that
             * STATE, the drift cause kept in the detail. */
            char checkin_detail[EHEM_ERR_MSG_MAX];
            bool busy = (crc == EHEM_ERR_STATE);
            long checkin_status = ehem_last_error(ctx)->http_status;
            snprintf(checkin_detail, sizeof checkin_detail, "%s",
                     ehem_last_error(ctx)->message);
            return ehem_ctx_fail(ctx,
                                 busy ? EHEM_ERR_STATE : EHEM_ERR_AUTH_FAILED,
                                 busy ? checkin_status : 401, NULL,
                                 AUTH_TOKEN_PATH ": HTTP 401 with device clock "
                                 "drift; recovery check-in failed: %s",
                                 checkin_detail);
        }
    }

    if (rc == EHEM_OK) {
        a->acquisitions++;
    }
    /* A successful login after a failed proactive check-in: leave a breadcrumb
     * in the (otherwise idle) last-error message so the failure is observable
     * without failing anything. rc/http_status stay untouched. */
    if (rc == EHEM_OK && proactive_failed) {
        snprintf(ctx->err_message, sizeof ctx->err_message,
                 "checkin_on_login: best-effort check-in failed; "
                 "login proceeded");
    }
    return rc;
}

/*
 * The lookup every token entry point shares: `scope` — one value or a set —
 * is checked against the firmware 1.3.x grammar first (`what` prefixes the
 * detail); an unexpired entry whose set contains every value serves it with
 * no I/O; otherwise ONE acquisition for exactly `scope` — values that some
 * other entry already covers are not dropped from it.
 * implements: REQ-AUTH-013 (the token chokepoint of every authenticated
 *             binding, passphrase and mobile mode: EHEM_ERR_ARG before the
 *             cache, a check-in or any request), REQ-AUTH-014 (the lookup
 *             rule, the miss acquires the looked-up set)
 */
static ehem_rc ensure_set(ehem_ctx *ctx, const char *what, const char *scope,
                          const char **token_out)
{
    struct token_entry *e;
    ehem_rc rc;

    *token_out = NULL;
    rc = ehem_scope_check(ctx, what, scope);
    if (rc != EHEM_OK) {
        return rc;
    }
    /* Fresh cache hit → no network. */
    if (ctx->auth != NULL) {
        e = cache_find(ctx->auth, scope, auth_now());
        if (e != NULL) {
            *token_out = e->token;
            return EHEM_OK;
        }
    }
    return acquire_set(ctx, scope, token_out);
}

ehem_rc ehem_auth_ensure_token(ehem_ctx *ctx, const char *scope,
                               const char **token_out)
{
    if (ctx == NULL || scope == NULL || token_out == NULL) {
        return EHEM_ERR_ARG;
    }
    return ensure_set(ctx, "auth", scope, token_out);
}

/*
 * Public (REQ-AUTH-014, D4): one bearer for up to 8 scope values — one
 * passphrase login, or one phone confirmation in mobile mode — seeding the
 * cache for every member; with exact scope matching on firmware 1.3.x this is
 * the way to fewer logins and pushes. The bearer never crosses the API.
 * implements: REQ-AUTH-014 (ehem_auth_prefetch), REQ-AUTH-013 (its entry
 *             point: a grammar failure is EHEM_ERR_ARG with no I/O)
 */
ehem_rc ehem_auth_prefetch(ehem_ctx *ctx, const char *scopes)
{
    const char *token = NULL;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    return ensure_set(ctx, "prefetch", scopes, &token);
}

/*
 * The 401 retry on sets: every entry that holds the rejected bearer is
 * dropped — for all the members of its set at once — and ONE acquisition
 * requests the dropped entry's whole set, so a prefetched set comes back
 * with one login or one confirmation, not one per member.
 * implements: REQ-AUTH-003 (the set retry), REQ-AUTH-014 (the 401 rule)
 */
ehem_rc ehem_auth_reacquire(ehem_ctx *ctx, const char *scope,
                            const char *sent_token, const char **token_out)
{
    struct token_entry **pp;
    char *set = NULL;
    ehem_rc rc;

    if (ctx == NULL || scope == NULL || token_out == NULL) {
        return EHEM_ERR_ARG;
    }
    *token_out = NULL;
    if (ctx->auth != NULL && sent_token != NULL) {
        pp = &ctx->auth->cache;
        while (*pp != NULL) {
            struct token_entry *cur = *pp;
            if (strcmp(cur->token, sent_token) == 0) {
                if (set == NULL) {
                    set = cur->scope;        /* the newest holder's set */
                    cur->scope = NULL;
                }
                *pp = cur->next;
                entry_free(cur);
            } else {
                pp = &cur->next;
            }
        }
    }
    rc = acquire_set(ctx, (set != NULL) ? set : scope, token_out);
    free(set);
    return rc;
}

void ehem_auth_invalidate(ehem_ctx *ctx, const char *scope)
{
    struct token_entry **pp;

    if (ctx == NULL || ctx->auth == NULL) {
        return;
    }
    if (scope == NULL) {
        cache_clear(ctx->auth);
        return;
    }
    pp = &ctx->auth->cache;
    while (*pp != NULL) {
        struct token_entry *cur = *pp;
        if (set_covers(cur->scope, scope)) {
            *pp = cur->next;
            entry_free(cur);
        } else {
            pp = &cur->next;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* The any-token posture (REQ-OPS-010, decision D11)                          */
/* -------------------------------------------------------------------------- */

/*
 * Rule 1: the cache is newest first (cache_put stores at the head, and a
 * re-acquired set replaces its old entry there), so the first unexpired
 * entry is the most recently stored usable bearer — whatever its set.
 * implements: REQ-OPS-010 (any-token rule 1)
 */
bool ehem_auth_any_cached(ehem_ctx *ctx, const char **token, const char **key)
{
    struct token_entry *e;
    int64_t now;

    if (token != NULL) {
        *token = NULL;
    }
    if (key != NULL) {
        *key = NULL;
    }
    if (ctx == NULL || ctx->auth == NULL) {
        return false;
    }
    now = auth_now();
    for (e = ctx->auth->cache; e != NULL; e = e->next) {
        if (e->exp > now) {
            if (token != NULL) {
                *token = e->token;
            }
            if (key != NULL) {
                *key = e->scope;
            }
            return true;
        }
    }
    return false;
}

bool ehem_auth_has_session(const ehem_ctx *ctx)
{
    return ctx != NULL && ctx->auth != NULL && ctx->auth->session;
}

/*
 * Rules 1-3 in order: a cached bearer, else keymgmt:search for a session,
 * else no header (*token_out NULL).
 * implements: REQ-OPS-010 (the any-token header choice)
 */
ehem_rc ehem_auth_any_token(ehem_ctx *ctx, const char **token_out)
{
    if (ctx == NULL || token_out == NULL) {
        return EHEM_ERR_ARG;
    }
    *token_out = NULL;
    if (ehem_auth_any_cached(ctx, token_out, NULL)) {
        return EHEM_OK;                               /* rule 1 */
    }
    if (ehem_auth_has_session(ctx)) {
        return ehem_auth_ensure_token(ctx, EHEM_AUTH_ANY_SCOPE,
                                      token_out);     /* rule 2 */
    }
    return EHEM_OK;                                   /* rule 3: no header */
}

/*
 * The 401 retry: the rejected bearer goes from every entry holding it, and
 * the retry's bearer comes from rule 2 — a fresh keymgmt:search acquisition
 * with a session, none without (the 401 stands).
 * implements: REQ-OPS-010 (the any-token 401 retry), REQ-AUTH-003 (one
 *             drop-and-retry)
 */
ehem_rc ehem_auth_any_reacquire(ehem_ctx *ctx, const char *sent_token,
                                const char **token_out)
{
    struct token_entry **pp;

    if (ctx == NULL || token_out == NULL) {
        return EHEM_ERR_ARG;
    }
    *token_out = NULL;
    if (ctx->auth != NULL && sent_token != NULL) {
        pp = &ctx->auth->cache;
        while (*pp != NULL) {
            struct token_entry *cur = *pp;
            if (strcmp(cur->token, sent_token) == 0) {
                *pp = cur->next;
                entry_free(cur);
            } else {
                pp = &cur->next;
            }
        }
    }
    if (!ehem_auth_has_session(ctx)) {
        return EHEM_OK;                    /* no retry: the 401 stays */
    }
    return acquire_set(ctx, EHEM_AUTH_ANY_SCOPE, token_out);
}

unsigned long ehem_auth_test_acquisitions(const ehem_ctx *ctx)
{
    return (ctx != NULL && ctx->auth != NULL) ? ctx->auth->acquisitions : 0;
}

/* -------------------------------------------------------------------------- */
/* Session lifecycle                                                          */
/* -------------------------------------------------------------------------- */

void ehem_auth_destroy(struct ehem_auth *a)
{
    if (a == NULL) {
        return;
    }
    scrub_passphrase(a);
    free(a->username);
    cache_clear(a);
    free(a);
}

ehem_rc ehem_login(ehem_ctx *ctx, const char *passphrase)
{
    struct ehem_auth *a;
    char *copy;
    size_t n;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check, so a refusal never shows the
     * previous call's detail (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (passphrase == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "login: passphrase is required");
    }

    /* Copy the passphrase first, so a failure leaves any prior session intact. */
    n = strlen(passphrase);
    copy = malloc(n + 1);
    if (copy == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    memcpy(copy, passphrase, n + 1);

    if (ctx->auth == NULL) {
        ctx->auth = calloc(1, sizeof *ctx->auth);
        if (ctx->auth == NULL) {
            ehem_zeroize(copy, n);
            free(copy);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
    }
    a = ctx->auth;

    /* Re-login: drop any cached tokens and replace the stored credential. */
    cache_clear(a);
    free(a->username);
    a->username = NULL;
    scrub_passphrase(a);

    a->passphrase     = copy;
    a->passphrase_len = n;
    a->retain         = !ctx->no_credential_retention;
    a->mobile         = false;   /* last login call wins (REQ-AUTH-010) */
    a->session        = true;    /* the any-token rule 2 (REQ-OPS-010) */
    return EHEM_OK;
}

/*
 * Mobile login mode (REQ-AUTH-010): same lazy contract as ehem_login, but
 * the recorded "credential" is the MODE — ensure_token acquires bearers via
 * the push-confirm engine instead of the passphrase exchange. Mutually
 * exclusive with a passphrase session: switching scrubs the loser.
 */
ehem_rc ehem_login_mobile(ehem_ctx *ctx)
{
    struct ehem_auth *a;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);

    if (ctx->auth == NULL) {
        ctx->auth = calloc(1, sizeof *ctx->auth);
        if (ctx->auth == NULL) {
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                 "out of memory");
        }
    }
    a = ctx->auth;

    /* Re-login: drop cached tokens and any retained passphrase. */
    cache_clear(a);
    free(a->username);
    a->username = NULL;
    scrub_passphrase(a);

    a->mobile  = true;
    a->session = true;   /* the any-token rule 2 (REQ-OPS-010) */
    return EHEM_OK;
}

/* Internal (proto_auth.h): mode query for bindings that must fail fast in
 * mobile mode (the pairing trio demands sub=="U", REQ-AUTH-010). */
bool ehem_auth_is_mobile(const ehem_ctx *ctx)
{
    return ctx != NULL && ctx->auth != NULL && ctx->auth->mobile;
}

ehem_rc ehem_logout(ehem_ctx *ctx)
{
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    ehem_auth_destroy(ctx->auth);
    ctx->auth = NULL;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* Master mnemonic (REQ-AUTH-012)                                             */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_mnemonic_generate(ehem_ctx *ctx, char **words_out)
{
    char buf[EHEM_BIP39_MNEMONIC_CAP];
    char *copy;
    ehem_rc rc;

    if (ctx != NULL) {
        ehem_ctx_clear_error(ctx);   /* first, so a refusal is this call's */
    }
    if (words_out == NULL) {
        return ctx != NULL
            ? ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                            "mnemonic: words_out is required")
            : EHEM_ERR_ARG;
    }
    *words_out = NULL;
    /* The DRBG needs wolfCrypt's process-global init (idempotent). */
    rc = ehem_global_init();
    if (rc == EHEM_OK) {
        rc = ehem_bip39_generate(buf, sizeof buf);
    }
    if (rc != EHEM_OK) {
        ehem_zeroize(buf, sizeof buf);
        return ctx != NULL
            ? ehem_ctx_fail(ctx, rc, 0, NULL, "mnemonic: entropy source failed")
            : rc;
    }
    copy = auth_strdup(buf);
    ehem_zeroize(buf, sizeof buf);
    if (copy == NULL) {
        return ctx != NULL
            ? ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory")
            : EHEM_ERR_NOMEM;
    }
    *words_out = copy;
    return EHEM_OK;
}

void ehem_mnemonic_free(char *words)
{
    if (words != NULL) {
        ehem_zeroize(words, strlen(words));
        free(words);
    }
}

ehem_rc ehem_master_secret_from_mnemonic(ehem_ctx *ctx, const char *words,
                                         uint8_t secret[EHEM_MASTER_SECRET_SIZE])
{
    char reason[128];
    ehem_rc rc;

    if (ctx != NULL) {
        ehem_ctx_clear_error(ctx);
    }
    if (words == NULL || secret == NULL) {
        return ctx != NULL
            ? ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                            "mnemonic: words and secret are required")
            : EHEM_ERR_ARG;
    }
    rc = ehem_bip39_to_master_secret(words, secret, reason, sizeof reason);
    if (rc != EHEM_OK && ctx != NULL) {
        return ehem_ctx_fail(ctx, rc, 0, NULL, "mnemonic: %s",
                             reason[0] != '\0' ? reason : "derivation failed");
    }
    return rc;
}

/* -------------------------------------------------------------------------- */
/* Device initialisation (REQ-AUTH-011)                                       */
/* -------------------------------------------------------------------------- */

#define AUTH_INIT_PATH "/api/auth/init"
#define AUTH_STATUS_PATH "/api/system/status"

/* The cfg strings the device cuts silently to its stored size (OAS 1.3.1
 * 9576-9605): refused locally instead (a cut host name is a wrong TLS name). */
#define INIT_USER_MAX      63
#define INIT_EMAIL_MAX     63
#define INIT_HOSTNAME_MAX  55
#define INIT_ORIGIN_MAX   127

/* cfg.policy names in bit order (OAS 1.3.1 380-384, 9658-9664) — the shared
 * EHEM_POLICY_* bits of <ehem/system.h>. */
static const struct {
    unsigned    bit;
    const char *name;
} init_policy[] = {
    { EHEM_POLICY_RAW_ECDH_ENABLED, "raw_ecdh_enabled" },
    { EHEM_POLICY_PUBKEY_IN_SEARCH, "pubkey_in_search" },
    { EHEM_POLICY_PUBKEY_IN_LIST,   "pubkey_in_list"   },
};
#define INIT_POLICY_COUNT (sizeof init_policy / sizeof init_policy[0])
#define INIT_POLICY_KNOWN (EHEM_POLICY_RAW_ECDH_ENABLED | \
                           EHEM_POLICY_PUBKEY_IN_SEARCH | \
                           EHEM_POLICY_PUBKEY_IN_LIST)

void ehem_init_params_init(ehem_init_params *params)
{
    if (params == NULL) {
        return;
    }
    memset(params, 0, sizeof *params);
    params->abi_size = sizeof *params;
}

/* The PPA storage modes (OAS 1.3.1 9626-9633): Disk0 hidden / read-only /
 * writable (0x0 / 0x1 / 0x3) with Disk1 CTR or XTS (0x5 / 0xA). */
static bool init_storage_mode_ok(int mode)
{
    switch (mode) {
    case 80: case 81: case 83: case 160: case 161: case 163:
        return true;
    default:
        return false;
    }
}

/* A cfg string the device would cut silently → EHEM_ERR_ARG, no I/O. */
static ehem_rc init_check_len(ehem_ctx *ctx, const char *field, const char *v,
                              size_t max)
{
    size_t n = strlen(v);
    if (n <= max) {
        return EHEM_OK;
    }
    return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                         ": %s is %lu bytes, over the device's %lu (it would "
                         "cut it silently)", field, (unsigned long)n,
                         (unsigned long)max);
}

/*
 * The cause of an init 409 (already initialised, busy, or a self-test failure
 * state — OAS 1.3.1 909-911, 1038-1040), read from ONE unauthenticated
 * GET /api/system/status in REQ-AUTH-011's order: `inited` absent → the
 * device is initialised (OAS 10013-10016); `format` present and not "done" →
 * a disk format is running (OAS 10063-10069); fls_state != 0 → a self-test
 * failure state; otherwise, or when the read fails, the three-way text. The
 * read's own outcome is discarded: the caller records the 409.
 * Firmware 1.3.1 formats only an INITIALISED device (after the init reply,
 * Firmware/src/api_auth.c:1190, or a token-authenticated storage change,
 * api_system.c:2460) and refuses a wipe while the format runs, so the format
 * it reports comes with `inited` absent: that detail names both (the init
 * whose reply was lost, retried). `inited:false` with a running format —
 * REQ-AUTH-011's "busy formatting" cause — is not produced by 1.3.1; the
 * branch stays for the REQ's order.
 */
static void init_409_cause(ehem_ctx *ctx, char *why, size_t cap)
{
    ehem_json *st = NULL;
    const char *format = NULL;
    int64_t fls = 0;
    bool formatting;

    snprintf(why, cap, "%s",
             "already initialised, busy, or in a self-test failure state");
    if (ehem_proto_request_json(ctx, EHEM_HTTP_GET, AUTH_STATUS_PATH, NULL,
                                NULL, EHEM_TLS_REQ_DEFAULT, &st) != EHEM_OK) {
        return;
    }
    formatting = ehem_json_get_string(st, "format", &format) &&
                 strcmp(format, "done") != 0;
    if (!ehem_json_has(st, "inited")) {
        snprintf(why, cap, "%s", formatting
                 ? "device already initialised; its disks are still being "
                   "formatted - poll ehem_system_status until format is done"
                 : "device already initialised");
    } else if (formatting) {
        snprintf(why, cap, "%s", "busy formatting the disks - poll "
                 "ehem_system_status until format is done");
    } else if (ehem_json_get_int64(st, "fls_state", &fls) && fls != 0) {
        snprintf(why, cap, "self-test failure state (fls_state 0x%02lx)",
                 (unsigned long)fls);
    }
    ehem_json_free(st);
}

/*
 * The init endpoints' statuses, explained in the detail (REQ-AUTH-011 rev 4).
 * `st` is the status of the leg's own reply (0 when the failure came from
 * elsewhere — transport, precheck). The rc is the device table's
 * (REQ-API-013): 403 → EHEM_ERR_DEVICE "RTC not set" (the table's RTC row of
 * /api/auth/init, set again here for clarity), 409 → EHEM_ERR_STATE (cause
 * named by one status probe), 400 → EHEM_ERR_ARG, 406 / 500 →
 * EHEM_ERR_DEVICE, 401 → EHEM_ERR_AUTH_FAILED. The 400 / 401 / 406 texts are
 * the commit's: the challenge GET answers 400 / 401 only from its dispatcher
 * (a folded header line or a long Origin, an Authorization header — OAS
 * 877-881, 897-902; the SDK sends none of them) and 406 not at all, so there
 * the table's rc and detail stand. A 500 means "may be initialised" only on
 * the commit (OAS 1045-1054); a challenge 500 is a challenge that could not
 * be built (OAS 914-916 — the GET checks "already initialised" first, OAS
 * 863-864).
 * implements: REQ-AUTH-011 (the 409 probe, the 406 / 500 / 403 / 401 / 400
 *             details)
 */
static ehem_rc init_explain(ehem_ctx *ctx, ehem_rc rc, long st, bool commit)
{
    char why[160];

    switch (st) {
    case 403:
        rc = EHEM_ERR_DEVICE;
        snprintf(why, sizeof why, "%s",
                 "device RTC not set - run a check-in first");
        break;
    case 409:
        init_409_cause(ctx, why, sizeof why);
        break;
    case 500:
        snprintf(why, sizeof why, "%s", commit
                 ? "the device may already be initialised - check "
                   "ehem_system_status before retrying"
                 : "the challenge could not be built - retry");
        break;
    case 406:
    case 401:
    case 400:
        if (!commit) {
            return rc;              /* the table's detail stands */
        }
        snprintf(why, sizeof why, "%s",
                 st == 406 ? "writing the configuration failed; the device "
                             "stays uninitialised - retry with a new challenge"
                 : st == 401 ? "init JWT rejected (signature or jti)"
                 : "cfg rejected - a field is missing or failed validation");
        break;
    default:
        return rc;
    }
    return ehem_ctx_fail(ctx, rc, st, NULL, AUTH_INIT_PATH " %s: HTTP %ld - %s",
                         commit ? "commit" : "challenge", st, why);
}

/* cfg.policy: the set names in bit order; nothing for 0 (all off). */
static bool init_add_policy(ehem_json *cfg, unsigned policy)
{
    const char *names[INIT_POLICY_COUNT];
    size_t i, n = 0;

    if (policy == 0u) {
        return true;
    }
    for (i = 0; i < INIT_POLICY_COUNT; i++) {
        if ((policy & init_policy[i].bit) != 0u) {
            names[n++] = init_policy[i].name;
        }
    }
    return ehem_json_add_string_array(cfg, "policy", names, n);
}

/* The cfg block in the Manager's field order (build.js:709-725): the nine
 * fields every 1.3.x build requires and the four a PPA requires are always
 * present; gen_csr / ctx are optional to the firmware but sent for
 * determinism; `policy` only when set. cc_mode is deliberately never sent
 * (absent = 0 = CC mode, REQ-AUTH-011 rev 4, D9). */
static bool init_add_cfg(ehem_json *root, const ehem_init_params *p,
                         const char *master_b64, const char *user_b64)
{
    ehem_json *cfg = ehem_json_add_object(root, "cfg");
    if (cfg == NULL) {
        return false;
    }
    return ehem_json_add_string(cfg, "masterkey", master_b64) &&
           ehem_json_add_string(cfg, "userkey", user_b64) &&
           ehem_json_add_string(cfg, "user", p->user) &&
           ehem_json_add_string(cfg, "email", p->email) &&
           ehem_json_add_string(cfg, "hostname", p->hostname) &&
           ehem_json_add_string(cfg, "ip", p->ip) &&
           ehem_json_add_int64 (cfg, "storage_mode", p->storage_mode) &&
           ehem_json_add_int64 (cfg, "storage_disk0size", p->storage_disk0size) &&
           ehem_json_add_bool  (cfg, "dnsd", p->dnsd != 0) &&
           ehem_json_add_bool  (cfg, "trusted_ts", p->no_trusted_ts == 0) &&
           ehem_json_add_bool  (cfg, "trusted_backend", p->no_trusted_backend == 0) &&
           ehem_json_add_bool  (cfg, "allow_keysearch", p->no_allow_keysearch == 0) &&
           ehem_json_add_string(cfg, "origin", p->origin != NULL ? p->origin : "*") &&
           ehem_json_add_int64 (cfg, "ctx", p->ctx_id) &&
           ehem_json_add_bool  (cfg, "gen_csr", p->gen_csr != 0) &&
           init_add_policy(cfg, p->policy);
}

/* The commit body {"init":"<jwt>"}: the signed init JWT is a single-use
 * credential (the cfg keys inside are public X25519 keys), so the tree and
 * the printed body go through the secret JSON helpers; free the string with
 * ehem_json_string_free_secret.
 * implements: REQ-API-014 (the auth/init request body) */
static char *build_init_body(const char *jwt)
{
    ehem_json *obj = ehem_json_new_object();
    char *body;
    if (obj == NULL) {
        return NULL;
    }
    if (!ehem_json_add_string(obj, "init", jwt)) {
        ehem_json_free_secret(obj);
        return NULL;
    }
    body = ehem_json_print_secret(obj, NULL);
    ehem_json_free_secret(obj);
    return body;
}

/* implements: REQ-AUTH-011 (rev 4: the policy bitmask, cc_mode unsent, the
 *             cfg length / enum checks, the leg statuses explained, a 200
 *             without token = EHEM_OK with no cache seed) */
ehem_rc ehem_device_init(ehem_ctx *ctx, const ehem_init_params *params,
                         ehem_init_info **out)
{
    ehem_init_params p;
    ehem_json *challenge = NULL;
    ehem_json *payload = NULL;
    ehem_json *result = NULL;
    const char *eid, *spk, *jti, *s;
    const char *token = NULL;
    long status = 0;
    int64_t exp, now;
    uint8_t peer_pub[EHEM_X25519_KEYSIZE];
    uint8_t seed[EHEM_X25519_KEYSIZE];
    uint8_t user_priv[EHEM_X25519_KEYSIZE];
    uint8_t user_pub[EHEM_X25519_KEYSIZE];
    uint8_t master_priv[EHEM_X25519_KEYSIZE];
    uint8_t master_pub[EHEM_X25519_KEYSIZE];
    uint8_t shared[EHEM_X25519_KEYSIZE];
    char master_b64[64], user_b64[64];
    char *payload_json = NULL;
    char *jwt = NULL;
    char *body = NULL;
    ehem_init_info *info;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (params == NULL || params->abi_size < sizeof params->abi_size) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                             ": params must be stamped by ehem_init_params_init()");
    }
    /* Read what the caller's ABI covers; fields it predates stay zero. */
    memset(&p, 0, sizeof p);
    memcpy(&p, params, params->abi_size < sizeof p ? params->abi_size : sizeof p);
    if (p.passphrase == NULL || p.master_secret == NULL || p.user == NULL ||
        p.email == NULL || p.hostname == NULL || p.ip == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                             ": passphrase, master_secret, user, email, hostname "
                             "and ip are required");
    }
    if (!init_storage_mode_ok(p.storage_mode)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                             ": storage_mode %d is not one of 80, 81, 83, 160, "
                             "161, 163", p.storage_mode);
    }
    if (p.storage_disk0size <= 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                             ": storage_disk0size (sectors) must be positive");
    }
    rc = init_check_len(ctx, "user", p.user, INIT_USER_MAX);
    if (rc == EHEM_OK) {
        rc = init_check_len(ctx, "email", p.email, INIT_EMAIL_MAX);
    }
    if (rc == EHEM_OK) {
        rc = init_check_len(ctx, "hostname", p.hostname, INIT_HOSTNAME_MAX);
    }
    if (rc == EHEM_OK && p.origin != NULL) {
        rc = init_check_len(ctx, "origin", p.origin, INIT_ORIGIN_MAX);
    }
    if (rc != EHEM_OK) {
        return rc;
    }
    if ((p.policy & ~(unsigned)INIT_POLICY_KNOWN) != 0u) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, AUTH_INIT_PATH
                             ": policy has unknown bits 0x%x (EHEM_POLICY_* "
                             "only)", p.policy & ~(unsigned)INIT_POLICY_KNOWN);
    }
    rc = ehem_global_init();
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, 0, NULL,
                             AUTH_INIT_PATH ": process-global init failed");
    }

    /* 1. The challenge (unauthenticated). Preconditions surface as 403 / 409
     *    — explained, never auto-recovered: an init is a deliberate act. */
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_GET, AUTH_INIT_PATH,
                                        NULL, NULL, EHEM_TLS_REQ_DEFAULT, 0u,
                                        &challenge, &status);
    if (rc != EHEM_OK) {
        return init_explain(ctx, rc, status, false);
    }
    if (!ehem_json_get_string(challenge, "eid", &eid) ||
        !ehem_json_get_string(challenge, "spk", &spk) ||
        !ehem_json_get_string(challenge, "jti", &jti) ||
        !ehem_json_get_int64(challenge, "exp", &exp)) {
        ehem_json_free(challenge);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL, AUTH_INIT_PATH
                             ": malformed init challenge (need eid, spk, jti, exp)");
    }
    if (ehem_b64_std_decode(spk, strlen(spk), peer_pub, sizeof peer_pub)
            != EHEM_X25519_KEYSIZE) {
        ehem_json_free(challenge);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL, AUTH_INIT_PATH
                             ": challenge spk is not a 32-byte X25519 key");
    }

    /* 2. The two personas (build.js:676-699) and the master ECDH (:707). */
    rc = ehem_kdf_pbkdf2_sha256((const uint8_t *)p.passphrase, strlen(p.passphrase),
                                (const uint8_t *)eid, strlen(eid),
                                auth_kdf_iters(), seed, sizeof seed);
    if (rc == EHEM_OK) {
        rc = ehem_x25519_keypair_from_seed(seed, user_priv, user_pub);
    }
    if (rc == EHEM_OK) {
        rc = ehem_x25519_keypair_from_seed(p.master_secret, master_priv, master_pub);
    }
    if (rc == EHEM_OK) {
        rc = ehem_x25519_shared(master_priv, peer_pub, shared);
    }
    if (rc == EHEM_OK &&
        (ehem_b64_std_encode(master_pub, sizeof master_pub, master_b64, sizeof master_b64) == (size_t)-1 ||
         ehem_b64_std_encode(user_pub, sizeof user_pub, user_b64, sizeof user_b64) == (size_t)-1)) {
        rc = EHEM_ERR_PROTOCOL;
    }

    /* 3. The init JWT: claims in the Manager's order (build.js:731-738), the
     *    full eJWT header (the firmware refuses a header without `alg` —
     *    ejwt.h), HMAC-SHA256 keyed with the master shared secret. */
    now = auth_now();
    if (rc == EHEM_OK) {
        payload = ehem_json_new_object();
        if (payload == NULL ||
            !ehem_json_add_string(payload, "jti", jti) ||
            !ehem_json_add_string(payload, "aud", spk) ||
            !ehem_json_add_int64 (payload, "exp", exp) ||
            !ehem_json_add_int64 (payload, "iat", now) ||
            !ehem_json_add_string(payload, "iss", master_b64) ||
            !init_add_cfg(payload, &p, master_b64, user_b64) ||
            (payload_json = ehem_json_print(payload)) == NULL) {
            rc = EHEM_ERR_NOMEM;
        }
        ehem_json_free(payload);
    }
    if (rc == EHEM_OK) {
        rc = ehem_ejwt_sign(EHEM_EJWT_HEADER, payload_json, shared,
                            sizeof shared, &jwt);
    }
    ehem_zeroize(seed, sizeof seed);
    ehem_zeroize(user_priv, sizeof user_priv);
    ehem_zeroize(master_priv, sizeof master_priv);
    ehem_zeroize(shared, sizeof shared);
    ehem_json_string_free(payload_json);
    ehem_json_free(challenge);
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc == EHEM_ERR_NOMEM ? rc : EHEM_ERR_PROTOCOL,
                             0, NULL, AUTH_INIT_PATH ": init credential derivation failed");
    }

    /* 4. Commit. */
    body = build_init_body(jwt);
    ehem_zeroize(jwt, strlen(jwt));
    ehem_ejwt_free(jwt);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    /* The reply carries the system:config bearer (REQ-API-014). */
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, AUTH_INIT_PATH,
                                        body, NULL, EHEM_TLS_REQ_DEFAULT,
                                        EHEM_PROTO_SECRET, &result, &status);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return init_explain(ctx, rc, status, true);
    }
    /* Only instanceid is required (OAS 1.3.1 9671-9697): a 200 without token
     * (the device could not build one) is an initialised device. */
    if (!ehem_json_get_string(result, "instanceid", &s)) {
        ehem_json_free_secret(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL, AUTH_INIT_PATH
                             ": init reply lacks instanceid");
    }
    if (ehem_json_get_string(result, "token", &token) && token[0] == '\0') {
        token = NULL;
    }

    /* 5. The device is personalised: this context now holds the user session
     *    (lazy passphrase login, retention rule applies), with the returned
     *    system:config bearer cached when the reply carried one. */
    rc = ehem_login(ctx, p.passphrase);
    if (rc == EHEM_OK && token != NULL) {
        rc = ehem_auth_cache_seed(ctx, "system:config", token);
    }
    if (rc != EHEM_OK) {
        ehem_json_free_secret(result);
        return rc;                  /* NOMEM, recorded */
    }

    if (out != NULL) {
        info = calloc(1, sizeof *info);
        if (info == NULL) {
            ehem_json_free_secret(result);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        info->instanceid = auth_strdup(s);
        if (ehem_json_get_string(result, "csr", &s)) {
            info->csr = auth_strdup(s);
        }
        if (ehem_json_get_string(result, "genuine", &s)) {
            info->genuine = auth_strdup(s);
        }
        ehem_json_get_bool(result, "reboot_required", &info->reboot_required);
        if (info->instanceid == NULL) {
            ehem_init_info_free(info);
            ehem_json_free_secret(result);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        *out = info;
    }
    ehem_json_free_secret(result);
    return EHEM_OK;
}

void ehem_init_info_free(ehem_init_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->instanceid);
    free(info->csr);
    free(info->genuine);
    free(info);
}
