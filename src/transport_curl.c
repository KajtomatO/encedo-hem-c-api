/*
 * transport_curl.c — the built-in default transport, implemented with libcurl.
 *
 * implements: REQ-NET-002, REQ-NET-003, REQ-NET-004
 *
 * One curl easy handle per context, one connection per request (FORBID_REUSE,
 * no `Connection: keep-alive` sent) and HTTP/1.1 only — the firmware 1.3.x
 * contract (REQ-NET-002 rev 2, decision D7; the reasons at the options in
 * ehem_transport_default_new). Every body block the transport releases is
 * wiped first — each block the write callback outgrows, a failed transfer's
 * body, and the body ehem_response_free releases (REQ-API-014); a body
 * handed on to the request path is released there.
 * All libcurl usage in the library is confined to this file; the vtable it
 * fills (transport.h) is what the rest of the code sees.
 *
 * implements: REQ-API-014 (the transport's part: the wiping write callback,
 *             ehem_response_free in transport.c)
 */
#include "transport.h"
#include "transport_curl.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_shim.h"   /* ehem_zeroize */

#ifndef EHEM_VERSION_STRING
/* Normally injected by the build from PROJECT_VERSION (see CMakeLists). */
#define EHEM_VERSION_STRING "0.0.0-dev"
#endif

/* Per-context transport state. */
typedef struct curl_state {
    CURL  *handle;                 /* one per context; every send dials a
                                    * fresh connection (FORBID_REUSE) */
    char  *base_url;               /* owned; requests append their path to this */
    ehem_tls_mode tls_mode;        /* context TLS mode (per-request overridable) */
    char  *ca_file;                /* owned pinned-CA path (CA_FILE mode), or NULL */
    bool   tls_expired;            /* last send failed on an EXPIRED peer cert */
    char   errbuf[CURL_ERROR_SIZE];/* libcurl's per-transfer error detail */
    char   detail[CURL_ERROR_SIZE];/* last_detail() view (errbuf or strerror) */
} curl_state;

/* -------------------------------------------------------------------------- */
/* Expired-certificate classification (REQ-NET-005) — pure, unit-tested       */
/* -------------------------------------------------------------------------- */

/* implements: REQ-NET-005 — the trigger classifies ONLY an expired peer
 * certificate. Primary signal: the TLS backend's verify result —
 * OpenSSL/GnuTLS X509_V_ERR_CERT_HAS_EXPIRED == 10; wolfSSL (the release
 * build's backend, REQ-BUILD-005) ASN_AFTER_DATE_E == -151. NOT -150: that is
 * ASN_BEFORE_DATE_E, certificate not yet valid, in wolfSSL 5.6.x and 5.7.x
 * alike (as OpenSSL's 9 is) — a clock or issuance problem a check-in cannot
 * cure (STEP-M12-030 removed it). Fallback: the error text — OpenSSL says
 * "certificate has expired", wolfSSL "ASN date error, current date after"
 * (not-yet-valid reads "... current date before"). The release pin (libcurl
 * 8.10.1 + wolfSSL 5.7.2) reports verify result 0 and "server verification
 * failed: certificate has expired." / "... certificate not valid yet."
 * (measured 2026-10-13), so there the text decides. Any other verification
 * failure (self-signed, wrong host, unknown CA) stays unclassified. */
int ehem_curl_tls_expired(CURLcode code, long verify_result, const char *detail)
{
    if (code != CURLE_PEER_FAILED_VERIFICATION && code != CURLE_SSL_CONNECT_ERROR) {
        return 0;
    }
    if (verify_result == 10 || verify_result == -151) {
        return 1;
    }
    if (verify_result == 9 || verify_result == -150) {
        return 0;               /* not yet valid: never "expired", whatever the text */
    }
    if (detail != NULL &&
        (strstr(detail, "expired") != NULL ||
         strstr(detail, "date error, current date after") != NULL ||
         strstr(detail, "ASN_AFTER_DATE") != NULL)) {
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Error translation (REQ-API-003, REQ-NET-004) — pure, unit-tested directly  */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_curl_map_error(CURLcode code, double connect_time)
{
    switch (code) {
    case CURLE_OK:
        return EHEM_OK;

    /* Never reached the peer: unreachable-class. */
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
    case CURLE_COULDNT_CONNECT:
#ifdef CURLE_WEIRD_SERVER_REPLY
    case CURLE_WEIRD_SERVER_REPLY:  /* connected socket but no usable reply at all */
#endif
        return EHEM_ERR_UNREACHABLE;

    case CURLE_OPERATION_TIMEDOUT:
        /* libcurl uses one code for connect and total timeouts; a connection
         * that never established (connect_time == 0) is a connect timeout. */
        return (connect_time <= 0.0) ? EHEM_ERR_UNREACHABLE : EHEM_ERR_NETWORK;

    /* Caller/programming errors surfaced by libcurl. */
    case CURLE_OUT_OF_MEMORY:
        return EHEM_ERR_NOMEM;
    case CURLE_URL_MALFORMAT:
    case CURLE_UNSUPPORTED_PROTOCOL:
        return EHEM_ERR_ARG;

    /* Connected, then the exchange (incl. TLS handshake/verification) failed:
     * network-class. REQ-NET-003 allows a verification failure to be either
     * class; we report NETWORK since the TCP connection was established. */
    default:
        return EHEM_ERR_NETWORK;
    }
}

/* -------------------------------------------------------------------------- */
/* libcurl callbacks                                                          */
/* -------------------------------------------------------------------------- */

/*
 * The response-body write callback. Growth is malloc + copy + wipe + free,
 * never realloc: realloc may move the block and leave the old copy of a
 * secret-bearing body (a shared secret, a plaintext, a bearer) in freed heap
 * (REQ-API-014). The transport cannot tell which responses carry secrets, so
 * every body is handled this way — a few KB at most from a device.
 * implements: REQ-API-014 (the default transport's growth wipe)
 */
size_t ehem_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    ehem_curl_body *b = (ehem_curl_body *)userdata;
    size_t add;

    if (size != 0 && nmemb > ((size_t)-1 - 1) / size) {
        b->oom = 1;
        return 0;
    }
    add = size * nmemb;
    if (add > (size_t)-1 - 1 - b->len) {
        b->oom = 1;
        return 0;
    }
    if (b->len + add + 1 > b->cap) {
        size_t newcap = (b->cap != 0) ? b->cap : 1024;
        uint8_t *grown;
        while (newcap < b->len + add + 1) {
            if (newcap > ((size_t)-1) / 2) {
                newcap = b->len + add + 1;
                break;
            }
            newcap *= 2;
        }
        grown = malloc(newcap);
        if (grown == NULL) {
            b->oom = 1;
            return 0;   /* signals write error → curl aborts the transfer */
        }
        if (b->data != NULL) {
            memcpy(grown, b->data, b->len);
            ehem_zeroize(b->data, b->cap);
            if (b->released != NULL) {
                b->released(b->released_arg, b->data, b->cap);
            }
            free(b->data);
        }
        b->data = grown;
        b->cap  = newcap;
    }
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = '\0';   /* keep the body NUL-terminated for convenience */
    return nmemb;
}

void ehem_curl_body_free(ehem_curl_body *b)
{
    if (b == NULL) {
        return;
    }
    if (b->data != NULL) {
        ehem_zeroize(b->data, b->cap);
        if (b->released != NULL) {
            b->released(b->released_arg, b->data, b->cap);
        }
        free(b->data);
    }
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

/* -------------------------------------------------------------------------- */
/* URL joining                                                                */
/* -------------------------------------------------------------------------- */

/* Join base + path with exactly one '/' between them. An absolute http(s)://
 * path is used verbatim (the check-in cloud leg targets a different host
 * through this same transport). Caller frees. */
static char *join_url(const char *base, const char *path)
{
    size_t bl;

    if (path != NULL && (strncmp(path, "https://", 8) == 0 ||
                         strncmp(path, "http://", 7) == 0)) {
        size_t n = strlen(path) + 1;
        char *abs = malloc(n);
        if (abs != NULL) {
            memcpy(abs, path, n);
        }
        return abs;
    }

    bl = strlen(base);
    size_t pl = (path != NULL) ? strlen(path) : 0;
    bool base_slash = (bl > 0 && base[bl - 1] == '/');
    bool path_slash = (pl > 0 && path[0] == '/');
    bool need_sep = (pl > 0 && !base_slash && !path_slash);
    bool drop_one = (base_slash && path_slash);
    size_t total;
    char *out;

    if (path == NULL) {
        path = "";
    }
    total = bl + pl + (need_sep ? 1 : 0) - (drop_one ? 1 : 0) + 1;
    out = malloc(total);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, base, bl);
    if (need_sep) {
        out[bl] = '/';
        memcpy(out + bl + 1, path, pl);
        out[bl + 1 + pl] = '\0';
    } else if (drop_one) {
        memcpy(out + bl, path + 1, pl - 1);
        out[bl + pl - 1] = '\0';
    } else {
        memcpy(out + bl, path, pl);
        out[bl + pl] = '\0';
    }
    return out;
}

/* -------------------------------------------------------------------------- */
/* vtable ops                                                                 */
/* -------------------------------------------------------------------------- */

/* Release a header list built by build_headers, every line zeroized first:
 * the Authorization line is a copy of a bearer (REQ-AUTH-002 scrubs the
 * cache's own copy; REQ-API-014 the wire copies). NULL-safe. */
static void free_headers(struct curl_slist *list)
{
    struct curl_slist *s;

    for (s = list; s != NULL; s = s->next) {
        if (s->data != NULL) {
            ehem_zeroize(s->data, strlen(s->data));
        }
    }
    curl_slist_free_all(list);
}

/* Build a curl_slist from the request headers. On success *out is the list (may
 * be NULL for zero headers); returns false only on allocation failure. The
 * SDK builds two header lists: Accept / Content-Type / Authorization for the
 * device and check-in requests (do_send in proto_common.c) and Accept /
 * Content-Type for the notification broker (notify_send in proto_notify.c)
 * — never a `Connection` header (REQ-NET-002). */
static bool build_headers(const ehem_request *req, struct curl_slist **out)
{
    struct curl_slist *list = NULL;
    size_t i;

    for (i = 0; i < req->header_count; i++) {
        const ehem_header *h = &req->headers[i];
        size_t n;
        char *line;
        struct curl_slist *tmp;
        if (h->name == NULL) {
            continue;
        }
        /* "Name: value" */
        n = strlen(h->name) + 2 + (h->value ? strlen(h->value) : 0) + 1;
        line = malloc(n);
        if (line == NULL) {
            free_headers(list);
            return false;
        }
        if (h->value != NULL) {
            snprintf(line, n, "%s: %s", h->name, h->value);
        } else {
            snprintf(line, n, "%s:", h->name);   /* header with empty value */
        }
        tmp = curl_slist_append(list, line);
        ehem_zeroize(line, n);   /* a bearer line is a credential copy */
        free(line);
        if (tmp == NULL) {
            free_headers(list);
            return false;
        }
        list = tmp;
    }
    *out = list;
    return true;
}

/* Apply the TLS posture for this request: the context TLS mode unless the
 * request overrides it (REQ-SYS-003 — RELAX for device check-in legs while the
 * cert is invalid, VERIFY to force the cloud leg secure even in an INSECURE
 * context). The pinned CA (CA_FILE mode) applies only to context-default
 * requests: an overridden VERIFY request targets the cloud, which must be
 * checked against the system trust store, not the device's pinned cert
 * (CAINFO NULL restores curl's default bundle). Called every send, so no
 * restore step is needed. */
static void apply_tls_verify(CURL *h, const curl_state *st,
                             ehem_tls_req_override ov)
{
    long peer = 1;
    long host = 2;

    if (ov == EHEM_TLS_REQ_RELAX ||
        (ov == EHEM_TLS_REQ_DEFAULT && st->tls_mode == EHEM_TLS_INSECURE)) {
        peer = 0;
        host = 0;
    }
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, peer);
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, host);
#if defined(_WIN32) && defined(CURLSSLOPT_NATIVE_CA)
    /* Windows: import the system certificate store as a trust source
     * (libcurl 7.71+; honoured by the OpenSSL and wolfSSL backends). The static
     * release build (REQ-BUILD-005) ships no CA bundle — this IS its
     * EHEM_TLS_SYSTEM trust. */
    curl_easy_setopt(h, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#endif

    if (st->tls_mode == EHEM_TLS_CA_FILE) {
        curl_easy_setopt(h, CURLOPT_CAINFO,
                         (ov == EHEM_TLS_REQ_DEFAULT) ? st->ca_file
                                                      : (char *)NULL);
    }
}

/* Reset the easy handle's method-sticky options to a clean GET baseline so a
 * reused handle never carries a previous request's method/body. */
static void reset_method(CURL *h)
{
    curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, (char *)NULL);
    curl_easy_setopt(h, CURLOPT_POST, 0L);
    curl_easy_setopt(h, CURLOPT_NOBODY, 0L);
    curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
}

static void apply_method(CURL *h, const ehem_request *req)
{
    const char *body = (req->body != NULL) ? (const char *)req->body : "";
    long body_len = (long)req->body_len;

    switch (req->method) {
    case EHEM_HTTP_GET:
        /* baseline already GET */
        break;
    case EHEM_HTTP_POST:
        curl_easy_setopt(h, CURLOPT_POST, 1L);
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, body_len);
        break;
    case EHEM_HTTP_PUT:
    case EHEM_HTTP_DELETE:
    case EHEM_HTTP_PATCH:
        curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST,
                         req->method == EHEM_HTTP_PUT    ? "PUT" :
                         req->method == EHEM_HTTP_DELETE ? "DELETE" : "PATCH");
        if (req->body != NULL) {
            /* POSTFIELDS works with CUSTOMREQUEST for a body-carrying verb. */
            curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
            curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, body_len);
        }
        break;
    }
}

static ehem_rc curl_send(void *state, const ehem_request *req, ehem_response *resp)
{
    curl_state *st = (curl_state *)state;
    CURL *h = st->handle;
    struct curl_slist *hdrs = NULL;
    ehem_curl_body body;
    char *url;
    CURLcode cc;
    ehem_rc rc;

    memset(resp, 0, sizeof *resp);
    memset(&body, 0, sizeof body);
    st->errbuf[0] = '\0';
    st->detail[0] = '\0';
    st->tls_expired = false;

    url = join_url(st->base_url, req->path);
    if (url == NULL) {
        return EHEM_ERR_NOMEM;
    }
    if (!build_headers(req, &hdrs)) {
        free(url);
        return EHEM_ERR_NOMEM;
    }

    reset_method(h);
    apply_method(h, req);
    apply_tls_verify(h, st, req->tls_override);
    /* Force a re-handshake when asked (retry after a cert refresh) or when
     * this request's TLS posture differs from the context's. FORBID_REUSE
     * already leaves no connection in the pool between sends (one connection
     * per request, REQ-NET-002 rev 2); FRESH_CONNECT states the retry's
     * intent on its own, whatever the pool does. */
    curl_easy_setopt(h, CURLOPT_FRESH_CONNECT,
                     (req->fresh_connection ||
                      req->tls_override != EHEM_TLS_REQ_DEFAULT) ? 1L : 0L);
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
    if (req->connect_timeout_ms > 0) {
        curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, (long)req->connect_timeout_ms);
    }
    if (req->total_timeout_ms > 0) {
        curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, (long)req->total_timeout_ms);
    }
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, ehem_curl_write_cb);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &body);

    cc = curl_easy_perform(h);

    free_headers(hdrs);
    free(url);

    if (cc != CURLE_OK) {
        double connect_time = 0.0;
        const char *msg;
        curl_easy_getinfo(h, CURLINFO_CONNECT_TIME, &connect_time);
        /* A write-callback OOM abort surfaces as CURLE_WRITE_ERROR. */
        if (body.oom) {
            ehem_curl_body_free(&body);
            return EHEM_ERR_NOMEM;
        }
        ehem_curl_body_free(&body);
        msg = (st->errbuf[0] != '\0') ? st->errbuf : curl_easy_strerror(cc);
        snprintf(st->detail, sizeof st->detail, "%s", msg);
        if (cc == CURLE_PEER_FAILED_VERIFICATION || cc == CURLE_SSL_CONNECT_ERROR) {
            long vr = 0;
            curl_easy_getinfo(h, CURLINFO_SSL_VERIFYRESULT, &vr);
            st->tls_expired = ehem_curl_tls_expired(cc, vr, msg) != 0;
        }
        return ehem_curl_map_error(cc, connect_time);
    }

    rc = EHEM_OK;
    {
        long status = 0;
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
        resp->status   = status;
        resp->body     = body.data;   /* may be NULL for an empty body */
        resp->body_len = body.len;
    }
    return rc;
}

static const char *curl_last_detail(void *state)
{
    curl_state *st = (curl_state *)state;
    return st->detail;
}

static int curl_last_tls_expired(void *state)
{
    curl_state *st = (curl_state *)state;
    return st->tls_expired ? 1 : 0;
}

static void curl_destroy(void *state)
{
    curl_state *st = (curl_state *)state;
    if (st == NULL) {
        return;
    }
    if (st->handle != NULL) {
        curl_easy_cleanup(st->handle);
    }
    free(st->base_url);
    free(st->ca_file);
    free(st);
}

static const ehem_transport_ops CURL_OPS = {
    curl_send,
    curl_last_detail,
    curl_last_tls_expired,
    curl_destroy,
};

/* -------------------------------------------------------------------------- */
/* construction + global backend init                                         */
/* -------------------------------------------------------------------------- */

ehem_transport *ehem_transport_default_new(const char *base_url,
                                           ehem_tls_mode tls_mode,
                                           const char *ca_file)
{
    ehem_transport *t;
    curl_state *st;
    CURL *h;

    if (base_url == NULL) {
        return NULL;
    }
    /* Make sure the process-global curl init has run (idempotent). */
    if (ehem_global_init() != EHEM_OK) {
        return NULL;
    }

    t  = calloc(1, sizeof *t);
    st = calloc(1, sizeof *st);
    h  = curl_easy_init();
    if (t == NULL || st == NULL || h == NULL) {
        if (h != NULL) {
            curl_easy_cleanup(h);
        }
        free(t);
        free(st);
        return NULL;
    }
    st->base_url = malloc(strlen(base_url) + 1);
    if (st->base_url == NULL) {
        curl_easy_cleanup(h);
        free(t);
        free(st);
        return NULL;
    }
    memcpy(st->base_url, base_url, strlen(base_url) + 1);
    st->handle   = h;
    st->tls_mode = tls_mode;
    if (tls_mode == EHEM_TLS_CA_FILE && ca_file != NULL) {
        st->ca_file = malloc(strlen(ca_file) + 1);
        if (st->ca_file == NULL) {
            curl_easy_cleanup(h);
            free(st->base_url);
            free(t);
            free(st);
            return NULL;
        }
        memcpy(st->ca_file, ca_file, strlen(ca_file) + 1);
    }

    /* Per-context, non-method options set once here. The whole TLS posture
     * (verify pair + CA bundle) is applied per send (apply_tls_verify) because
     * the check-in flow overrides it per request (REQ-SYS-003). */
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, st->errbuf);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);          /* thread-safe timeouts */
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);    /* device API: no redirects */
    curl_easy_setopt(h, CURLOPT_USERAGENT, "encedo-hem/" EHEM_VERSION_STRING);
    /* One connection per request (REQ-NET-002 rev 2, decision D7). Firmware
     * 1.3.x keeps a connection open only when the request carries the
     * `Connection: keep-alive` token, the whole body was read and the status
     * is 2xx or 400 / 404 / 406 / 409 / 418; 401 / 403 / 405 / 411-414 and
     * 5xx always close (OAS 298-319, 425; Firmware/src/api.c:1634-1646,
     * 345-356). The SDK does not ask: libcurl sends no `Connection` header by
     * default and the SDK adds none (its two header lists — do_send in
     * proto_common.c, notify_send in proto_notify.c — carry only Accept /
     * Content-Type / Authorization), so every reply closes and the
     * next request dials fresh — the one-shot model the SDK has used since
     * STEP-M3-020 against 1.2.x, which closed after every response (a pooled
     * socket was already dead there, and curl's silent retry on it could
     * exhaust: "Connection died, tried N times"). FORBID_REUSE closes each
     * connection after use, whatever a TLS front end in between answers. A
     * keep-alive opt-in (send the token, drop FORBID_REUSE, honour the
     * device's `Connection: close`) is BACKLOG item 13, to be measured on
     * physical 1.3.1 first; it would clash with request_pace_ms >= 2000 (the
     * device's 2 s idle close, OAS 52). */
    curl_easy_setopt(h, CURLOPT_FORBID_REUSE, 1L);
    /* HTTP/1.1 only: the device accepts only an `HTTP/1.<digit>` request line
     * and drops anything else without a reply (OAS 50). Its wolfSSL offers no
     * ALPN, so hardware always ends on HTTP/1.1 — but the dev host's and
     * MSYS2's libcurl carry nghttp2 and offer h2 by ALPN, and a virtual HEM
     * sits behind a TLS front end that could accept it. The pin makes every
     * build (the release libcurl has no nghttp2) and every target speak the
     * device's protocol. */
    curl_easy_setopt(h, CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);

    t->ops   = &CURL_OPS;
    t->state = st;
    return t;
}

ehem_rc ehem_transport_backend_global_init(void)
{
    return (curl_global_init(CURL_GLOBAL_DEFAULT) == 0) ? EHEM_OK : EHEM_ERR_DEVICE;
}

void ehem_transport_backend_global_cleanup(void)
{
    curl_global_cleanup();
}

/* implements: REQ-API-011 — LIBCURL_VERSION is the header this file was built
 * with; curl_version_info() is the loaded library's report (no
 * curl_global_init needed). */
void ehem_transport_backend_describe(ehem_build_info *out)
{
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);

    out->transport_backend          = "libcurl";
    out->transport_version_compiled = LIBCURL_VERSION;
    out->transport_version_loaded   = (vi != NULL && vi->version != NULL)
                                      ? vi->version : "unknown";
#ifdef EHEM_TRANSPORT_LINK_STATIC
    out->transport_link             = "static";
#else
    out->transport_link             = "dynamic";
#endif
}
