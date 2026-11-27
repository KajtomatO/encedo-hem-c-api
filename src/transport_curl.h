/*
 * transport_curl.h — libcurl-typed internals of the default transport.
 *
 * INTERNAL, and the ONLY internal header that pulls <curl/curl.h>. It exists so
 * the pure CURLcode → ehem_rc mapping can be unit-tested directly (no network),
 * which is how STEP-M1-060 verifies error translation offline — and, since
 * STEP-M14-190, the response-body write callback's growth wipe (REQ-API-014).
 * Nothing in include/ehem/ includes this, keeping the public headers
 * libcurl-free (REQ-NET-002 rationale).
 */
#ifndef EHEM_TRANSPORT_CURL_H
#define EHEM_TRANSPORT_CURL_H

#include <stddef.h>
#include <stdint.h>

#include <curl/curl.h>

#include "ehem/ehem.h"

/*
 * The growable response body the write callback fills (one per transfer,
 * zero-initialised). `data` stays NUL-terminated past `len`; `cap` is the
 * allocation. `released` is a test seam, NULL in the transport: when set it
 * is called with every block the buffer gives up (outgrown by the callback,
 * or freed by ehem_curl_body_free) AFTER the block is wiped and BEFORE it is
 * freed, so a unit test can see that nothing of the body is left in it.
 */
typedef struct ehem_curl_body {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      oom;          /* allocation failed: the callback aborted */
    void   (*released)(void *arg, const uint8_t *block, size_t cap);
    void    *released_arg;
} ehem_curl_body;

/*
 * CURLOPT_WRITEFUNCTION of the default transport (userdata: an
 * ehem_curl_body). Appends size * nmemb bytes; growth allocates a new block,
 * copies, zeroizes the old block and frees it — never realloc, which could
 * leave a copy of a secret-bearing body in freed heap (REQ-API-014). Returns
 * nmemb, or 0 (curl aborts with CURLE_WRITE_ERROR) with `oom` set when the
 * allocation fails or the size overflows.
 */
size_t ehem_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata);

/* Zeroize and free the body's block (a failed transfer's partial body);
 * leaves the struct empty. NULL-safe. */
void ehem_curl_body_free(ehem_curl_body *b);

/*
 * Translate a libcurl result into a transport-level ehem_rc (REQ-API-003,
 * REQ-NET-004):
 *   - could-not-connect / DNS failure, and connect-phase timeout → UNREACHABLE
 *   - post-connect timeout and mid-transfer failures (incl. TLS)   → NETWORK
 *   - out-of-memory → NOMEM; malformed URL / unsupported scheme → ARG
 *   - CURLE_OK → EHEM_OK
 * `connect_time` is CURLINFO_CONNECT_TIME (seconds; 0.0 if a connection was
 * never established) and is what disambiguates a connect timeout from a total
 * timeout, since libcurl reports both as CURLE_OPERATION_TIMEDOUT.
 */
ehem_rc ehem_curl_map_error(CURLcode code, double connect_time);

/*
 * The REQ-NET-005 trigger: 1 when a failed transfer is a TLS verification
 * failure because the peer certificate has EXPIRED — the one check-in-
 * recoverable case — else 0. `verify_result` is CURLINFO_SSL_VERIFYRESULT;
 * `detail` is the transfer's error text (may be NULL). Pure, so the verdict is
 * unit-tested directly (STEP-M12-030); a certificate that is NOT YET valid is
 * never "expired".
 */
int ehem_curl_tls_expired(CURLcode code, long verify_result, const char *detail);

#endif /* EHEM_TRANSPORT_CURL_H */
