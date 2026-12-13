/*
 * <ehem/logger.h> — audit-log read access: the device log key and its proof,
 * the log-file listing, and raw log-file download (HEM firmware 1.3.x).
 *
 * A PPA device writes one audit-log file per power-up to its internal disk
 * (format v2, see ehem_logger_get): every line is signed by a PER-FILE
 * Ed25519 key, and the header line of each file certifies that per-file key
 * with the DEVICE LOG KEY. ehem_logger_key() returns the device log key — the
 * same key as ehem_config_info.eid_sign, distinct from the auth `eid` X25519
 * key — together with a device nonce signed under the logger-key label;
 * ehem_logger_key_challenge() has the device sign a challenge of the caller's
 * instead, and ehem_logger_key_verify() checks either proof locally. The key
 * route works on
 * both build variants; listing and download are PPA-only routes: an EPA build
 * answers 404 → EHEM_ERR_NOT_FOUND (EPA publishes its log lines over MQTT
 * instead).
 *
 * Every call needs the scope "logger:get" (matched exactly; any role; TLS not
 * required). A device that is not initialised, or is busy with a software
 * install or a disk format, answers 409 → EHEM_ERR_STATE; a token without the
 * scope is 403 → EHEM_ERR_SCOPE_DENIED.
 *
 * `DELETE /api/logger/{id}` is deliberately NOT bound: firmware 1.3.1 still
 * does not route it (404). The device deletes its oldest files itself at
 * power-up (from 10 000 files, or under 64 MB free). See REQ-SYS-009
 * (re-swept on firmware upgrades).
 *
 * implements: REQ-SYS-009, REQ-SYS-020, REQ-SYS-021
 */
#ifndef EHEM_LOGGER_H
#define EHEM_LOGGER_H

#include <stddef.h>
#include <stdint.h>

#include "ehem/ehem.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes of the ehem_logger_key() material. */
#define EHEM_LOGGER_KEY_SIZE   32   /* Ed25519 public key (the device log key) */
#define EHEM_LOGGER_NONCE_SIZE 32   /* the device nonce of ehem_logger_key() */
#define EHEM_LOGGER_NONCE_MAX  64   /* nonce capacity: a caller challenge is
                                     * 32..64 bytes */
#define EHEM_LOGGER_SIG_SIZE   64   /* Ed25519 signature */

/*
 * The label the logger-key proof signs in front of the nonce: these 21 ASCII
 * bytes, without a terminator (firmware 1.3.1, DEV-519). The label keeps the
 * proof apart from the log header certificate, where the same key signs a raw
 * 32-byte per-file public key.
 */
#define EHEM_LOGGER_KEY_PROOF_LABEL "encedo-logger-key:v1:"

/*
 * The device log key and its proof (ehem_logger_key). `nonce_signed` is the
 * Ed25519 signature by the private half of `key` over
 * EHEM_LOGGER_KEY_PROOF_LABEL followed by the first `nonce_len` bytes of
 * `nonce` — check it with ehem_logger_key_verify(). Firmware 1.2.2 signed the
 * raw nonce alone; a check over the raw nonce fails on 1.3.x.
 *
 * ehem_logger_key() fills the device's own nonce, nonce_len
 * EHEM_LOGGER_NONCE_SIZE (32). The device chooses that nonce, so a proof over
 * it can be replayed: it shows that the key is in use, not that the device
 * holds it now. A fresh proof needs a challenge of the caller's own (32..64
 * bytes — hence the EHEM_LOGGER_NONCE_MAX capacity): ehem_logger_key_challenge()
 * fills `nonce` with it and nonce_len with its length.
 *
 * `key` is derived from the device key (HKDF-SHA256, label
 * "EncedoLogSignKey") and stays the same across reboots; log files written by
 * firmware older than this derivation (DEV-501) verify only against the
 * earlier key.
 *
 * ehem_logger_key() hands this struct back, but a caller may also allocate
 * and fill one itself for ehem_logger_key_verify() — so, unlike the other
 * library-allocated outputs, its size and layout are fixed for the whole 2.x
 * line (REQ-API-012): a minor never appends a member. Initialise every
 * member of a struct you fill (e.g. `ehem_logger_key_info k = {0};`).
 */
typedef struct ehem_logger_key_info {
    uint8_t key[EHEM_LOGGER_KEY_SIZE];
    uint8_t nonce[EHEM_LOGGER_NONCE_MAX];
    size_t  nonce_len;                        /* bytes of `nonce` signed:
                                               * 1..EHEM_LOGGER_NONCE_MAX */
    uint8_t nonce_signed[EHEM_LOGGER_SIG_SIZE];
} ehem_logger_key_info;

/*
 * Fetch the device log key and a signed device nonce: GET /api/logger/key
 * (scope "logger:get"; both build variants). On success writes *out (caller
 * frees with ehem_logger_key_free), nonce_len EHEM_LOGGER_NONCE_SIZE, and
 * returns EHEM_OK — the proof is NOT checked here: call
 * ehem_logger_key_verify(). A key, nonce or signature that does not
 * base64-decode to exactly 32 / 32 / 64 bytes is EHEM_ERR_PROTOCOL. 409 (not
 * initialised / busy) → EHEM_ERR_STATE; 403 → EHEM_ERR_SCOPE_DENIED.
 */
EHEM_API ehem_rc ehem_logger_key(ehem_ctx *ctx, ehem_logger_key_info **out);

/*
 * Fetch the device log key with a signature over a caller challenge:
 * GET /api/logger/key/<nonce> (scope "logger:get"; both build variants; TLS
 * not required), where <nonce> is the RFC 4648 section 5 base64url encoding of
 * the `len` challenge bytes without padding (43..86 characters). The device
 * signs EHEM_LOGGER_KEY_PROOF_LABEL followed by the challenge instead of its
 * own nonce and echoes the challenge in standard base64 — a challenge-response
 * proof that the device holds the log key now, which the plain
 * ehem_logger_key() cannot give (its device nonce is replayable).
 *
 * On success writes *out (free with ehem_logger_key_free) with `key`, `nonce`
 * = the challenge, nonce_len = len, and `nonce_signed`, and returns EHEM_OK —
 * the signature is NOT checked here. The proof is the two calls in sequence:
 *
 *     uint8_t chal[32];                         (fresh, unpredictable bytes)
 *     ehem_logger_key_info *k = NULL;
 *     rc = ehem_logger_key_challenge(ctx, chal, sizeof chal, &k);
 *     if (rc == EHEM_OK)
 *         rc = ehem_logger_key_verify(ctx, k);  (EHEM_OK: the proof holds)
 *     ehem_logger_key_free(k);
 *
 * The SDK checks the echo: a reply `nonce` that does not decode to exactly
 * the `len` challenge bytes is EHEM_ERR_PROTOCOL "logger/key: echoed nonce
 * differs from the challenge", *out NULL; a key or signature that does not
 * base64-decode to 32 / 64 bytes is EHEM_ERR_PROTOCOL as for
 * ehem_logger_key(). NULL ctx, challenge or out, or a len outside
 * 32..EHEM_LOGGER_NONCE_MAX → EHEM_ERR_ARG with no network I/O. Device
 * statuses: 409 (not initialised, software install or disk format busy) →
 * EHEM_ERR_STATE; 403 (no logger:get) → EHEM_ERR_SCOPE_DENIED; 400 (a
 * challenge segment the device rejects; the SDK's encoding cannot produce
 * one) → EHEM_ERR_ARG; 500 → EHEM_ERR_DEVICE.
 * implements: REQ-SYS-020
 */
EHEM_API ehem_rc ehem_logger_key_challenge(ehem_ctx *ctx,
                                           const uint8_t *challenge,
                                           size_t len,
                                           ehem_logger_key_info **out);

/* Release a key info. NULL is a no-op. */
EHEM_API void ehem_logger_key_free(ehem_logger_key_info *info);

/*
 * Check the logger-key proof in *info locally — no network I/O, no token:
 * EHEM_OK when `nonce_signed` is a valid Ed25519 signature by `key` over
 * EHEM_LOGGER_KEY_PROOF_LABEL followed by nonce[0 .. nonce_len). Otherwise
 * EHEM_ERR_VERIFY_FAILED, http_status 0, detail "logger key proof does not
 * verify" — also for a proof over the raw nonce (firmware 1.2.2), for a `key`
 * that is not an Ed25519 public key, and for a nonce_len shorter than the
 * nonce that was signed. EHEM_ERR_ARG for a NULL ctx or info, or a nonce_len
 * of 0 or above EHEM_LOGGER_NONCE_MAX. A failure of the crypto backend itself
 * returns its own code (never EHEM_OK, never EHEM_ERR_VERIFY_FAILED).
 *
 * What it proves: the holder of the private half of `key` signed this nonce
 * under the logger-key label. It does NOT prove that `key` belongs to a
 * genuine Encedo device (that is what attestation is for), nor — for the
 * device nonce of ehem_logger_key() — that the proof is fresh. `info` may be
 * what ehem_logger_key() returned or a struct the caller filled from its own
 * copy of a reply.
 */
EHEM_API ehem_rc ehem_logger_key_verify(ehem_ctx *ctx,
                                        const ehem_logger_key_info *info);

/*
 * One page of the audit-log file listing (ehem_logger_list), library-
 * allocated. A file id is 8 hex digits — the power-up time of its session —
 * so sorting by id gives the time order. `total` counts the DOWNLOADABLE files
 * only: `log.tmp` (a session whose clock was never set) and the file of the
 * current session (open for writing) are never listed; the current file's id
 * is `current`. Page through with offset += count until offset reaches total;
 * an offset past the end gives an empty page.
 */
typedef struct ehem_logger_page {
    int64_t  total;    /* downloadable log files on the device */
    size_t   count;    /* ids in this page */
    char   **ids;      /* `count` NUL-terminated ids; NULL when count == 0 */
    int64_t  offset;   /* the offset the device echoes; -1 when absent */
    int64_t  listed;   /* the device's count of ids in this page; -1 when
                        * absent */
    char    *oldest;   /* 8-hex id of the oldest downloadable file; NULL when
                        * absent (no downloadable file) */
    char    *newest;   /* 8-hex id of the newest downloadable file (normally
                        * the previous session); NULL when absent */
    char    *current;  /* 8-hex id of this session's file (not downloadable
                        * while open); NULL until it has its time name */
} ehem_logger_page;

/*
 * List audit-log file ids: GET /api/logger/list/<offset> when `limit` is 0
 * (the device's default page of up to 128 ids), else
 * GET /api/logger/list/<offset>/<limit> (the device caps a limit over 128 at
 * 128) — scope "logger:get"; PPA only. An offset or limit above 999999999 is
 * EHEM_ERR_ARG with no network I/O. On success writes *out (caller frees with
 * ehem_logger_page_free) and returns EHEM_OK; an `oldest` / `newest` /
 * `current` that is not 8 hex digits, or an `id` element that is not a
 * string, is EHEM_ERR_PROTOCOL. Device statuses: 400 (bad offset or limit —
 * the pre-check prevents it) → EHEM_ERR_ARG; 404 (allocation failure while
 * listing, or an EPA build) → EHEM_ERR_NOT_FOUND; 409 (not initialised /
 * busy) → EHEM_ERR_STATE.
 */
EHEM_API ehem_rc ehem_logger_list(ehem_ctx *ctx, size_t offset, size_t limit,
                                  ehem_logger_page **out);

/* Release a listing page (its ids and the oldest / newest / current strings
 * included). NULL is a no-op. */
EHEM_API void ehem_logger_page_free(ehem_logger_page *page);

/*
 * Download one audit-log file as raw text: GET /api/logger/<id> (scope
 * "logger:get"; PPA only). `id` is exactly 8 hex digits, either case — an id
 * from ehem_logger_list(); anything else is EHEM_ERR_ARG with no network I/O.
 * The body is returned VERBATIM: the SDK neither parses nor verifies it. On
 * success writes a NUL-terminated caller-owned buffer into *data and its text
 * length into *len (log files are line-oriented text; an embedded NUL would
 * end the reported length early). Free with ehem_logger_file_free.
 *
 * Format v2 (firmware 1.3.x): a "# <firmware name>" line (for example
 * "# Encedo nGINE FW v1.3.1"), then one CRLF-terminated line per event,
 * "<seq>|<ts>|<type>|<result>|<subject>|<data>|<sig>": seq, ts, type and
 * result in hex; subject raw text of up to 32 bytes, or empty; data base64url
 * without padding, or empty; sig the base64url Ed25519 signature by the
 * PER-FILE key over the line up to and including its last '|'. A header line
 * (type 0, subject "v2") carries in `data` the per-file public key (32 bytes)
 * followed by the device log key's signature over it (64 bytes; the key of
 * ehem_logger_key). The per-file key changes at every power-up and at every
 * UTC day change (a LOGGER_KEY_ROTATE line, then a new header). There is no
 * HMAC chain: each file verifies on its own — every header against the device
 * log key, every other line against the latest header, seq starting at 0 and
 * increasing by 1.
 *
 * 404 (no such file, an open failure, or an EPA build) → EHEM_ERR_NOT_FOUND;
 * 409 → EHEM_ERR_STATE — the file of the current session, open for writing
 * (detail "log file in use by the current session"), or a device that is not
 * initialised / busy. A body shorter than the declared Content-Length (a
 * device I/O error mid-stream) is reported by the transport as a failed
 * request.
 */
EHEM_API ehem_rc ehem_logger_get(ehem_ctx *ctx, const char *id,
                                 uint8_t **data, size_t *len);

/* Release a downloaded log file. NULL is a no-op. */
EHEM_API void ehem_logger_file_free(uint8_t *data);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_LOGGER_H */
