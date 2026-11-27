/*
 * system.h — Encedo HEM C SDK, `system` protocol bindings.
 *
 * implements: REQ-SYS-001, REQ-SYS-002, REQ-SYS-015, REQ-API-005
 *
 * Unauthenticated device introspection: GET /api/system/status and
 * GET /api/system/version, plus the firmware compatibility check built on
 * the version reply. Both return a typed struct the library allocates and
 * the caller releases with the matching ehem_*_free() (REQ-API-005).
 *
 * Field sets follow the HEM firmware 1.3.1 OpenAPI contract
 * (SystemStatusReply, SystemVersionReply, SystemConfigReply). Optional fields
 * are marked present/absent: optional strings are NULL when absent; optional
 * numbers/booleans carry a `has_*` flag (0/false being valid values). The SDK
 * requires only a minimal core of each reply (named per struct) and parses
 * everything else as optional, also fields the contract lists as required.
 * Unknown fields in the device response are ignored (tolerant parsing); a
 * missing REQUIRED field is EHEM_ERR_PROTOCOL.
 */
#ifndef EHEM_SYSTEM_H
#define EHEM_SYSTEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ehem/ehem.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The failure (FLS) state bits of ehem_status_info.fls_state and
 * ehem_selftest_info.fls_state / last_fls_state (firmware 1.3.x, OAS 1.3.1
 * SystemStatusReply.fls_state). 0 = OK; a bit stays set until power-up. In an
 * FLS state the endpoints that check it answer 409 (EHEM_ERR_STATE); status,
 * version and the configuration calls do not check it. Bits KAT..INTEGRITY
 * are maskable by the CC-mode setting (ehem_status_info.cc_mode), except the
 * configuration CRC and the policy check, which set EHEM_FLS_INTEGRITY
 * directly.
 */
#define EHEM_FLS_KAT         0x01  /* a known-answer self-test (CAST) failed */
#define EHEM_FLS_TRNG        0x02  /* TRNG entropy / health test failed (also the
                                    * quick check at boot, or a failed session
                                    * key generation; not maskable) */
#define EHEM_FLS_TEMP        0x04  /* temperature out of range (calibrated
                                    * sensor only) */
#define EHEM_FLS_INTEGRITY   0x08  /* key-repository integrity, configuration
                                    * CRC, or a device policy word with an
                                    * invalid code */
#define EHEM_FLS_MEMORY      0x10  /* a memory allocation failed */
#define EHEM_FLS_STACK       0x20  /* a task stack overflowed (reported after
                                    * the restart it caused, for that boot) */
#define EHEM_FLS_REMOTE_LOCK 0x40  /* remote lock (check-in action L; replaces
                                    * the value) */
#define EHEM_FLS_SOFT_BRICK  0x80  /* remote soft brick (check-in action B):
                                    * never seen in a reply — the device then
                                    * answers every request but the check-in
                                    * with 503 (EHEM_ERR_STATE) until power-up */

/*
 * GET /api/system/status result (filled by ehem_system_status()). Required by
 * the SDK: ctx, fls_state, uptime, temp. Everything else is optional — also
 * cc_mode, which the contract lists as required (a reply without it parses
 * with has_cc_mode false). Many fields exist only in one state or one build
 * and carry only one value when present (see each member). The struct is
 * named `_info` so it does not collide with the ehem_system_status() function
 * (C has one namespace for both).
 */
typedef struct ehem_status_info {
    /* Required. */
    int64_t ctx;         /* configured context value (uint32, config `ctx`) */
    int64_t fls_state;   /* failure state bitmask, EHEM_FLS_* (0 = OK) */
    int64_t uptime;      /* seconds since power-up */
    double  temp;        /* MCU temperature, degrees C (an integer on 1.3.x) */

    /* storage — PPA builds only (empty on EPA): one string per disk, Disk0
     * (plain) then Disk1 (encrypted): "<sectors-1>:rw" (mounted writable),
     * "<sectors-1>:ro" (mounted read-only) or "<sectors-1>:-" (not ready /
     * locked); "0:-" before the SD card is mapped, early after power-up. The
     * number is the disk's last sector, not a byte count. */
    char  **storage;
    size_t  storage_count;

    /* Optional strings (NULL when absent). */
    char *ts;        /* UTC time "YYYY-MM-DDThh:mm:ssZ" — only while the RTC
                      * is set */
    char *hostname;  /* the configured host name — present only when the
                      * request's Host header does not start with it (access
                      * by IP address, a proxy name, no Host header). A device
                      * reached by its own name omits it: read the name with
                      * ehem_system_config(). */
    char *format;    /* PPA only, while or after a disk format since power-up:
                      * "status1".."status9" in progress, "done" finished.
                      * After ehem_device_init() a PPA formats its disks and
                      * answers 409 (EHEM_ERR_STATE) everywhere but status and
                      * version until this reads "done". */
    char *logger;    /* only while the audit log is not being written: "open"
                      * (the session log cannot be created), "write" (a write
                      * / sync error), "rename" (the log stays in log.tmp),
                      * "mqtt" (EPA: the broker is unavailable) or "queue"
                      * (events were dropped) */
    char *defrag;    /* "service" only: a key-storage reclaim could not finish
                      * at boot — the key storage is locked and key operations
                      * fail until Encedo recovers the device */
    char *keystore;  /* "broken" only: the boot found broken ranges in the key
                      * chain — the keys in them are lost, the others work;
                      * GET /api/system/defrag/check has the details */

    /* Optional number (Unix time — only while the RTC is set). */
    bool    has_time;
    int64_t time;

    /* Optional CC-mode mask: a set bit = that runtime self-test is disabled
     * (0x01 KAT, 0x02 TRNG, 0x04 temperature, 0x08 integrity — the
     * EHEM_FLS_* bit positions); 0 = CC mode, every self-test on. */
    bool    has_cc_mode;
    int64_t cc_mode;

    /* Optional booleans — each is sent with one value only, so has_* is the
     * information. */
    bool has_fw_upgrade; bool fw_upgrade; /* only true: after a successful
                                           * firmware upgrade, until the next
                                           * reboot */
    bool has_inited;     bool inited;     /* only false: the device is not
                                           * initialised */
    bool has_https;      bool https;      /* only on a plain-HTTP connection:
                                           * true when the HTTPS server runs */
    bool has_tts;        bool tts;        /* only false: the trusted-time
                                           * option (config trusted_ts) is
                                           * off */

    /* NB: key-repository statistics (repo_stats) are NOT part of status — the
     * firmware emits them only from GET /api/system/selftest (see
     * ehem_selftest_info's repo_* fields). */
} ehem_status_info;

/*
 * GET /api/system/version result (filled by ehem_system_version()). Required
 * by the SDK: hwv, fwv (the contract also requires fwk / fws; the SDK parses
 * them optional). The bootloader group blv / blk / bls / blc is CONDITIONAL —
 * the firmware emits it only when the bootloader footer's Publisher key
 * equals the firmware footer's — and the release CIDs fwc / blc exist only on
 * release builds (R&D, DIAG and simulator builds carry none). Optional
 * strings are NULL when absent. Named `_info` to avoid colliding with the
 * function.
 */
typedef struct ehem_version_info {
    /* Required. */
    char *hwv;   /* hardware: "PPA rev 2.2", "EPA rev 1.0 @<slot>" (the chip's
                  * slot in the EPA module) or "devboard" */
    char *fwv;   /* firmware footer name, e.g. "Encedo nGINE FW v1.3.1"; DIAG /
                  * DEBUG builds append "-DIAG" / "-DEBUG", the virtual HEM
                  * "-sim" */

    /* The firmware version parsed from fwv: the LAST "v<major>.<minor>.<patch>"
     * token (a 'v' at the start or after a character that is not a letter or
     * digit, three dot-separated runs of 1 to 9 decimal digits, then the
     * end, a blank or a "-<suffix>"; a token with a longer run does not
     * count). All three are -1 when fwv has no such token — not an error
     * here; ehem_system_check_firmware() decides what that means. */
    int fw_major;
    int fw_minor;
    int fw_patch;

    /* Firmware footer (optional strings). */
    char *fwk;   /* base64 (32 B) X25519 ApplicationPublicKey of the firmware
                  * footer (the check-in `aud`) — not a signing key */
    char *fws;   /* base64 (64 B) firmware signature */
    char *fwc;   /* firmware release CID (CIDv1, base32, 59 chars) — release
                  * builds only */

    /* Conditional bootloader group (present only with a Publisher-matched
     * bootloader footer). */
    char *blv;   /* bootloader name, e.g. "Encedo Secure Bootloader v2.0.2" */
    char *blk;   /* base64 (32 B) bootloader Ed25519 Publisher key */
    char *bls;   /* base64 (64 B) bootloader signature */
    char *blc;   /* bootloader release CID — in the group, and only when that
                  * footer carries a CID */

    /* PPA only (optional strings). */
    char *uis;     /* base64 (32 B) hash of the installed web UI */
    char *sd_csd;  /* SD card CSD register (hex) — on an initialised PPA only
                    * with a token, which this call does not send */
    char *sd_cid;  /* SD card CID register (hex) — same condition */
} ehem_version_info;

/*
 * Fetch device status: GET /api/system/status, unauthenticated (no
 * Authorization header), answered in every device state — also while the
 * device is busy or in an FLS state. On success writes *out (caller frees
 * with ehem_system_status_free) and returns EHEM_OK. On failure returns an
 * ehem_rc and leaves *out NULL; detail is retrievable via
 * ehem_last_error(ctx). The one device refusal is the remote soft brick:
 * HTTP 503 → EHEM_ERR_STATE.
 */
EHEM_API ehem_rc ehem_system_status(ehem_ctx *ctx, ehem_status_info **out);

/* Release a status struct from ehem_system_status(). NULL is a no-op. */
EHEM_API void ehem_system_status_free(ehem_status_info *status);

/*
 * Fetch device version info: GET /api/system/version, unauthenticated, any
 * device state. On success writes *out (caller frees with
 * ehem_system_version_free) and returns EHEM_OK; otherwise returns an ehem_rc,
 * leaves *out NULL, and records detail on the context. A fwv without a
 * version token is not an error here (fw_major / fw_minor / fw_patch -1).
 */
EHEM_API ehem_rc ehem_system_version(ehem_ctx *ctx, ehem_version_info **out);

/* Release a version struct from ehem_system_version(). NULL is a no-op. */
EHEM_API void ehem_system_version_free(ehem_version_info *version);

/*
 * Check that the device runs a firmware this SDK supports: encedo-hem 2.x
 * targets HEM firmware 1.3.0 and newer. Sends one unauthenticated
 * GET /api/system/version (any device state, plain HTTP allowed) and parses
 * it as ehem_system_version() does — like every call, when the device's TLS
 * certificate has expired and ehem_options.no_auto_checkin is off, the
 * refused GET is followed by the automatic check-in recovery (the three
 * check-in legs, then the GET once more on a fresh connection) — then
 * judges fw_major / fw_minor:
 *   - 1.3.0 or newer (1.3.1, 1.3.1-DIAG, 1.3.2-sim, 1.4.0, 2.0.0, ...) →
 *     EHEM_OK — a newer firmware than the SDK knows is the caller's risk;
 *   - below 1.3.0 → EHEM_ERR_UNSUPPORTED, the detail naming the version
 *     found and the 1.3.0 required ("device firmware v1.2.2 is not supported
 *     by encedo-hem 2.x (requires v1.3.0 or newer; encedo-hem 1.2.1 supports
 *     1.2.x); ..."). Devices on firmware 1.2.x need encedo-hem 1.2.1;
 *   - a fwv without a version token → EHEM_ERR_PROTOCOL, the detail quoting
 *     fwv ("cannot read a firmware version from '<fwv>'").
 * A reply without hwv / fwv, a device status or a transport failure returns
 * as ehem_system_version() returns it. NULL ctx → EHEM_ERR_ARG with no I/O.
 *
 * `out` may be NULL. On EHEM_OK with a non-NULL `out`, *out receives the
 * version struct (free with ehem_system_version_free); on every other return
 * *out is NULL.
 *
 * Call it once per session, at connect, before cryptographic work: against
 * firmware 1.2.x most 2.x bindings fail loudly, but an ECDH-derived
 * encryption or wrap would silently run without the caller's HKDF context
 * (1.2.2 ignores the field). The SDK never calls it on its own — no other
 * function, ehem_ctx_create() and ehem_login() included, sends this request.
 * implements: REQ-SYS-015
 */
EHEM_API ehem_rc ehem_system_check_firmware(ehem_ctx *ctx,
                                            ehem_version_info **out);

/*
 * Result of the check-in handshake (filled by ehem_system_checkin()). The
 * device reports what the cloud response delivered; all fields are optional
 * strings (NULL when absent — tolerant parsing, firmware variants differ).
 */
typedef struct ehem_checkin_info {
    char *status;   /* general check-in status */
    char *newcrt;   /* TLS certificate update status ("OK"/"ERROR") */
    char *newfws;   /* available firmware update info */
    char *newuis;   /* available Manager UI update info */
    bool  cert_updated;  /* derived: newcrt present and non-empty */

    /*
     * REQ-SYS-006 — the certificate the cloud DELIVERED, harvested from the
     * leg-2 `checked` JWT's `newcrt` claim (base64 DER certificate chain),
     * NULL when the cloud sent none. Distinct from `newcrt` above, which is the
     * device's leg-3 status string. Firmware v1.2.2 acknowledges the claim but
     * never installs it (REQ-SYS-003 root cause), so this is what a caller
     * feeds to ehem_system_config_install_cert() to rotate the cert manually
     * (hem-tool cert-install — encedo-hem-tool, its REQ-TOOL-003).
     */
    char *newcrt_chain;

    /*
     * The serial number (uppercase hex, no separators) of the certificate the
     * device currently serves, taken from the leg-1 `check` JWT's `csn` claim
     * — the same value the cloud uses to detect a stale cert. NULL when the
     * device reported none (no cert loaded, or hostname outside the default
     * TLD). Compare against the harvested leaf's serial (ehem_cert_inspect on
     * newcrt_chain) to decide whether a delivered cert is already installed.
     */
    char *current_serial;
} ehem_checkin_info;

/*
 * Run the three-step check-in handshake — how the device verifies firmware,
 * sets its RTC, and refreshes its TLS certificate:
 *   1. GET /api/system/checkin on the device (challenge),
 *   2. POST the challenge to the Encedo cloud (ehem_options.checkin_url,
 *      default EHEM_DEFAULT_CHECKIN_URL; always TLS-verified),
 *   3. POST the cloud's verified response back to the device.
 * No authentication required. Run it at session start, after long offline
 * periods, or when the device clock/certificate is stale; the SDK also runs
 * it automatically on an expired-certificate failure unless
 * ehem_options.no_auto_checkin is set.
 *
 * On success writes *out (caller frees with ehem_checkin_result_free) and
 * returns EHEM_OK; otherwise returns an ehem_rc, leaves *out NULL, and
 * records detail on the context.
 */
EHEM_API ehem_rc ehem_system_checkin(ehem_ctx *ctx, ehem_checkin_info **out);

/* Release a check-in result from ehem_system_checkin(). NULL is a no-op. */
EHEM_API void ehem_checkin_result_free(ehem_checkin_info *result);

/*
 * Identity of an X.509 certificate, as read by ehem_cert_inspect(). All strings
 * are owned by the struct and released by ehem_cert_info_free(); an optional
 * field the certificate omits is an empty string, never NULL.
 */
typedef struct ehem_cert_info {
    char *serial;       /* serial number, uppercase hex (no separators) */
    char *subject_cn;   /* subject Common Name */
    char *not_before;   /* validity start, UTC ISO-8601 (e.g. 2026-07-08T00:00:00Z) */
    char *not_after;    /* validity end,   UTC ISO-8601 */
} ehem_cert_info;

/*
 * Inspect a base64 DER certificate chain (such as ehem_checkin_info.newcrt_chain
 * or the argument to ehem_system_config_install_cert()): decode it and read the
 * identity of the LEAF certificate — the first one in the chain. The chain is
 * read as ehem_system_config_install_cert() sends it: every CR, LF and space
 * is removed first (the check-in's chain may be line-wrapped), and what
 * remains must be strict standard base64 (padded, canonical). On success
 * writes *out (caller frees with ehem_cert_info_free) and returns EHEM_OK;
 * returns EHEM_ERR_ARG on a NULL argument, EHEM_ERR_PROTOCOL if `crt_b64` is
 * empty or not strict base64 after that removal, or the bytes do not parse as
 * a certificate (detail on the context). Reads structure only — it does not
 * verify the chain, signatures, or whether the certificate is currently within
 * its validity window.
 */
EHEM_API ehem_rc ehem_cert_inspect(ehem_ctx *ctx, const char *crt_b64,
                                   ehem_cert_info **out);

/* Release a cert-info struct from ehem_cert_inspect(). NULL is a no-op. */
EHEM_API void ehem_cert_info_free(ehem_cert_info *info);

/* ==========================================================================
 * Device configuration + reboot (authenticated; scope "system:config").
 * implements: REQ-SYS-004, REQ-SYS-005
 * ========================================================================== */

/*
 * The device policy bits of ehem_config_info.policy — the policies set once
 * at personalisation (POST /api/auth/init, ehem_device_init()) and read-only
 * afterwards; absent = off (OAS 1.3.1 SystemConfigReply.policy).
 */
#define EHEM_POLICY_RAW_ECDH_ENABLED 0x1u  /* "raw_ecdh_enabled": ECDH without a
                                            * hash alg returns the raw shared
                                            * secret on every ECDH key (without
                                            * it only keys with mode ECDH_RAW
                                            * do; others are refused, 403) */
#define EHEM_POLICY_PUBKEY_IN_SEARCH 0x2u  /* "pubkey_in_search": an
                                            * authenticated key search may
                                            * return the public keys */
#define EHEM_POLICY_PUBKEY_IN_LIST   0x4u  /* "pubkey_in_list": the key list's
                                            * /pubkey form returns the public
                                            * keys */

/*
 * GET /api/system/config result (filled by ehem_system_config()). Required
 * core fields: hostname, user (the two the firmware always emits; the
 * contract lists more as required — the SDK parses them optional).
 * Everything else is optional with the same has_* / NULL discipline as
 * ehem_status_info. The 1.x member `devid` is gone: firmware 1.3.0 removed it
 * (it was the full HKDF of the MCU UID — low entropy); `instanceid` is the
 * device identity, and a `devid` in a reply is ignored. The device also
 * returns the user-key change values `spk` and `nonce`; they have no SDK use
 * yet (no passphrase-change binding) and are deliberately NOT surfaced
 * (unknown fields are ignored — tolerant parsing, ARCHITECTURE §6).
 */
typedef struct ehem_config_info {
    /* Required. */
    char *hostname;    /* configured host name, e.g. "my.ence.do" (the
                        * factory default by build: PPA "my.ence.do", EPA
                        * "_unknown_.cloud.ence.do") */
    char *user;        /* user name */

    /* Optional strings (NULL when absent; may be present-but-empty, e.g. email). */
    char *email;       /* user e-mail */
    char *eid;         /* base64 (32 B) device X25519 identity public key */
    char *eid_sign;    /* base64 (32 B) device Ed25519 identity public key —
                        * the key ehem_logger_key() exports */
    char *instanceid;  /* device instance id (UUID, derived from the device
                        * key) — the device identity; present only on an
                        * initialised device */
    char *origin;      /* CORS allow-list (space-separated "*", host[:port],
                        * "*.domain") */
    char *ip;          /* device address and prefix length, "a.b.c.d/<n>" */
    char *genuine_id;  /* PPA only: secure-element serial number (9 B hex) */

    /* Optional numbers (has_* distinguishes 0 from absent). */
    bool has_iat;               int64_t iat;               /* unix time of the initialisation (0 = not initialised) */
    bool has_uts;               int64_t uts;               /* unix time of the last configuration update */
    bool has_ctx;               int64_t ctx;               /* context value (uint32) */
    bool has_storage_mode;      int64_t storage_mode;      /* PPA only: storage mode bits */
    bool has_storage_disk0size; int64_t storage_disk0size; /* PPA only: plain disk size, sectors */
    bool has_storage_capacity;  int64_t storage_capacity;  /* PPA only: total sectors of both disks - 2 */
    bool has_http_dosprot_mode; int64_t http_dosprot_mode; /* http_option_dosprot_mode: 0 = off,
                                                            * 1..4 = header block time limit, s */

    /* Device policy (EHEM_POLICY_* bits): has_policy is true when the reply
     * carries the `policy` array, [] giving 0; an unknown policy name is
     * ignored; a reply without the array (or with a non-array) leaves
     * has_policy false. */
    bool     has_policy;
    unsigned policy;

    /* Optional booleans (has_* distinguishes false from absent). */
    bool has_dnsd;            bool dnsd;             /* DNS server enabled (settable on PPA only) */
    bool has_trusted_ts;      bool trusted_ts;       /* trusted-time option */
    bool has_trusted_backend; bool trusted_backend;  /* remote actions from the check-in backend allowed */
    bool has_allow_keysearch; bool allow_keysearch;  /* tokenless prefix key search allowed */
    bool has_http_hsts;       bool http_hsts;        /* Strict-Transport-Security on HTTPS (http_option_hsts) */
} ehem_config_info;

/*
 * Read device configuration: GET /api/system/config, authenticated with scope
 * "system:config" (the device also accepts "logger:get" and "auth:ext:pair",
 * any role; a valid token is needed in every device state). SIDE EFFECT: every
 * call makes the device mint a fresh single-use `nonce` (valid 15 min, for a
 * user-key change) — harmless, but not free of state. On success writes *out
 * (caller frees with ehem_system_config_free) and returns EHEM_OK; otherwise
 * returns an ehem_rc, leaves *out NULL, and records detail on the context. A
 * busy device (software install, PPA disk format) answers 409 →
 * EHEM_ERR_STATE; a reply without hostname or user → EHEM_ERR_PROTOCOL.
 */
EHEM_API ehem_rc ehem_system_config(ehem_ctx *ctx, ehem_config_info **out);

/* Release a config struct from ehem_system_config(). NULL is a no-op. */
EHEM_API void ehem_system_config_free(ehem_config_info *config);

/* Result of ehem_system_config_install_cert(). */
typedef struct ehem_cert_install_info {
    bool updated;          /* the device stored the new certificate */
    bool reboot_required;  /* a reboot is needed for it to take effect */
} ehem_cert_install_info;

/*
 * Install a TLS certificate: POST /api/system/config with body
 * {"tls":{"crt":"<chain>"}} — the cert-only variant that replaces the stored
 * certificate and keeps the stored private key (the `DNS:<hostname>` TLS key).
 * `crt_b64` is the base64 DER certificate chain, leaf first; the SDK removes
 * every CR, LF and space from it (the chain a check-in delivers may be
 * line-wrapped) and sends what remains, which must be strict standard base64
 * (padded, canonical, non-empty) — otherwise EHEM_ERR_ARG with no network
 * I/O. A chain whose request body would exceed the device's 7300-byte limit
 * (about 5460 B of DER) is EHEM_ERR_ARG before anything is sent, too.
 * Authenticated with scope "system:config"; the device also demands a
 * passphrase or master session (a mobile session gets 403 →
 * EHEM_ERR_SCOPE_DENIED).
 *
 * The device checks that the leaf parses, is issued for its host name (SAN
 * DNS, or CN without SAN DNS; a wildcard only as the whole left-most label)
 * and matches the stored key; a certificate identical to the stored one
 * counts as imported. On success writes *out (caller frees with
 * ehem_cert_install_free; may be NULL if the caller does not need the flags)
 * and returns EHEM_OK with updated and reboot_required true: the HTTPS server
 * uses the new certificate after a reboot — follow with ehem_system_reboot().
 * Device refusals (detail on the context): 400 — not a certificate, issued
 * for another host name, not matching the stored key, or no stored TLS key —
 * arrives with an EMPTY body → EHEM_ERR_ARG, http_status 400, device_payload
 * NULL; 409 — busy (software install, PPA disk format; empty body) or a
 * concurrent configuration save ({"updated":false}: the certificate stays
 * imported, repeat the call) → EHEM_ERR_STATE; 500 — the import failed →
 * EHEM_ERR_DEVICE.
 */
EHEM_API ehem_rc ehem_system_config_install_cert(ehem_ctx *ctx,
                                                 const char *crt_b64,
                                                 ehem_cert_install_info **out);

/* Release a cert-install result. NULL is a no-op. */
EHEM_API void ehem_cert_install_free(ehem_cert_install_info *info);

/*
 * Reboot the device: authenticated GET /api/system/reboot (scope
 * "system:config"). The device answers 200 and closes the connection, then
 * reboots after a short delay. A reboot invalidates every token the device
 * issued, so on success the SDK drops this context's token cache (the retained
 * passphrase, if any, allows transparent re-login on the next call). Returns
 * EHEM_OK once the device has accepted the reboot; the device is then briefly
 * unreachable. DISRUPTIVE — interrupts the device for all users.
 */
EHEM_API ehem_rc ehem_system_reboot(ehem_ctx *ctx);

/*
 * Factory-reset the device: authenticated POST /api/system/config with the
 * body {"wipeout":true} (scope "system:config"; the firmware additionally
 * demands a passphrase session — token sub "U" or "M" — so a mobile session
 * is refused with 403 → EHEM_ERR_SCOPE_DENIED). The device answers 200 BEFORE
 * acting, then erases its configuration ~2 s later and restarts through the
 * bootloader. Returns EHEM_OK once the device has accepted the wipe.
 *
 * IRREVERSIBLE and DISRUPTIVE. Afterwards the device is UNINITIALISED (the
 * stored user and master keys, the key repository — whose encryption key lived
 * in the erased configuration — and the audit logs are gone), its TLS key and
 * certificate are gone (HTTP only: use an http:// URL, then ehem_tls_recover()
 * once re-initialised), and its RTC is unset after the restart (run
 * ehem_system_checkin() first). Re-personalise with ehem_device_init()
 * (REQ-AUTH-011). On success this context's token cache AND retained
 * credential are dropped — nothing it held is valid any more — so later
 * authenticated calls fail EHEM_ERR_AUTH_EXPIRED until the next ehem_login().
 * The library adds no confirmation step: that is the caller's job (hem-tool
 * wipe-device asks for the device hostname). Verified attended-only
 * (ARCHITECTURE.md §9): no live test exists for this call.
 * implements: REQ-SYS-014
 */
EHEM_API ehem_rc ehem_system_wipeout(ehem_ctx *ctx);

/* ==========================================================================
 * Self-test (authenticated; the firmware checks no scope — the SDK requests
 * "system:config" and shares that token).
 * implements: REQ-SYS-007
 * ========================================================================== */

/*
 * Result of ehem_system_selftest(). `fls_state` is the device's own health
 * verdict (0 = nominal) and the one field the SDK requires in the response;
 * everything else parses tolerantly:
 *   - kat_busy is only emitted while a KAT run is in progress → false when
 *     absent;
 *   - se_state (ATECC608 secure-enclave status) is PPA-build-only → -1 when
 *     absent;
 *   - the repo_* fields mirror the response's repo_stats block — the ONLY
 *     place key-slot usage is visible (status does not carry it) → -1 each
 *     when the block is absent.
 * Timestamps are unix seconds, retro-adjusted by the firmware when the RTC
 * was set after a pre-clock run.
 */
typedef struct ehem_selftest_info {
    int64_t fls_state;            /* current fail-state after THIS run, EHEM_FLS_*
                                   * bits; 0 = OK */
    int64_t selftest_ts;          /* timestamp of this run */
    int64_t last_selftest_ts;     /* previous run */
    int64_t last_fls_state;       /* fail-state at the previous run (EHEM_FLS_*) */
    int64_t last_entropytest_ts;  /* most recent entropy self-test */
    int64_t last_kat_ts;          /* most recent known-answer-test pass */
    bool    kat_busy;             /* a KAT run is in progress (absent→false) */
    int64_t se_state;             /* ATECC608 status; -1 when absent (EPA) */
    int64_t repo_total;           /* keys in the repository; -1 when absent */
    int64_t repo_deleted;         /* logically deleted slots */
    int64_t repo_invalid;         /* slots flagged invalid */
    int64_t repo_fragmented;      /* slots awaiting compaction */
    int64_t repo_freeslots;       /* free slots remaining */
} ehem_selftest_info;

/*
 * Run the device self-test battery and read the result:
 * GET /api/system/selftest. SIDE EFFECT BY DESIGN: every call synchronously
 * re-runs the full battery (KAT, entropy, FLS) on the device — do not poll
 * this in a tight loop. The firmware accepts any valid bearer (no scope
 * check); the SDK requests "system:config".
 *
 * On success writes *out (caller frees with ehem_selftest_free) and returns
 * EHEM_OK. A response without `fls_state` is EHEM_ERR_PROTOCOL; 401 maps per
 * REQ-AUTH-003; 500 → EHEM_ERR_DEVICE.
 */
EHEM_API ehem_rc ehem_system_selftest(ehem_ctx *ctx, ehem_selftest_info **out);

/* Release a selftest result. NULL is a no-op. */
EHEM_API void ehem_selftest_free(ehem_selftest_info *info);

/* ==========================================================================
 * Device attestation material (authenticated; no firmware scope check — the
 * SDK requests "system:config").
 * implements: REQ-SYS-011
 * ========================================================================== */

/*
 * Result of ehem_system_attestation(). Two shapes, by ATECC608 state:
 *   - provisioned device (the normal case): `crt_b64` set (base64 DER device
 *     certificate — inspect with ehem_cert_inspect), csr_pem/key_b64 NULL;
 *   - fresh chip: `csr_pem` (PEM CSR) + `key_b64` (base64 DER attestation
 *     public key) set, crt_b64 NULL.
 * `genuine` is always present: a freshly-timestamped attestation token
 * proving a real ATECC608 holds the private key.
 */
typedef struct ehem_attestation_info {
    char *crt_b64;   /* base64 DER device certificate, or NULL */
    char *csr_pem;   /* PEM CSR (fresh chip), or NULL */
    char *key_b64;   /* base64 DER attestation public key (fresh chip), or NULL */
    char *genuine;   /* attestation token (always present) */
} ehem_attestation_info;

/*
 * Fetch ATECC608 attestation material: GET /api/system/config/attestation.
 * PPA-only — on an EPA build the route is absent and the device 404s →
 * EHEM_ERR_NOT_FOUND. A response without `genuine` is EHEM_ERR_PROTOCOL; a
 * secure-element I/O failure is HTTP 500 with an "atecc_N" body →
 * EHEM_ERR_DEVICE (body in ehem_last_error()->device_payload); 409 (install
 * in progress / fls_state) → EHEM_ERR_DEVICE.
 */
EHEM_API ehem_rc ehem_system_attestation(ehem_ctx *ctx,
                                         ehem_attestation_info **out);

/* Release an attestation result. NULL is a no-op. */
EHEM_API void ehem_attestation_free(ehem_attestation_info *info);

/* ==========================================================================
 * TLS recovery (attestation-authenticated cloud ceremony + config install).
 * implements: REQ-SYS-013
 * ========================================================================== */

/* Factory provisioning-cloud endpoint that issues a TLS bundle for the
 * default `my.ence.do` identity. Devices on custom domains pass their own
 * register endpoint to ehem_tls_recover(). */
#define EHEM_DEFAULT_REGISTER_URL "https://api.encedo.com/domain/register/my"

/*
 * Restore the device's TLS material from the Encedo provisioning cloud:
 * a device wipe deletes the stored TLS key + certificate, after which the
 * device serves plain HTTP only (httpsd cannot start) and
 * ehem_system_config_install_cert() cannot help — that path installs a
 * cert against an EXISTING key. This binding closes the gap:
 *
 *   1. fetch the device attestation (ehem_system_attestation) and present
 *      its `genuine` token to `register_url` (NULL →
 *      EHEM_DEFAULT_REGISTER_URL) — a cloud call, always fully
 *      TLS-verified regardless of the context's TLS mode;
 *   2. the cloud replies with a bundle {emp, key, crt, ...} in which the
 *      fresh TLS PRIVATE key is encrypted to the device's secure element
 *      (the firmware performs an ATECC ECDH against `emp` to decrypt it —
 *      the SDK relays the bundle VERBATIM and can never read the key);
 *   3. install it via POST /api/system/config {"tls": <bundle>} (scope
 *      "system:config").
 *
 * On success writes *out (the ehem_cert_install_info flags; free with
 * ehem_cert_install_free; `out` may be NULL) — `reboot_required` is
 * normally true: follow with ehem_system_reboot(), after which the device
 * serves HTTPS again. Use this against the device's http:// URL — that is
 * the state the device is in when recovery is needed.
 *
 * A cloud response that is not a JSON object carrying `crt` is
 * EHEM_ERR_PROTOCOL ("no usable bundle"); cloud/device failures map per
 * the shared path with the payload retrievable. DISRUPTIVE in effect:
 * installs key material (and the caller reboots).
 */
EHEM_API ehem_rc ehem_tls_recover(ehem_ctx *ctx, const char *register_url,
                                  ehem_cert_install_info **out);

/* ==========================================================================
 * Shutdown (authenticated, scope "system:shutdown").
 * implements: REQ-SYS-008
 * ========================================================================== */

/*
 * Stop the device's network and USB services: GET /api/system/shutdown. The
 * device answers 200, closes the connection, then stops its USB stack and
 * web-server task ~2 s later.
 *
 * WARNING: there is NO wake-up endpoint — recovery from shutdown requires a
 * PHYSICAL POWER-CYCLE of the device. This call is shipped API-complete per
 * the architecture's dangerous-operations rule; its live test is attended-
 * manual only and it must never run in unattended automation.
 *
 * As with reboot, success drops this context's entire token cache. The
 * device accepts scope "system:shutdown" or "system:config"; the SDK
 * requests the narrower "system:shutdown". Returns EHEM_OK once the device
 * has accepted the shutdown; 409 (install in progress) → EHEM_ERR_DEVICE.
 */
EHEM_API ehem_rc ehem_system_shutdown(ehem_ctx *ctx);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_SYSTEM_H */
