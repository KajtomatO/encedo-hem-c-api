/*
 * auth.h — Encedo HEM C SDK, passphrase login, session control, and the
 * ExtAuth (external-authenticator / mobile-app) surface.
 *
 * implements: REQ-AUTH-001, REQ-AUTH-002, REQ-AUTH-013 (the scope rules),
 *             REQ-AUTH-014 (scope sets, ehem_auth_prefetch)
 *
 * The HEM authenticates with a custom eJWT challenge–response: the SDK fetches
 * a per-session challenge, derives the user's X25519 keypair from the
 * passphrase (PBKDF2-HMAC-SHA256, salt = the challenge `eid`), performs ECDH
 * against the device's session key, and submits an HMAC-SHA256-signed compact
 * JWT to obtain a scoped bearer token (ARCHITECTURE.md §5).
 *
 * Session lifecycle: ehem_login() (passphrase) or ehem_login_mobile()
 * (push-confirm, REQ-AUTH-010) establish a session; ehem_logout() ends it.
 * Token acquisition itself is lazy and automatic — the authenticated
 * protocol bindings acquire and cache a token for the scope they need on
 * first use, and silently refresh it before it expires; ehem_auth_prefetch()
 * acquires one token for a whole scope set up front. There is no public
 * "get token" call for the session engine; the one deliberate exception is
 * ehem_ext_token(), where returning the minted bearer to the broker-driving
 * caller is the point.
 */
#ifndef EHEM_AUTH_H
#define EHEM_AUTH_H

#include <stdbool.h>
#include <stdint.h>

#include "ehem/ehem.h"
#include "ehem/system.h"   /* EHEM_POLICY_* (ehem_init_params.policy) */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Establish an authenticated session on `ctx` using `passphrase` (a
 * NUL-terminated UTF-8 string). This does NOT contact the device: it records
 * the credential and returns. The first authenticated call then performs the
 * challenge→derive→token exchange lazily and caches the resulting bearer token
 * for the scope it was requested for (REQ-AUTH-001, REQ-AUTH-002). Firmware
 * 1.3.x matches scopes exactly, so no other scope stands in for the one a
 * call needs: each new scope costs one login (600 000 PBKDF2 rounds plus the
 * device's >= 500 ms reply padding). To pay once for several, prefetch a
 * scope set — ehem_auth_prefetch() requests up to 8 values in one login and
 * the bearer serves every member.
 *
 * By default the passphrase is retained (as a zeroized-on-release copy) so the
 * SDK can silently re-acquire tokens for the context's lifetime. Set
 * ehem_options.no_credential_retention before ehem_ctx_create() to instead keep
 * only the acquired tokens: the passphrase is scrubbed after its first use and
 * a later token refresh fails EHEM_ERR_AUTH_EXPIRED until ehem_login() is
 * called again.
 *
 * Calling ehem_login() again re-logs-in: it drops the token cache and replaces
 * the stored credential. Returns EHEM_ERR_ARG on a NULL ctx/passphrase,
 * EHEM_ERR_NOMEM on allocation failure, otherwise EHEM_OK. Authentication
 * failures (a wrong passphrase, a device that rejects the token) surface later,
 * at the first authenticated call, not here.
 *
 * What the login exchange (GET then POST /api/auth/token) can report from
 * that first call: HTTP 401 on the POST → EHEM_ERR_AUTH_FAILED (a wrong
 * passphrase; a drifted device clock first gets one check-in + retry,
 * REQ-AUTH-004); HTTP 403 = the device RTC is not set (the trusted_ts
 * policy) → EHEM_ERR_DEVICE "device RTC not set" (http_status 403) — on the
 * challenge GET only after ONE check-in + retry (unless
 * ehem_options.no_auto_checkin), on the token POST at once (the POST has no
 * recovery of its own); HTTP 409 on either leg = the device is not
 * initialised, or busy with a software install or the post-init disk format
 * → EHEM_ERR_STATE with that detail and no check-in. When the device refuses
 * the recovery check-in itself with 409 (busy), the RTC or drift recovery
 * ends in EHEM_ERR_STATE (http_status 409, the original cause in the
 * detail); any other failed check-in keeps the 403's / 401's rc.
 */
EHEM_API ehem_rc ehem_login(ehem_ctx *ctx, const char *passphrase);

/*
 * End the session on `ctx`: zeroize and release the retained passphrase and
 * drop the entire token cache (REQ-AUTH-002). After logout, authenticated
 * calls fail (EHEM_ERR_AUTH_EXPIRED) with no network traffic until the next
 * ehem_login(). ehem_ctx_destroy() performs an implicit logout, so an explicit
 * call is only needed to end a session while keeping the context. Returns
 * EHEM_ERR_ARG on a NULL ctx, otherwise EHEM_OK (a no-op if never logged in).
 */
EHEM_API ehem_rc ehem_logout(ehem_ctx *ctx);

/*
 * Mobile login mode (REQ-AUTH-010): establish a session whose bearers are
 * acquired by PUSH CONFIRMATION on a paired phone instead of a passphrase.
 * Same lazy contract as ehem_login() — no network here. Afterwards, any
 * binding needing a token for a scope not in the cache fires one push
 * (ehem_ext_confirm machinery, all legs credential-free) and blocks up to
 * ehem_options.confirm_timeout_ms (0 → 60 s): the user's answer surfaces
 * from that binding call as success, EHEM_ERR_USER_REJECTED, or
 * EHEM_ERR_CONFIRM_TIMEOUT — the pinpad-reader UX.
 *
 * Consequences to know:
 *   - one push per acquisition: firmware 1.3.x matches scopes exactly, so no
 *     scope stands in for another and the per-KID scope keymgmt:use:<kid>
 *     has no wider form — the first use of each scope, each key's included,
 *     blocks on the phone. To ask once for several, prefetch a scope set:
 *     ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:use:<kid>") fires ONE
 *     push for up to 8 values, and the approved bearer serves every member;
 *   - a mobile bearer lives as long as the phone's authreply `exp` says —
 *     the Encedo phone app stamps 15 minutes; the device caps it at 12 h
 *     and gives 5 minutes when the authreply has none (ehem_ext_token). The
 *     900 s of a keymgmt:use:<kid> authreq is the authreq's lifetime, not
 *     the bearer's;
 *   - the minted bearers carry the authenticator kid as `sub`, so the
 *     pairing endpoints (which demand sub="U") reject them — pairing
 *     management always needs a passphrase session; the SDK fails those
 *     calls fast in mobile mode without firing a push;
 *   - mutually exclusive with ehem_login(): the last call wins and the
 *     loser's credential material is scrubbed. ehem_logout() ends either
 *     kind of session.
 */
EHEM_API ehem_rc ehem_login_mobile(ehem_ctx *ctx);

/* --------------------------------------------------------------------------
 * Scopes (REQ-AUTH-013). A bearer grants exactly the scope values it was
 * issued for: firmware 1.3.x matches a required scope EXACTLY and
 * case-sensitively (the one prefix match is storage:disk, whose disk number
 * and :ro / :rw the device reads from the value). The SDK checks every scope
 * it requests — through any authenticated binding (passphrase or mobile
 * mode), ehem_auth_prefetch(), ehem_ext_request() and
 * ehem_ext_confirm_begin() — against the
 * firmware's rules BEFORE ANY NETWORK I/O and refuses a violation with
 * EHEM_ERR_ARG, http_status 0, the offending value named in
 * ehem_last_error(). On the login (every authenticated binding in
 * passphrase mode) the device would refuse the scope only after consuming
 * the login challenge, with a 400 that counts toward its device-wide login
 * failure delay; ext/request (ehem_ext_request(), ehem_ext_confirm_begin()
 * and so mobile mode) consumes no challenge and is not delayed, so there the
 * check saves the device request it would answer with 400 and, on the
 * confirm paths, the broker session (no push fires).
 *
 *   A scope VALUE is at most 44 characters and exactly one of:
 *     - a fixed name: auth:ext:pair, system:config, system:upgrade,
 *       system:shutdown, logger:get, logger:del, keymgmt:list,
 *       keymgmt:search, keymgmt:get, keymgmt:del, keymgmt:gen, keymgmt:upd,
 *       keymgmt:imp, keymgmt:derive;
 *     - keymgmt:use:<kid> with exactly 32 hex digits, either case (the key
 *       need not exist);
 *     - storage:disk0 or storage:disk1, optionally followed by :ro or :rw
 *       (disk 2 exists only on DEBUG firmware builds and is refused).
 *   Everything else is invalid: the x509 scopes, another case
 *   (KEYMGMT:LIST), trailing data, NULL and "".
 *
 *   A scope LIST — a SCOPE SET: the device issues one token for up to 8
 *   values (REQ-AUTH-014) — is 1..8 valid values joined by exactly one ASCII
 *   space (no leading, trailing or double space), no value twice
 *   (case-sensitive), at most one storage:* value; the detail of a refused
 *   list names the offending value (the invalid member, the repeated value,
 *   the ninth value or the second storage:* value) or, for a spacing
 *   fault, the spacing rule.
 *
 * The scope parameters of ehem_auth_prefetch(), ehem_ext_request() and
 * ehem_ext_confirm_begin() take one value or a set. On the wire one value is
 * a JSON string (the 1.x bytes) and a set a JSON array of its values in the
 * given order; the token the device issues carries the same form and grants
 * every value. The SDK's token cache keeps one entry per acquired set and
 * serves a call needing any member (or several members, in any order) from
 * it until the bearer expires. A 400 the device still returns for a
 * requested scope (a target whose rules are narrower than these) is
 * EHEM_ERR_ARG with http_status 400 and the scope named in the detail.
 * -------------------------------------------------------------------------- */

/*
 * Acquire ONE bearer for a scope set up front (REQ-AUTH-014). `scopes` is
 * 1..8 values separated by single spaces under the rules of "Scopes" above
 * — e.g. "keymgmt:list keymgmt:search", or the two keys of an operation:
 * "keymgmt:use:<kid> keymgmt:use:<kid2>". The bearer is cached as one entry
 * serving every member: later calls needing any of the values (or several
 * of them, in any order) use it with no further login or push until it
 * expires (its own `exp` minus 60 s). With the exact scope matching of
 * firmware 1.3.x this is the way to fewer logins and, in mobile mode, fewer
 * phone pushes.
 *
 *   - A NULL `ctx` or `scopes`, or a grammar failure → EHEM_ERR_ARG
 *     (http_status 0, the offending value or the spacing rule named),
 *     nothing sent.
 *   - One unexpired cache entry already covers every value → EHEM_OK,
 *     nothing sent.
 *   - Otherwise ONE acquisition for the whole set — values some other entry
 *     already covers are requested again with it. Passphrase mode: one
 *     challenge GET and one token POST (the eJWT `scope` claim a JSON array
 *     for more than one value), with the check-in recoveries and outcomes of
 *     any login (ehem_login). Mobile mode: one confirmation — one push,
 *     blocking up to ehem_options.confirm_timeout_ms, confirm_notice called
 *     once with `scopes` — or EHEM_ERR_USER_REJECTED /
 *     EHEM_ERR_CONFIRM_TIMEOUT as for any mobile acquisition.
 *   - No session (never logged in, logged out, or the passphrase scrubbed
 *     under no_credential_retention) → EHEM_ERR_AUTH_EXPIRED, nothing sent.
 *
 * The bearer never crosses the API. A 401 on a later request sent with it
 * drops it for every member and re-acquires the whole set once (one login,
 * or one push). ehem_logout() and a new login drop it like every entry.
 */
EHEM_API ehem_rc ehem_auth_prefetch(ehem_ctx *ctx, const char *scopes);

/* ==========================================================================
 * Device initialisation (REQ-AUTH-011) and the Manager-compatible master
 * secret (REQ-AUTH-012). Against hosted and physical modules both are
 * verified in ATTENDED runs only (ARCHITECTURE.md §9; encedo-hem-tool's
 * init-device drives them by hand); their live tests are the disposable class
 * (tests/disposable/), which runs only on a module the run itself created
 * (REQ-TEST-007 rev 3).
 * implements: REQ-AUTH-011, REQ-AUTH-012
 * ========================================================================== */

#define EHEM_MASTER_SECRET_SIZE 32

/*
 * Generate a fresh 24-word BIP39 English mnemonic (256 bits of entropy from
 * the crypto backend's DRBG) — the master persona the way Encedo Manager
 * creates one at init. *words_out is a library-allocated, NUL-terminated string
 * of lowercase words joined by single spaces; release it with
 * ehem_mnemonic_free() (which scrubs it). The device offers NO way to rotate
 * the master key later, so the caller must keep these words. `ctx` may be NULL
 * (then no error detail is recorded). EHEM_ERR_ARG on a NULL words_out.
 */
EHEM_API ehem_rc ehem_mnemonic_generate(ehem_ctx *ctx, char **words_out);

/* Scrub and free a mnemonic from ehem_mnemonic_generate(). NULL is a no-op. */
EHEM_API void ehem_mnemonic_free(char *words);

/*
 * Derive the 32-byte master secret from a 24-word BIP39 English mnemonic
 * EXACTLY as Encedo Manager does (assets/build.js initFinal and the
 * master-passphrase prompt, assets/jsbip39_v1.js): the words are validated
 * (any whitespace between them, lowercase words from the English list, BIP39
 * checksum), the standard seed is PBKDF2-HMAC-SHA512(mnemonic, "mnemonic",
 * 2048 rounds, 64 bytes), and the secret is the Manager's `substr(1, 64)`
 * slice of that seed's hex — a nibble-shifted 32 bytes. Feed the result to
 * ehem_init_params.master_secret; it is also the master persona of any device
 * the Manager initialised from the same words. An invalid mnemonic returns
 * EHEM_ERR_ARG with the reason in ehem_last_error(ctx) (when ctx is non-NULL)
 * and writes nothing. Intermediates are zeroized; the caller owns the secret.
 */
EHEM_API ehem_rc ehem_master_secret_from_mnemonic(ehem_ctx *ctx, const char *words,
                                                  uint8_t secret[EHEM_MASTER_SECRET_SIZE]);

/*
 * Inputs for ehem_device_init(). Initialise with ehem_init_params_init() (it
 * stamps abi_size and zeroes every field — zero/NULL means "the Manager's
 * default", so the struct can grow append-only like ehem_options; 2.0.0
 * appended `policy`), then set:
 *
 *   passphrase          REQUIRED — the user persona: becomes the device's user
 *                       password (cfg.userkey = X25519 public key of the
 *                       REQ-AUTH-001 derivation, so ehem_login() with the same
 *                       passphrase works afterwards);
 *   master_secret       REQUIRED — EHEM_MASTER_SECRET_SIZE bytes, the master
 *                       persona (cfg.masterkey); signs the init JWT. From
 *                       ehem_master_secret_from_mnemonic() for Manager
 *                       compatibility, or any 32 bytes the caller keeps;
 *   user, email         REQUIRED — cfg.user (the device user label), cfg.email
 *                       (also the CSR subject e-mail); at most 63 bytes each;
 *   hostname            REQUIRED — cfg.hostname, the device FQDN (its TLS
 *                       name); at most 55 bytes;
 *   ip                  REQUIRED — cfg.ip, "A.B.C.D/prefix";
 *   storage_mode        REQUIRED — cfg.storage_mode, one of 80, 81, 83, 160,
 *                       161, 163 (low nibble Disk0: 0x0 hidden, 0x1 read-only,
 *                       0x3 writable; high nibble Disk1 crypto: 0x5 CTR, 0xA
 *                       XTS);
 *   storage_disk0size   REQUIRED (> 0) — cfg.storage_disk0size, the plain
 *                       Disk0 size in SECTORS, not bytes (above the SD card's
 *                       size the device takes the card size - 65536 sectors);
 *   origin              cfg.origin (CORS allow-list, at most 127 bytes); NULL
 *                       → "*" (Manager default);
 *   dnsd                nonzero → cfg.dnsd true; default false;
 *   no_trusted_ts,      nonzero → the corresponding cfg boolean FALSE; zero
 *   no_trusted_backend, keeps the Manager's default of true;
 *   no_allow_keysearch
 *   gen_csr             nonzero → cfg.gen_csr true (the device generates a TLS
 *                       key and returns its CSR in ehem_init_info.csr);
 *                       default false;
 *   ctx_id              cfg.ctx; default 0;
 *   policy              the device policy: EHEM_POLICY_* bits (<ehem/system.h>,
 *                       the bits ehem_config_info.policy reads back). SET ONCE
 *                       here and read-only afterwards — only a wipe and a new
 *                       init change it. EHEM_POLICY_RAW_ECDH_ENABLED: ECDH
 *                       without a hash returns the raw shared secret on every
 *                       ECDH key (without it only keys with the ECDH_RAW mode
 *                       do); EHEM_POLICY_PUBKEY_IN_SEARCH /
 *                       EHEM_POLICY_PUBKEY_IN_LIST: key search / list replies
 *                       may carry the public keys. Nonzero → cfg.policy, the
 *                       array of the set names in bit order
 *                       ("raw_ecdh_enabled", "pubkey_in_search",
 *                       "pubkey_in_list"); 0 → no cfg.policy, all three off.
 *
 * Refused with EHEM_ERR_ARG (http_status 0) before any I/O: a NULL REQUIRED
 * field, a user / email over 63, a hostname over 55 or an origin over 127
 * bytes (the device would cut them silently, and a cut host name is a wrong
 * TLS name), a storage_mode outside the six values, a storage_disk0size <= 0,
 * and a policy bit other than the three EHEM_POLICY_* ones.
 *
 * The SDK sends the nine cfg fields every firmware 1.3.x build requires,
 * ip / storage_mode / storage_disk0size / dnsd (required by a PPA; an EPA
 * ignores them — the SDK requires them from the caller in every build), ctx
 * and gen_csr. cfg.cc_mode is deliberately NOT sent: absent means 0 = CC
 * mode, every runtime self-test runs (the Manager's default; skipping
 * self-tests is an R&D setting the SDK does not offer — the device keeps it
 * for its lifetime, ehem_status_info.cc_mode reads it).
 */
typedef struct ehem_init_params {
    size_t         abi_size;            /* set by ehem_init_params_init() */
    const char    *passphrase;
    const uint8_t *master_secret;       /* EHEM_MASTER_SECRET_SIZE bytes */
    const char    *user;
    const char    *email;
    const char    *hostname;
    const char    *ip;
    int            storage_mode;
    int64_t        storage_disk0size;   /* sectors */
    const char    *origin;
    int            dnsd;
    int            no_trusted_ts;
    int            no_trusted_backend;
    int            no_allow_keysearch;
    int            gen_csr;
    int            ctx_id;
    unsigned       policy;              /* EHEM_POLICY_* bits, 0 = none (2.0) */
} ehem_init_params;

/* Zero the params and stamp abi_size. Call before setting fields. */
EHEM_API void ehem_init_params_init(ehem_init_params *params);

/* What the device returned from a successful init. Free with
 * ehem_init_info_free(). The bearer the device usually also returns (sub "U",
 * scope "system:config", 8 h) is not exposed: it is placed in the context's
 * token cache. */
typedef struct ehem_init_info {
    bool  reboot_required;   /* the hostname, IP address / netmask, Disk1 mode
                              * or Disk0 size differs from the configuration
                              * the device booted with */
    char *instanceid;        /* the new device instance UUID (always present) */
    char *csr;               /* with gen_csr: the new TLS key's CSR as base64
                              * DER PKCS#10 (version 0) — no PEM armour, passed
                              * through as the device sent it; NULL when absent */
    char *genuine;           /* fresh attestation token, NULL if absent */
} ehem_init_info;

/*
 * Personalise an UNINITIALISED device — POST /api/auth/init — the way Encedo
 * Manager's initFinal does it (REQ-AUTH-011):
 *   1. GET /api/auth/init (no auth) → challenge {exp, spk, jti, genuine, eid};
 *   2. user key: PBKDF2-HMAC-SHA256(passphrase, salt = eid, 600 000, 32 B) →
 *      X25519 keypair (REQ-AUTH-001); master key: X25519 keypair from
 *      master_secret;
 *   3. init JWT, SIGNED BY THE MASTER KEY: header
 *      {"ecdh":"x25519","alg":"HS256","typ":"JWT"}, claims {jti, aud: spk,
 *      exp: the challenge's exp, iat, iss: master public key, cfg: {...}},
 *      HMAC-SHA256 keyed with ECDH(master, spk);
 *   4. POST {"init": "<jwt>"} → {reboot_required?, instanceid, token?, csr?,
 *      genuine?} — only instanceid is required.
 * On success the context holds a passphrase session for the new user persona
 * (as if ehem_login(passphrase) had been called, same retention rule). The
 * returned "system:config" bearer is cached. A 200 WITHOUT a token (the
 * device could not build one — it IS initialised) is still EHEM_OK: nothing
 * is cached, and the next authenticated call logs in with the passphrase.
 *
 * After the reply a PPA formats its disks in the background: until that ends
 * every endpoint except ehem_system_status() and ehem_system_version()
 * answers 409 (EHEM_ERR_STATE) — the login and the config writes included.
 * This call does not wait: poll ehem_system_status() until `format` reads
 * "done" before the next call. The cached bearer stays valid meanwhile, so
 * after the format a config write (e.g. ehem_system_config_install_cert)
 * needs no login round-trip — when the reply carried a bearer.
 *
 * Device outcomes, each with a plain-language ehem_last_error() detail
 * (http_status = the device's status, the rc the device table's):
 *   - 403 on either leg → EHEM_ERR_DEVICE "device RTC not set - run a
 *     check-in first": run ehem_system_checkin() — this call does NOT check
 *     in by itself;
 *   - 409 on either leg (already initialised, busy, or a self-test failure
 *     state) → EHEM_ERR_STATE. The SDK then sends ONE unauthenticated
 *     GET /api/system/status and names the cause: "device already
 *     initialised" (only ehem_system_wipeout() and a new init change it),
 *     followed by "; its disks are still being formatted - poll
 *     ehem_system_status until format is done" while the post-init format
 *     runs (e.g. a retry after an init whose reply was lost); "busy
 *     formatting the disks" (an uninitialised device reporting a running
 *     format — firmware 1.3.1 does not: it formats only an initialised
 *     device); "self-test failure state (fls_state 0x..)"; or — when the
 *     status shows none of them or cannot be read — "already initialised,
 *     busy, or in a self-test failure state". The probe never changes the
 *     rc;
 *   - 406 on the commit → EHEM_ERR_DEVICE: writing the configuration to flash
 *     failed and the device stays uninitialised — repeat the call (it fetches
 *     a new challenge), before any reboot (the device's backup copy may hold
 *     the refused configuration and be restored at the next boot);
 *   - 500 on the commit → EHEM_ERR_DEVICE: the device may already be
 *     initialised — check ehem_system_status() (an initialised device has
 *     no `inited` member, has_inited false) before retrying; 500 on the
 *     challenge: it could not be built, retry;
 *   - 401 on the commit → EHEM_ERR_AUTH_FAILED (the init JWT or its jti was
 *     rejected);
 *   - 400 on the commit → EHEM_ERR_ARG, http_status 400 (a cfg field is
 *     missing or failed validation).
 * A refused init (400 / 406) writes nothing and the device restores its
 * running configuration; a reply without instanceid is EHEM_ERR_PROTOCOL.
 * A wiped device has no TLS material: create the context with its http://
 * URL, then restore HTTPS with ehem_tls_recover() after the init (and the
 * format), and reboot if reboot_required. masterkey cannot be rotated later —
 * only a wipe + re-init changes it. Secret intermediates are zeroized; the
 * master secret is never retained. `out` may be NULL when the reply details
 * are not needed.
 */
EHEM_API ehem_rc ehem_device_init(ehem_ctx *ctx, const ehem_init_params *params,
                                  ehem_init_info **out);

/* Release an init result. NULL is a no-op. */
EHEM_API void ehem_init_info_free(ehem_init_info *info);

/* --------------------------------------------------------------------------
 * ExtAuth pairing (REQ-AUTH-006) — register an external authenticator
 * (typically the Encedo mobile app) with the device.
 *
 * Three endpoints, all authenticated with the scope "auth:ext:pair" (the
 * device matches it EXACTLY — "auth:ext:pair" or "system:config", nothing
 * that merely starts with either) and requiring a passphrase session
 * (`sub`="U" — a mobile-acquired bearer carries the authenticator kid as
 * `sub` and is rejected by these endpoints):
 *
 *   init      the device emits an opaque `request` JWT bound to a
 *             counterparty ephemeral key; the caller forwards it out-of-band
 *             (QR / cloud broker) to the authenticator.
 *   validate  the caller uploads the authenticator's countersigned `reply`;
 *             the device imports the authenticator's Curve25519 public key
 *             into its key repository (descriptor "EXTAID" + the decoded
 *             pid) and returns the new `kid` plus a confirmation `code`
 *             (HMAC-SHA256 of the reply, keyed with ECDH(EIDkey, the
 *             reply's `epk`)) for the authenticator to verify acceptance.
 *   mac       stateless liveness/identity proof toward an already-known
 *             counterparty: a fresh nonce and HMAC-SHA256(nonce,
 *             key=ECDH(EIDkey, epk)). Nothing is stored or consumed
 *             device-side; replay rejection is the counterparty's job.
 *
 * Pairing itself has no cap: ext/validate pairs as many authenticators as the
 * key storage holds, but a login request (ehem_ext_request) seals its scope
 * only for the FIRST 8 pairings the device finds, so a ninth one is never
 * offered a login. Re-pairing an identical authenticator public key is
 * refused with HTTP 409 → EHEM_ERR_STATE (the repository keeps one copy).
 * Unpairing is ordinary key removal: ehem_key_delete() with the returned kid
 * (a pairing record is a CURVE25519 key whose descr is "EXTAID" + the pid;
 * ehem_key_get() returns that descr).
 *
 * All base64 parameters/fields use STANDARD base64 (padded), not base64url.
 * The 32-byte inputs (`epk_b64`, `pid_b64`) must be STRICT standard base64,
 * the form firmware 1.3.x accepts: exactly 44 characters of the standard
 * alphabet ending in one '=', canonical (re-encoding the 32 decoded bytes
 * gives the same string), no whitespace. Anything else — the unpadded
 * 43-character form, a URL-safe '-' / '_', a non-canonical last character —
 * is EHEM_ERR_ARG (http_status 0) before any network I/O.
 *
 * Device preconditions of all three, before the bearer is checked: no
 * self-test failure state, initialised, not busy (a software install or the
 * post-init disk format) — else HTTP 409 → EHEM_ERR_STATE. 401 / 403 map
 * per REQ-AUTH-003 (403 = scope or role → EHEM_ERR_SCOPE_DENIED; these three
 * check no clock).
 * -------------------------------------------------------------------------- */

/* Result of ehem_ext_init(). */
typedef struct ehem_ext_init_info {
    char *request;   /* opaque JWT to forward to the authenticator */
    char *eid;       /* device EncedoID: base64 Curve25519 public key */
} ehem_ext_init_info;

/*
 * Begin pairing: POST /api/auth/ext/init. `epk_b64` is the counterparty's
 * ephemeral Curve25519 public key — strict standard base64 of exactly 32
 * bytes (above), validated client-side (EHEM_ERR_ARG, no network I/O). The
 * device itself refuses an `epk` that is no valid X25519 key or a low-order
 * point with HTTP 400 → EHEM_ERR_ARG, http_status 400. No device state
 * changes on this call. On success writes *out (free with
 * ehem_ext_init_free). 409 = self-test failure state, not initialised or
 * busy → EHEM_ERR_STATE.
 */
EHEM_API ehem_rc ehem_ext_init(ehem_ctx *ctx, const char *epk_b64,
                               ehem_ext_init_info **out);

/* Release an init result. NULL is a no-op. */
EHEM_API void ehem_ext_init_free(ehem_ext_init_info *info);

/* Result of ehem_ext_validate(). */
typedef struct ehem_ext_validate_info {
    char *kid;    /* hex key id of the imported authenticator key */
    char *code;   /* base64 confirmation code to forward to the authenticator */
} ehem_ext_validate_info;

/*
 * Finalise pairing: POST /api/auth/ext/validate. `pid_b64` is the pairing id
 * — strict standard base64 of EXACTLY 32 bytes (above; validated
 * client-side, EHEM_ERR_ARG with no network I/O): the device stores the
 * decoded pid as the descriptor suffix. `reply_jwt` is the authenticator's
 * countersigned reply: it echoes the request's `jti` (single use, within
 * 24 h — a fresh init is needed after that), names the authenticator public
 * key as `iss`, a `label` of 1..64 printable ASCII characters (0x20..0x7E;
 * it becomes the key label) and the confirmation `epk`. Outcomes beyond the
 * pairing trio's common ones (above), each with its causes in the
 * ehem_last_error() detail:
 *   401  the reply JWT (signature, alg, exp, nbf) or its jti (unknown, spent,
 *        older than 24 h — start again with ehem_ext_init) →
 *        EHEM_ERR_AUTH_FAILED. An empty 401 can also mean a stale bearer, so
 *        the SDK first drops the bearer, logs in again and resends the same
 *        reply once (REQ-AUTH-003); the detail of a 401 that remains names
 *        the reply;
 *   409  this authenticator key is already paired, the key storage is full
 *        or not ready, or the device is busy / not initialised / in a
 *        self-test failure state → EHEM_ERR_STATE (no key is created);
 *   406  storing the authenticator key failed (flash write or repository
 *        read) → EHEM_ERR_DEVICE;
 *   400  the reply was rejected — pid, label, epk claim or authenticator key
 *        → EHEM_ERR_ARG, http_status 400. A low-order `epk` claim is found
 *        only AFTER the key was stored: the pairing then exists without an
 *        audit record. The SDK deletes nothing on its own — search the
 *        EXTAID keys (ehem_key_search, descr prefix "EXTAID") and remove the
 *        stray pairing with ehem_key_delete();
 *   500  → EHEM_ERR_DEVICE; the key may already be stored (check as above).
 * There is no pairing cap here (see above: only the first 8 pairings are
 * offered at login).
 */
EHEM_API ehem_rc ehem_ext_validate(ehem_ctx *ctx, const char *pid_b64,
                                   const char *reply_jwt,
                                   ehem_ext_validate_info **out);

/* Release a validate result. NULL is a no-op. */
EHEM_API void ehem_ext_validate_free(ehem_ext_validate_info *info);

/* Result of ehem_ext_mac(). */
typedef struct ehem_ext_mac_info {
    char *nonce;   /* base64 32-byte time nonce */
    char *mac;     /* base64 HMAC-SHA256(nonce, key=ECDH(EIDkey, epk)) */
    char *eid;     /* device EncedoID: base64 Curve25519 public key */
} ehem_ext_mac_info;

/*
 * Liveness/identity proof: POST /api/auth/ext/mac. `epk_b64` as in
 * ehem_ext_init() (strict base64 of 32 bytes, checked client-side). The
 * device answers an `epk` that is no importable X25519 key with HTTP 400 →
 * EHEM_ERR_ARG (http_status 400), and a low-order point with 500 →
 * EHEM_ERR_DEVICE; 409 as for init → EHEM_ERR_STATE. On success writes *out
 * (free with ehem_ext_mac_free).
 */
EHEM_API ehem_rc ehem_ext_mac(ehem_ctx *ctx, const char *epk_b64,
                              ehem_ext_mac_info **out);

/* Release a mac result. NULL is a no-op. */
EHEM_API void ehem_ext_mac_free(ehem_ext_mac_info *info);

/* --------------------------------------------------------------------------
 * ExtAuth login (REQ-AUTH-007) — the push-confirm bearer issuance pair.
 *
 * Both endpoints are UNAUTHENTICATED by design (no Bearer parsed): security
 * comes from the ECDH-keyed JWTs. Device preconditions, checked in order:
 * RTC set (else HTTP 403 — the SDK reacts with ONE automatic check-in +
 * retry per call, the REQ-AUTH-004 recovery pattern keyed on 403, unless
 * ehem_options.no_auto_checkin; a 403 that stands — recovery off, check-in
 * failed, or a second 403 — is EHEM_ERR_DEVICE "device RTC not set",
 * http_status 403, except that a check-in the device refuses with 409
 * (busy) ends the call in EHEM_ERR_STATE, http_status 409), initialised, not
 * busy and failure-state clear (else 409 → EHEM_ERR_STATE, no check-in).
 *
 * Unlike the passphrase flow — where a bearer never crosses the public API —
 * ehem_ext_token() RETURNS the issued bearer: the caller (typically the
 * confirm engine, REQ-AUTH-009, or a consumer driving its own broker) is the
 * one holding the conversation with the authenticator.
 * -------------------------------------------------------------------------- */

/* Result of ehem_ext_request(). */
typedef struct ehem_ext_request_info {
    char *authreq;   /* JWT for the broker/authenticators (opaque to the SDK) */
    char *epk;       /* the caller's epk echoed back (standard base64) */
} ehem_ext_request_info;

/*
 * Ask the device for an `authreq` every paired authenticator can decrypt:
 * POST /api/auth/ext/request. `epk_b64` — a one-shot transport public key
 * (strict standard base64 of exactly 32 bytes, as for the pairing trio,
 * validated client-side; it need not match any paired authenticator — the
 * device itself refuses one that is no valid X25519 key or a low-order point
 * with 400). `scope` — the scope the resulting token shall have: one value
 * or a set of up to 8 values separated by single spaces, under the rules of
 * "Scopes" above (an invalid one is EHEM_ERR_ARG with no network I/O). The
 * body carries a JSON string for one value and a JSON array for a set; the
 * device seals the values joined by single spaces, so every authenticator
 * is asked once for the whole set. `ctx_str` (1..64 BYTES) and `note` (1..128 BYTES)
 * are optional (NULL to omit); the limits count UTF-8 bytes, not characters,
 * so a ctx of multi-byte characters holds fewer than 64 of them. Out of range
 * is a device 400 on firmware 1.3.x, refused here first with EHEM_ERR_ARG
 * (http_status 0, no network I/O). A device 400 after these checks (the
 * scope on a narrower target, or the epk) is EHEM_ERR_ARG with http_status
 * 400, the detail naming both.
 *
 * `ctx_str` is BOUND into the authreq: the device mixes it into the MAC of
 * the authreq's `jti`, so the authreply must carry exactly this ctx — or
 * none when NULL was passed — or ext/token refuses it (below); the issued
 * bearer carries it as its `ctx` claim. `note` is one-way display text for
 * the authenticator UI (not echoed, not checked).
 *
 * Firmware facts (1.3.1): the authreq's `exp` is `iat` + 3600 s — or
 * `iat` + 900 s when the scope's first "keymgmt:use:<32-hex-kid>" value
 * names an existing key; then "#<base64 {type, label}>" is appended to the
 * sealed scope so the phone can show which key. That is the AUTHREQ's
 * lifetime, which the device does not itself enforce at ext/token (the jti
 * window there is 24 h) — not the bearer's (see ehem_ext_token). The
 * authreq's `scope` claim is an OBJECT with one encrypted entry per paired
 * authenticator among the first 8 the device finds (possibly empty — zero
 * pairings still return 200; /ext/token then has nothing to accept). A
 * request-body `exp` field is IGNORED by the firmware (the hem-api-tester
 * sends one to no effect) — the SDK does not offer it.
 */
EHEM_API ehem_rc ehem_ext_request(ehem_ctx *ctx, const char *epk_b64,
                                  const char *scope, const char *ctx_str,
                                  const char *note,
                                  ehem_ext_request_info **out);

/* Release a request result. NULL is a no-op. */
EHEM_API void ehem_ext_request_free(ehem_ext_request_info *info);

/*
 * Exchange an authenticator's countersigned `authreply` for a bearer:
 * POST /api/auth/ext/token. On success *token_out is the issued bearer JWT
 * (free with ehem_ext_token_free): `sub` = base64 of the approving
 * authenticator's kid (NOT "U"/"M"), `scope` = the approved scope with any
 * "#"-metadata stripped (a JSON string for one value, an array for more),
 * `ctx` = the one the request named. The bearer's
 * `exp` is the authreply's `exp` claim capped at now + 12 h (not by the
 * authreq's lifetime); an authreply without `exp` (or with a non-number or
 * exactly -1) gives now + 5 min; any other value <= 0 is expired (401). On
 * the wire it is indistinguishable from a password-login bearer. The device
 * does not compare the approved scope with the requested one; it must only
 * pass the scope rules. One authreq yields one token: the first accepted
 * authreply spends its nonce.
 *
 * 401 and 406 both map to EHEM_ERR_AUTH_FAILED — a documented remap of the
 * device table's 406 → EHEM_ERR_DEVICE (here 406 means "reply not
 * acceptable") — with the distinction in the error detail:
 *   401  the JWT (signature, alg, exp, nbf), the nonce (spent, older than
 *        24 h) or a `ctx` that differs from the request's — missing, added,
 *        another value. A ctx mismatch (like a bad signature) does NOT
 *        consume the nonce, so the right authreply still redeems;
 *   406  unknown authenticator (pid), `iss` not the paired key, a failed
 *        agreement, an unsupported scheme or a scope ciphertext that fails
 *        to decrypt / authenticate, or an approved scope that breaks the
 *        scope rules (REQ-AUTH-013) — the later causes spend the nonce.
 * 500 (the device could not issue the token) → EHEM_ERR_DEVICE. Every reply
 * after the device parsed the body (401, 406, 500, 200) is padded to at
 * least 500 ms, 1500 ms after more than 3 failures (a device-wide counter of
 * its own, separate from the passphrase login's).
 */
EHEM_API ehem_rc ehem_ext_token(ehem_ctx *ctx, const char *authreply_jwt,
                                char **token_out);

/* Release a token returned by ehem_ext_token, zeroized first (a bearer).
 * NULL is a no-op. */
EHEM_API void ehem_ext_token_free(char *token);

/* --------------------------------------------------------------------------
 * Notification-broker client (REQ-AUTH-008) — the cloud legs that carry the
 * ExtAuth flows to and from phones: `session` (ephemeral key), the
 * registration triple (pairing via QR), and the event pair (push-confirm
 * login).
 *
 * NO documentation exists for this API — every shape here is reconstructed
 * from the Encedo Manager and hem-api-tester and pinned by live probes
 * (broker behavior can change server-side at any time; failures preserve
 * the broker payload in ehem_last_error). All calls are unauthenticated,
 * ALWAYS fully TLS-verified regardless of the context's device trust mode,
 * and take `notify_url` as the broker base (NULL → EHEM_DEFAULT_NOTIFY_URL,
 * the REQ-SYS-013 register_url precedent).
 *
 * The polling calls surface "still pending" (HTTP 202) as EHEM_OK with the
 * result's `pending` flag set — polling cadence and deadlines are the
 * caller's (or the confirm engine's, REQ-AUTH-009); these bindings never
 * sleep.
 * -------------------------------------------------------------------------- */

#define EHEM_DEFAULT_NOTIFY_URL "https://api.encedo.com/notify"

/*
 * Obtain a broker ephemeral Curve25519 public key for one exchange:
 * POST /session {"eid": …} when `eid_b64` is given (the pairing flow — the
 * caller is authenticated device-side and knows the eid), or a bodyless GET
 * when `eid_b64` is NULL (the login flow — deliberately credential-free).
 * On success *epk_out is the base64 key (free with ehem_notify_string_free).
 */
EHEM_API ehem_rc ehem_notify_session(ehem_ctx *ctx, const char *notify_url,
                                     const char *eid_b64, char **epk_out);

/* Result of ehem_notify_register_init(). */
typedef struct ehem_notify_register_info {
    char *rid;    /* registration id — poll register/check with it */
    char *link;   /* URL the phone app fetches (the QR payload's `link`) */
} ehem_notify_register_info;

/*
 * Start a registration at the broker: POST /register/init with the device's
 * `eid` and `request` (from ehem_ext_init) and the broker `epk` (from
 * ehem_notify_session). The returned `link` goes into the QR payload the
 * phone scans — ehem_ext_qr_payload() composes it; rendering it is the
 * caller's (hem-tool's `ext pair` puts it behind a terminal QR — encedo-hem-tool,
 * its REQ-TOOL-016).
 */
EHEM_API ehem_rc ehem_notify_register_init(ehem_ctx *ctx,
                                           const char *notify_url,
                                           const char *epk_b64,
                                           const char *eid_b64,
                                           const char *request_jwt,
                                           ehem_notify_register_info **out);

/* Release a register-init result. NULL is a no-op. */
EHEM_API void ehem_notify_register_info_free(ehem_notify_register_info *info);

/*
 * Compose the pairing QR payload the Encedo phone app scans: the JSON object
 *   {"link":…,"hash":…,"user":…,"email":…,"hostname":…}
 * — those keys in that order, compact — where `hash` is the standard base64
 * (padded, 44 chars) of SHA-256 over the bytes of `request_jwt` exactly as
 * ehem_ext_init() returned it. The phone fetches `link`, hashes the request
 * the broker serves and compares: a payload whose hash does not match is
 * refused ("the pairing link served a different request than the code
 * promised"). Byte-compatible with Encedo Manager (assets/build.js,
 * pairdeviceNow) and hem-sdk-js. `user`, `email` and `hostname` are the
 * device's config values (ehem_config_info); NULL → "". No context, no
 * network, no ehem_global_init() needed: EHEM_ERR_ARG on a NULL
 * link/request_jwt/json_out, EHEM_ERR_NOMEM on allocation failure. *json_out
 * is a NUL-terminated string to free with ehem_notify_string_free().
 */
EHEM_API ehem_rc ehem_ext_qr_payload(const char *link, const char *request_jwt,
                                     const char *user, const char *email,
                                     const char *hostname, char **json_out);

/* Result of ehem_notify_register_check(). */
typedef struct ehem_notify_pairing_reply {
    int   pending;   /* nonzero: the phone has not completed its side (202) */
    char *pid;       /* set when !pending: forward to ehem_ext_validate */
    char *reply;     /* set when !pending: forward to ehem_ext_validate */
} ehem_notify_pairing_reply;

/*
 * Poll one registration: GET /register/check/<rid>. 202 → EHEM_OK with
 * `pending` set; 200 → EHEM_OK with the `{pid, reply}` the phone produced.
 */
EHEM_API ehem_rc ehem_notify_register_check(ehem_ctx *ctx,
                                            const char *notify_url,
                                            const char *rid,
                                            ehem_notify_pairing_reply **out);

/* Release a register-check result. NULL is a no-op. */
EHEM_API void ehem_notify_pairing_reply_free(ehem_notify_pairing_reply *r);

/*
 * Complete a registration at the broker: POST /register/finalise/<rid> with
 * the device's /ext/validate result passed through VERBATIM ({"kid","code"}
 * — the phone verifies `code` to learn the device accepted it).
 */
EHEM_API ehem_rc ehem_notify_register_finalise(ehem_ctx *ctx,
                                               const char *notify_url,
                                               const char *rid,
                                               const char *kid_hex,
                                               const char *code_b64);

/*
 * Push a confirmation request to every paired phone: POST /event/new with
 * the device's /ext/request result passed through VERBATIM ({"authreq",
 * "epk"}). On success *eventid_out names the event for polling (free with
 * ehem_notify_string_free). NEVER call this casually against a device whose
 * owner has a real phone paired — it rings it (REQ-TEST-006 gates live
 * tests accordingly).
 */
EHEM_API ehem_rc ehem_notify_event_new(ehem_ctx *ctx, const char *notify_url,
                                       const char *authreq_jwt,
                                       const char *epk_b64,
                                       char **eventid_out);

/* Result of ehem_notify_event_check(). Exactly one of the three states:
 * pending, denied, or approved (authreply set). */
typedef struct ehem_notify_event_result {
    int   pending;     /* 202: no answer yet */
    int   denied;      /* 200 with `deny` set: rejected on the phone — the
                        * app sends NO authreply on deny (tester T-6 note) */
    char *authreply;   /* 200 approved: forward to ehem_ext_token */
} ehem_notify_event_result;

/*
 * Poll one event: GET /event/check/<eventid>. 202 → pending; 200 with
 * `deny` → denied; 200 with `authreply` → approved. A 200 carrying neither
 * is EHEM_ERR_PROTOCOL (an unknown broker shape — recorded with the body).
 */
EHEM_API ehem_rc ehem_notify_event_check(ehem_ctx *ctx,
                                         const char *notify_url,
                                         const char *eventid,
                                         ehem_notify_event_result **out);

/* Release an event-check result. NULL is a no-op. */
EHEM_API void ehem_notify_event_result_free(ehem_notify_event_result *r);

/* Release a string returned by this family (session epk, event id).
 * NULL is a no-op. */
EHEM_API void ehem_notify_string_free(char *s);

/* --------------------------------------------------------------------------
 * Mobile confirmation engine (REQ-AUTH-009) — one push-confirm acquisition
 * as a pollable state machine, with a blocking wrapper on top.
 *
 *   begin  fires the push: broker session (credential-free GET) →
 *          /ext/request → broker event/new. Three network legs, no waiting.
 *   poll   ONE broker event/check. Never sleeps, applies no deadline —
 *          cadence and deadlines belong to the caller or to wait().
 *          Terminal outcomes: approved (the authreply is redeemed via
 *          /ext/token and the bearer lands in the ordinary token cache
 *          under the requested value or set, so the next binding call for
 *          `scope` — or for any member of the set — just works) —
 *          or EHEM_ERR_USER_REJECTED (denied on the phone; no token call).
 *          Transport/broker errors are returned but are NOT terminal — a
 *          flaky poll may simply be retried.
 *   wait   poll at a bounded interval (default 5 s) until terminal or
 *          `timeout_ms` elapses → EHEM_ERR_CONFIRM_TIMEOUT. A timeout does
 *          not invalidate the handle: the caller may resume waiting or
 *          cancel. A push answered on the phone after the caller gave up
 *          has no effect — /ext/token is never called.
 *   cancel frees the handle; no network (the broker event simply expires
 *          with the authreq). Safe in every state; the handle is
 *          single-use.
 *
 * The whole flow is credential-free by construction — this is HOW a context
 * with no passphrase obtains bearers (see ehem_login_mobile, REQ-AUTH-010).
 * -------------------------------------------------------------------------- */

/* An in-progress confirmation (opaque). */
typedef struct ehem_ext_confirm ehem_ext_confirm;

typedef enum ehem_confirm_status {
    EHEM_CONFIRM_PENDING = 0,   /* no answer from the phone yet */
    EHEM_CONFIRM_APPROVED       /* approved; bearer acquired and cached */
} ehem_confirm_status;

/*
 * Fire a push asking every paired authenticator to approve `scope` — one
 * value or a set of up to 8 space-separated values under the rules of
 * "Scopes" above (a set is ONE push for all of its values, sent as a JSON
 * array on ext/request, and the approval is cached as one entry serving
 * every member); an invalid one is EHEM_ERR_ARG before any leg (no broker
 * session, no device request, no push). The confirm_notice hook receives
 * `scope` as given. `notify_url` NULL → EHEM_DEFAULT_NOTIFY_URL; `ctx_str`/`note` as in
 * ehem_ext_request (1..64 / 1..128 bytes, NULL to omit; out of range is
 * EHEM_ERR_ARG before any leg, like an invalid scope; the phone shows
 * `note`; `ctx_str` is bound into the authreq and copied into the token). On
 * success *out is the in-progress handle. Remember the firmware scope
 * rewrite: a `keymgmt:use:<kid>` scope shows the key's label on the phone and
 * gives the authreq a 15-minute lifetime; the bearer's lifetime is the one
 * the phone's authreply names, capped by the device at 12 h (ehem_ext_token).
 */
EHEM_API ehem_rc ehem_ext_confirm_begin(ehem_ctx *ctx, const char *notify_url,
                                        const char *scope,
                                        const char *ctx_str, const char *note,
                                        ehem_ext_confirm **out);

/*
 * One poll. EHEM_OK + *status_out = PENDING (ask again later) or APPROVED
 * (bearer cached under the begin() value or set — terminal). EHEM_ERR_USER_REJECTED
 * = denied on the phone (terminal). Other errors: the poll failed but the
 * confirmation is still live — retry or cancel. Polling a terminal handle is
 * EHEM_ERR_ARG.
 */
EHEM_API ehem_rc ehem_ext_confirm_poll(ehem_ctx *ctx, ehem_ext_confirm *c,
                                       ehem_confirm_status *status_out);

/*
 * Block until the confirmation resolves or `timeout_ms` (> 0) elapses:
 * EHEM_OK (approved + cached), EHEM_ERR_USER_REJECTED, or
 * EHEM_ERR_CONFIRM_TIMEOUT (handle stays valid). A timeout shorter than one
 * poll interval still polls at least once. Any other error aborts the wait
 * (the handle stays valid for a retry).
 */
EHEM_API ehem_rc ehem_ext_confirm_wait(ehem_ctx *ctx, ehem_ext_confirm *c,
                                       long timeout_ms);

/* Free a confirmation handle in any state. NULL is a no-op. */
EHEM_API void ehem_ext_confirm_cancel(ehem_ext_confirm *c);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_AUTH_H */
