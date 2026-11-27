---
id: STEP-M14-260
title: "Attestation 1.3.1 and the logger-key challenge — GET attestation on every build with csr_b64 (base64 DER) and the raw r||s genuine token, ehem_system_attestation_nonce (32..64 B challenge, prefix checked), ehem_system_attest (POST: the JWT verbatim + decoded header / payload, PoP arguments passed through), ehem_logger_key_challenge (echo checked)"
milestone: M14
implements: ["REQ-SYS-011", "REQ-SYS-018", "REQ-SYS-019", "REQ-SYS-020"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-080", "STEP-M14-180", "STEP-M14-200"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the attestation bindings follow firmware 1.3.1 and gain the
challenge forms (D17). `ehem_system_attestation` documents the 1.3.1 shapes
(all builds; EPA since DEV-505) and renames `csr_pem` to `csr_b64` (it is
base64 DER, as it already was on 1.2.2). `ehem_system_attestation_nonce`
binds the genuine token to a caller challenge of 32..64 bytes and checks
that the token starts with it. `ehem_system_attest` wraps `POST
/api/system/config/attestation`: it sends the verifier's nonce and `aud`, an
optional `kid` with an optional proof-of-possession argument chosen by a
method enum, and returns the attestation JWT verbatim with its decoded header
and payload JSON text — no local verification (BACKLOG item 13).
`ehem_logger_key_challenge` has the device sign a caller challenge with its
log key and checks the echo; `ehem_logger_key_verify` (STEP-M14-180) checks
the signature.

**Notes:**

*Device facts* —
- `GET /api/system/config/attestation` (OAS 398-400, 2561-2689; reply
  SystemAttestationGetReply 10707-10744): all builds — PPA `crt`
  (provisioned) or `csr` + `key` (fresh chip; DIAG always both), EPA `crt`
  (att.crt matched) or `csr`, never `key`, 409 without the EPA attestation key;
  `csr` = standard base64 of a DER PKCS#10 v1 (not PEM; 1.2.2 too — the
  study's check of 1.2.2 `atecc608a_gen_csr`); `genuine` = `<SKID>.<TS>.<SIG>`,
  SIG = raw r‖s (64 B) over SHA-256 of the TS string (OAS 2614-2619; DEV-484,
  was DER); access: initialised any token, not initialised none, TLS not
  required; check order 401 → 409 (busy incl. disk format, or FLS) → 500
  (PPA tags `atecc_1` … `atecc_5` in the body) / EPA 409 (OAS 2603-2608,
  2646-2689). The SDK keeps requesting `system:config` (D11).
- `GET /api/system/config/attestation/{nonce}` (DEV-474; OAS 2891-2966;
  parameter SystemAttestationNonce 8993-9006): same handler and reply;
  `genuine` = `<nonce>.<SKID>.<TS>.<SIG>` with the nonce exactly as sent and SIG
  over SHA-256(`<nonce>.<SKID>.<TS>`); nonce = base64url without padding,
  32..64 B decoded (43..86 chars), the whole path remainder; invalid → 400
  after 401 / 409; provisioning refuses nonce-bound tokens (≥ 166 chars).
- `POST /api/system/config/attestation` (OAS 2690-2890; body
  SystemAttestationPostBody 10745-10782, PopArgs 10784-10819, reply
  10821-10832, JWT header / payload 10834-11131): body {nonce (standard base64,
  32..64 B), aud (1..64 printable ASCII), kid?, include_metadata?, pop_args?};
  reply `{attestation}` = compact JWS, `typ` `encedo-attest+jwt`, ES256 raw r‖s.
  Access (OAS 2707-2717): initialised any token; not initialised no token and
  no `kid` (kid → 403); with `kid` a token with exactly `keymgmt:use:<kid>` as
  sent, `sub` not M, and TLS (418 over plain HTTP); not during install /
  disk format; FLS must be 0. PoP (OAS 2734-2761): `pop_args` `{}` =
  signature (ExDSA / EdDSA / ML-DSA keys), `verifier_eph_pub` = ECDH-MAC (ECDH
  keys), `ciphertext` = KEM-MAC (ML-KEM), `enc` = HPKE export (HPKE-mode keys);
  canonical inputs OAS 2762-2774. Errors: 400 fields / PoP mismatch, 403 (not
  audited), 409 busy / FLS / EPA without key, 418, 500 incl. `atecc_6`
  (OAS 2820-2890).
- `GET /api/logger/key/{nonce}` (DEV-501; OAS 8047-8085; parameter
  LoggerKeyNonce 9050-9063): the device signs the caller's 32..64-byte
  challenge (base64url without padding in the path) after the label, and
  echoes it in `nonce` as standard base64; check order 409 → 401 → 403
  (`logger:get`) → 400; all builds; TLS not required.

*Public API (D17)* —
- `include/ehem/system.h`: `ehem_attestation_info` — `char *csr_pem` renamed
  `char *csr_b64` (base64 DER PKCS#10, NULL when absent).
  `#define EHEM_ATTEST_NONCE_MIN 32`, `#define EHEM_ATTEST_NONCE_MAX 64`;
  `EHEM_API ehem_rc ehem_system_attestation_nonce(ehem_ctx *ctx, const uint8_t
  *nonce, size_t nonce_len, ehem_attestation_info **out);`
- `typedef enum ehem_attest_pop { EHEM_ATTEST_POP_NONE = 0,
  EHEM_ATTEST_POP_SIGNATURE, EHEM_ATTEST_POP_ECDH, EHEM_ATTEST_POP_KEM,
  EHEM_ATTEST_POP_HPKE } ehem_attest_pop;`
  `typedef struct ehem_attest_params { size_t abi_size; const uint8_t *nonce;
  size_t nonce_len; const char *aud; const char *kid; bool include_metadata;
  ehem_attest_pop pop; const uint8_t *pop_arg; size_t pop_arg_len; }
  ehem_attest_params;` `EHEM_API void ehem_attest_params_init(ehem_attest_params
  *p);` `typedef struct ehem_attest_token { char *jwt; char *header_json; char
  *payload_json; } ehem_attest_token;` `EHEM_API ehem_rc
  ehem_system_attest(ehem_ctx *ctx, const ehem_attest_params *p,
  ehem_attest_token **out);` `EHEM_API void
  ehem_attest_token_free(ehem_attest_token *t);`
- `include/ehem/logger.h`: `EHEM_API ehem_rc ehem_logger_key_challenge(ehem_ctx
  *ctx, const uint8_t *challenge, size_t len, ehem_logger_key_info **out);`
  (len 32..`EHEM_LOGGER_NONCE_MAX`, the struct widened in STEP-M14-180).

*Code* —
- `src/proto_system.c` `ehem_system_attestation` (:879-927): the field rename;
  statuses through the table (409 → STATE, 500 → DEVICE with the tag in
  `device_payload`); the "PPA-only — EPA 404" doc (system.h:388-395) goes.
  `implements: REQ-SYS-011`.
- `ehem_system_attestation_nonce`: NULL ctx / nonce / out or nonce_len outside
  32..64 → ARG with no I/O; path `/api/system/config/attestation/<base64url,
  unpadded>` (`ehem_b64url_encode`, `src/ejwt.h:35`); the reply parsed like
  the GET; `genuine` must begin with `<the sent base64url>.` and have four
  non-empty dot-separated segments (else PROTOCOL "genuine token is not bound
  to the sent nonce", `*out` NULL). Scope `system:config`; 409 → STATE, 400 →
  ARG, 500 `atecc_N` → DEVICE with the tag. `implements: REQ-SYS-018`.
- `ehem_system_attest`: ARG with no I/O (and no token request) for NULL ctx /
  params / out / nonce / aud, a short `abi_size`, nonce outside 32..64, aud
  empty / over 64 / outside 0x20..0x7E, kid not 32 hex, an unknown pop value,
  a pop method other than NONE without kid, SIGNATURE with a pop_arg,
  ECDH / KEM / HPKE without one (ECDH ≤ 70 B, the others ≤ 1568 B decoded),
  include_metadata without kid (the device would ignore it), and `kid` on an
  `http://` context (the device's 418 — checked here, before any token, since
  STEP-M14-030's pre-check covers only keymgmt / crypto paths). Body `{nonce
  (standard base64), aud, kid?, include_metadata?: true, pop_args?}` —
  `pop_args` = `{}` / `{"verifier_eph_pub": …}` / `{"ciphertext": …}` /
  `{"enc": …}` per method, absent for NONE. Scope: with kid
  `keymgmt:use:<kid>` as sent; without kid the any-token posture of
  STEP-M14-200 (D11). Reply: `attestation` must be three base64url segments;
  `jwt` = the string verbatim, `header_json` / `payload_json` = the decoded
  segments, each required to parse as a JSON object (else PROTOCOL); the
  signature segment is kept in `jwt` only. 403 → SCOPE_DENIED with the detail
  "attestation with kid needs a bearer scoped exactly keymgmt:use:<kid> from
  a non-master session on an initialised device" (REQ-SYS-019's text); 400 →
  ARG; 409 → STATE; 418 → ARG; 500 → DEVICE (`atecc_6` in
  `device_payload`). `implements: REQ-SYS-019`.
- `src/proto_logger.c` `ehem_logger_key_challenge`: NULL ctx / challenge /
  out or len outside 32..64 → ARG; path `/api/logger/key/<base64url,
  unpadded>`; `key` (32 B) / `nonce_signed` (64 B) decoded as in
  `ehem_logger_key`; `nonce` (standard base64) must decode to exactly the
  challenge (else PROTOCOL "logger/key: echoed nonce differs from the
  challenge", `*out` NULL); `nonce_len = len`. Scope `logger:get`; 409 →
  STATE, 403 → SCOPE_DENIED, 400 → ARG, 500 → DEVICE. `implements:
  REQ-SYS-020`.

*Headers* — system.h :366-400 (attestation: the per-build table, csr base64
DER, the genuine formats, 409 causes, plain HTTP allowed) and the new nonce /
POST sections (PoP methods and their key kinds, the any-token rule without
kid, verification left to the caller — BACKLOG item 13); logger.h: the
challenge form and pointing at `ehem_logger_key_verify`.

*Unit tests* — `tests/unit/test_config.c` (`verifies: REQ-SYS-011`):
`test_attestation_both_shapes` (:557-595; the PEM fixture at :568) → the OAS
`ppaDiag` example (crt + csr + key + genuine) with `csr_b64` / `key_b64` set,
a `{crt, genuine}` fixture with both NULL, the OAS `epaDiag` example (crt +
csr, no key); absent `genuine` → PROTOCOL; scope `system:config`; a 409 →
STATE case; `test_attestation_errors` (:598-) keeps `atecc_1` → DEVICE with
the payload and a 500 empty → DEVICE. New `tests/unit/test_attest.c`
(`verifies: REQ-SYS-018, REQ-SYS-019`): the nonce path for 32 and 64 B (43 /
86 chars, a byte pattern that yields `-` and `_`, byte-exact against a
reference encoding); 31 / 65, NULL nonce / out / ctx → ARG with zero
requests; a genuine without the prefix, with another nonce or with three
segments → PROTOCOL, `*out` NULL; nonce-form 409 / 400 / 500 `atecc_5`
mapping; POST bodies byte-exact — device-only `{"nonce":…,"aud":…}` with 32-
and 64-byte nonces, then with kid, include_metadata and each pop method; the
scope choice (no kid: a cached bearer of another scope reused,
`keymgmt:search` on a miss with a session, no header before any login and a
401 → AUTH_FAILED with the hint; kid: `keymgmt:use:<kid>` in the caller's hex
case, reusing the per-KID bearer from `ehem_sign`); every pre-validation case
(kid on an `http://` context, aud "" / 65 chars / a control character, an
unknown pop, pop SIGNATURE without kid …) → ARG with zero requests and no
token request; 400 / 403 (the detail) / 409 / 418 / 500 `atecc_6` mapping; a
reply without `attestation`, a two-segment JWT, a non-base64url segment, a
header that is not a JSON object → PROTOCOL with `*out` NULL;
`ehem_attest_params_init` stamps abi_size; frees NULL-safe.
`tests/unit/test_logger_storage.c` (`verifies: REQ-SYS-020`): 32- and
64-byte challenges → `/api/logger/key/<43 / 86 chars>` byte-exact with scope
`logger:get`; an echo → OK, `nonce_len` = len; len 31 / 65, NULL challenge /
out / ctx → ARG with zero requests; an echo differing in one byte, shorter,
longer or not base64 → PROTOCOL, `*out` NULL; a 31-byte key or a 63-byte
nonce_signed → PROTOCOL; 409 → STATE, 403 → SCOPE_DENIED; a 64-byte nonce
decoded and then checked with `ehem_logger_key_verify` on a fixture.

*Live tests (virtual HEM)* —
- `tests/integration/test_config_live.c` `test_attestation_live` (:102-):
  `csr_b64` or `crt` present (the sim answers the provisioned `crt` shape,
  issuer `Encedo EPA Custody CA`), the shape printed and logged; with `crt`
  present `ehem_cert_inspect` parses it; the EPA 404 skip path becomes a 409
  note; the genuine token has three segments with a 64-byte SIG; the nonce
  form with random 32- and 64-byte challenges → `genuine` starts with the
  encoded challenge, its last segment 64 B, the shape equal to the nonce-less
  call's (`verifies: REQ-SYS-011, REQ-SYS-018`).
- new `tests/integration/test_attest_live.c` (internal link for the shim;
  `verifies: REQ-SYS-019`): a device-only token (random 32-byte nonce, `aud`
  "ehemtest") — header `typ` `encedo-attest+jwt`, `alg` ES256; payload
  `nonce` (standard base64) and `aud` equal to the sent values, a `device`
  member, `exp − iat == 300` printed; the header `kid` and
  `device.assurance` logged in the difference log; with an EHEMTEST SECP256R1
  `ExDSA` key, `include_metadata` and the signature PoP — payload `key.kid`
  equals the kid, `key.label` the label, a `pop` member present and
  `pop.signature` decoding to 64 B; the signature PoP with an unknown kid →
  ARG, http_status 400; optionally the PoP signature checked
  locally with the shim's raw-r‖s ECDSA verify (STEP-M14-050, not in this
  step's `depends_on`: only when it is done) over the
  canonical input (OAS 2762-2774) and the key's `ehem_key_get` pubkey.
- `tests/integration/test_logger_live.c` (`verifies: REQ-SYS-020`): random
  32- and 64-byte challenges — the echo equals each, `ehem_logger_key_verify`
  returns OK, and `key` equals the one `ehem_logger_key` returns.

*Docs* — API-GUIDE `<ehem/system.h>` rows: `ehem_system_attestation_nonce`,
`EHEM_ATTEST_NONCE_MIN`, `EHEM_ATTEST_NONCE_MAX`, `ehem_system_attest`,
`ehem_attest_params`, `ehem_attest_params_init`, `ehem_attest_pop`,
`ehem_attest_token`, `ehem_attest_token_free`; the attestation row ("(PPA
builds)") → all builds; `<ehem/logger.h>` row `ehem_logger_key_challenge`.
"Migrating from 1.x": `csr_pem` → `csr_b64`; attestation answers on EPA.

*Exports* — append `ehem_system_attestation_nonce`, `ehem_system_attest`,
`ehem_attest_params_init`, `ehem_attest_token_free`,
`ehem_logger_key_challenge` to `exports_baseline_2.0.txt`.

*Difference log* — the POST attestation on `v1.3.1-sim` (`device.assurance`,
`policy`, the `auth` block for a passphrase login); the nonce form; the
logger challenge; the PPA `rev 2.2` + EPA-custody issuer combination
(already logged by STEP-M14-010) re-checked.

*Cross-repo* — encedo-hem-tool's tls-recover / attestation output names no
`csr_pem` today (grep of `c/src` empty); nothing to record beyond the pin
bump.

*Size:* L.

**Definition of done**
- [ ] `ehem_attestation_info.csr_b64`; GET attestation docs and statuses for
      1.3.1; `test_config.c` attestation cases green (`verifies:
      REQ-SYS-011`).
- [ ] `ehem_system_attestation_nonce` with the 32..64 guards and the prefix
      check; `ehem_system_attest` with the params / pop enum / token types;
      `test_attest.c` green — bodies per pop method, scope choice, guards with
      zero transport calls, JWT decode and status cases (`verifies:
      REQ-SYS-018, REQ-SYS-019`).
- [ ] `ehem_logger_key_challenge` with the echo check; unit cases green
      (`verifies: REQ-SYS-020`).
- [ ] `implements: REQ-SYS-011 / 018 / 019 / 020` tags; system.h / logger.h
      rewritten; `exports_baseline_2.0.txt` gains the five names.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_system.c` and `src/proto_logger.c`.
- [ ] `./dev test it --virtual` (serialised), both backends:
      `test_config_live` (attestation + nonce form), `test_attest_live` and
      `test_logger_live` (challenge) green.
- [ ] API-GUIDE rows for every new symbol; the attestation row and the
      "Migrating from 1.x" rows written.
- [ ] REQ-SYS-011 / 018 / 019 / 020 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
