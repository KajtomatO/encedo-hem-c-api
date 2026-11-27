---
id: STEP-M14-210
title: "crypto/kdf and hmac/otp bindings — ehem_kdf (HKDF / SP 800-108 from a stored HMAC SHA2 key into a caller buffer) and ehem_otp_generate / ehem_otp_verify (HOTP / TOTP on a SHA1 key; match OK, mismatch VERIFY_FAILED), cross-checked live against locally known derived keys"
milestone: M14
implements: ["REQ-OPS-011", "REQ-OPS-012", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-120"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** two new bindings (D24, D25). `ehem_kdf` derives `okm_len`
(16..128) bytes from a stored HMAC SHA2-256 / 384 / 512 key with HKDF or the
SP 800-108 counter-mode KDF and writes them into the caller's buffer
(zeroized on failure). `ehem_otp_generate` returns a HOTP / TOTP code and its
step from a stored SHA1 key; `ehem_otp_verify` checks a code inside an
explicit window and returns EHEM_OK for a match (with the matching step) and
EHEM_ERR_VERIFY_FAILED otherwise. Both are proven byte for byte on the
virtual HEM against keys whose secrets the test knows, because they were
derived through `keymgmt/derive` (STEP-M14-120) from an ECDH with a local
peer.

**Notes:**

*Device facts* —
- `POST /api/crypto/kdf` (OAS 6739-6870; CryptoKdfRequest / Reply
  12364-12417; firmware `api_crypto.c:3079-3298`, `crypto.c:1667-1745`):
  `kid` = an HMAC SHA2-256 / 384 / 512 key (the PRF hash is the key type's;
  SHA3, SHA1 and other keys → 400 after the lookup); `alg` `HKDF` | `SP800-108`
  (NIST SP 800-108r1 counter mode, K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32), L =
  len × 8, big-endian); `len` 16..128; `salt` 1..128 B, HKDF only (with
  SP800-108 → 400); `info` 1..128 B, the reserved `encedo-` prefix → 400 (OAS
  385-387). Reply `{okm}`. 404 not found; 406 KDF failure (output zeroed); 409
  FLS / not initialised / busy / repository (OAS 6822-6860). Scope
  `keymgmt:use:<kid>` exact, role M refused, HTTPS only (OAS 6752-6758).
- `POST /api/crypto/hmac/otp` (OAS 5572-5733; CryptoHmacOtpRequest / Reply
  11808-11886; `api_crypto.c:3299-3580`): a stored `SHA1` key (20-byte seed,
  created or derived); `mode` `TOTP` | `HOTP`; `digits` 6 | 8 (default 6);
  `period` 15..300, TOTP only (default 30); `time` 0..2^53−1, TOTP only
  (absent = the device clock, 409 when it is not set); `counter` HOTP only and
  required; `code` = verify mode, exactly `digits` decimal digits; `window`
  0..10, verify only (default 1; TOTP T ± w, HOTP look-ahead). Reply: compute
  `{code, step}`; verify `{verified[, step]}` (step only when true). The
  device keeps no replay state — the host stores the step and refuses one not
  larger than the last accepted (OAS 5578-5583).

*Public API (D24, D25)* — `include/ehem/crypto.h`:
- KDF: `#define EHEM_KDF_ALG_HKDF "HKDF"`, `EHEM_KDF_ALG_SP800_108
  "SP800-108"`, `EHEM_KDF_LEN_MIN 16`, `EHEM_KDF_LEN_MAX 128`; the salt /
  info caps are STEP-M14-060's shared `EHEM_HKDF_SALT_MAX` /
  `EHEM_HKDF_CTX_MAX` (128 each, REQ-OPS-006);
  `EHEM_API ehem_rc ehem_kdf(ehem_ctx *ctx, const char *kid, const char *alg,
  const uint8_t *salt, size_t salt_len, const uint8_t *info, size_t info_len,
  uint8_t *okm, size_t okm_len);`
- OTP: `typedef enum ehem_otp_mode { EHEM_OTP_TOTP = 0, EHEM_OTP_HOTP = 1 }
  ehem_otp_mode;` `typedef struct ehem_otp_params { ehem_otp_mode mode;
  unsigned digits; /* 0 = device default 6; else 6 or 8 */ unsigned period;
  /* TOTP: 0 = device default 30; else 15..300 */ int use_time; /* TOTP:
  nonzero = send `time`, 0 = the device clock */ uint64_t time; uint64_t
  counter; /* HOTP */ } ehem_otp_params;` (no abi_size, like
  `ehem_key_create_params`; frozen with the 2.0 baseline);
  `#define EHEM_OTP_CODE_SIZE 9`, `#define EHEM_OTP_WINDOW_MAX 10`;
  `EHEM_API ehem_rc ehem_otp_generate(ehem_ctx *ctx, const char *kid, const
  ehem_otp_params *p, char code[EHEM_OTP_CODE_SIZE], uint64_t *step);`
  `EHEM_API ehem_rc ehem_otp_verify(ehem_ctx *ctx, const char *kid, const
  ehem_otp_params *p, const char *code, unsigned window, uint64_t
  *step_out /* the matching step, may be NULL */);` — `window` is always
  sent, 0 = the exact step (the device default of 1 is not relied on).

*Code* — `src/proto_crypto.c` (new section, or a new `src/proto_kdf.c`
added to the library sources):
- `ehem_kdf`: ARG with no I/O for NULL ctx / kid / alg / okm, a malformed
  kid, an alg other than the two literals, okm_len outside 16..128, a salt
  with SP800-108, a NULL salt / info with a length, salt or info over 128 B,
  an info whose first 7 bytes are `encedo-` (the STEP-M14-060 check). Body
  `{kid, alg, len, salt?, info?}` (a zero length omits the member). `okm` must
  decode to exactly okm_len bytes (else PROTOCOL); `okm` is zeroized on every
  failure path. `implements: REQ-OPS-011`.
- `ehem_otp_generate` / `_verify`: ARG with no I/O for a mode outside the
  enum, digits not 0 / 6 / 8, period not 0 and outside 15..300, a period or
  use_time with HOTP, a nonzero counter with TOTP, time or counter over
  2^53−1, window over 10, a code that is not exactly `digits` (0 → 6) decimal
  digits, NULL arguments. Body `{kid, mode, digits?, period?, time?,
  counter?}` plus `{code, window}` for verify; numbers through
  `ehem_json_add_int64` (exact below 2^53, `src/json.h:102`). Generate: `code`
  (exactly `digits` digits) and `step` (≥ 0) required, else PROTOCOL; the code
  buffer zeroized on failure. Verify: `verified` true → EHEM_OK and
  `*step_out` (step required then); false → EHEM_ERR_VERIFY_FAILED, http_status
  200, detail "OTP code does not match within the window"; missing or
  non-boolean → PROTOCOL (fail closed, like STEP-M14-040). 409 → STATE, on a
  device-clock TOTP with the detail "… or the device clock is not set: run
  ehem_system_checkin or pass a time". `implements: REQ-OPS-012`.
- Both bindings: scope `keymgmt:use:<kid>` as sent; okm and OTP codes are
  secret responses under REQ-API-014 (STEP-M14-190's path and its
  `test_secret_wire` cases if done, else its retrofit list); crypto.h header
  `implements:` list gains REQ-OPS-011 / 012.

*Test support (crypto_ref)* — `tests/support/crypto_ref.h`,
`crypto_ref_wolfssl.c`, `crypto_ref_openssl.c`: `ref_hash` gains `REF_SHA1`
and `int ref_hmac(ref_hash h, const uint8_t *key, size_t key_len, const
uint8_t *msg, size_t msg_len, uint8_t *out)` (SHA1 / 256 / 384 / 512;
wolfSSL `wc_HmacSetKey(WC_SHA, …)`, OpenSSL `EVP_MAC` "HMAC") unless
STEP-M14-120 already added it; `CRYPTO_REF_UNSUPPORTED` where a backend lacks
HMAC-SHA1. Backend-free test helpers (no crypto header, e.g.
`tests/support/kdf_ref.h`): SP 800-108 counter mode and RFC 4226 dynamic
truncation on `ref_hmac`. Self-check `tests/unit/test_otp_ref.c` (a
`supports:`-tagged helper test, not a `verifies:` one): RFC 4226 Appendix D
(seed `12345678901234567890`, counters 0..9 → 755224, 287082, …) and RFC 6238
Appendix B SHA1 rows (T = 59 → 94287082, 8 digits) — the helper is proven
offline before it judges the device. The tests_backend_free gate keeps crypto
headers inside `crypto_ref_*.c`.

*Unit tests* — new `tests/unit/test_kdf.c` (`verifies: REQ-OPS-011`):
byte-exact bodies for HKDF with salt + info and for SP800-108 with info only;
every guard above (also `alg` "hkdf" / "SP800-56C" / "") with
`fake_transport_request_count() == 0` (`encedo` 6 B info sent); okm one byte
short, one byte long or missing → PROTOCOL; 400 → ARG, 403 → SCOPE_DENIED,
404 → NOT_FOUND, 406 → DEVICE, 409 → STATE with http_status — the
0xA5-prefilled `okm` all zero in every failure case; after `ehem_key_get` on
the same kid no second token acquisition (request count). New
`tests/unit/test_otp.c` (`verifies: REQ-OPS-012`): TOTP / HOTP compute and
verify bodies byte-exact (TOTP defaults → exactly `{kid, mode}`; `use_time`
+ digits 8 + period 60 add those fields; HOTP → `{kid, mode, counter}`),
`window: 0` sent; every guard with zero transport calls; reply decode
(`{code:"04193056", step:42}` keeps the leading zero); a code of the wrong
length or with a non-digit, or a missing `step` → PROTOCOL with `code[]` all
zero; verify true → OK + step, false → VERIFY_FAILED (http_status 200),
`{}` / `"true"` string / number / true without `step` → PROTOCOL; 409 on a
device-clock TOTP → STATE with the clock detail; 400 / 403 / 404 / 406 →
ARG / SCOPE_DENIED / NOT_FOUND / DEVICE.

*Live tests (virtual HEM, EHEMTEST keys; registered like `test_ecdh_live`,
internal link for crypto_ref)* —
- new `tests/integration/test_kdf_live.c` (`verifies: REQ-OPS-011`):
  (a) on a created SHA2-256 key, the first 32-byte SP800-108 block equals
  `ehem_hmac(kid, [1]32 ‖ info ‖ [256]32)` on the same key — a device-internal
  cross-check needing no key knowledge; (b) a SHA2-256 and a SHA2-512 key,
  each derived with `ehem_key_derive` from a CURVE25519 parent and a local
  X25519 peer (secret = `ref_hkdf(REF_SHA512, Z, salt,
  "encedo-derive:v1:sha2-256", 32)` / `…:sha2-512", 64)`, OAS 5155-5162):
  HKDF outputs with and without salt and SP800-108 outputs at len 16, 32
  and the multi-block 128 equal the local computations; (c) a SHA3-256 key →
  ARG with http_status 400; an unknown kid → NOT_FOUND, http_status 404.
- new `tests/integration/test_otp_live.c` (`verifies: REQ-OPS-012`): a SHA1
  key derived the same way (seed = `ref_hkdf(REF_SHA512, Z, salt,
  "encedo-derive:v1:sha1", 20)`); HOTP at counters 0..3 and TOTP at fixed times
  (59, 1111111109) with 6 and 8 digits and periods 30 / 60 equal the local RFC
  4226 / 6238 values; verify: a generated code → OK with the same step; a
  wrong code → VERIFY_FAILED; a TOTP code one step off with window 0 →
  VERIFY_FAILED, with window 1 → OK; a HOTP code for counter + 1 with
  window 1 → OK and step counter + 1, the code of counter + 2 with window 1
  → VERIFY_FAILED; an HMAC SHA2-256 key → ARG, http_status 400. TOTP on the
  device clock stays out of the virtual-HEM suite (its clock depends on a
  check-in; REQ-OPS-012) — it is a STEP-M14-310 criterion.
- Both derive with a fresh random `hkdf_salt` per run (local RNG), so a key
  left by an aborted run cannot answer 409 (deriving the same key twice → 409,
  OAS 5170-5171); keys tracked and swept per REQ-TEST-003.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_kdf`, `EHEM_KDF_ALG_HKDF`,
`EHEM_KDF_ALG_SP800_108`, `EHEM_KDF_LEN_MIN`, `EHEM_KDF_LEN_MAX`,
`ehem_otp_generate`,
`ehem_otp_verify`, `ehem_otp_params`, `ehem_otp_mode` (`EHEM_OTP_TOTP` /
`EHEM_OTP_HOTP`), `EHEM_OTP_CODE_SIZE`, `EHEM_OTP_WINDOW_MAX` (the
docs_coverage gate demands each). The OTP doc states the host's replay duty.

*Exports* — append `ehem_kdf`, `ehem_otp_generate`, `ehem_otp_verify` to
`exports_baseline_2.0.txt`.

*Difference log* — kdf and otp served by `v1.3.1-sim`; the sim's TOTP on the
device clock (RTC set or 409 — one manual probe, not a suite assertion); any
deviation of the SP 800-108 output.

*Cross-repo* — encedo-pkcs11 can map `CKM_SP800_108_COUNTER_KDF` and
HOTP/TOTP-based mechanisms later; record only.

*Size:* M.

**Definition of done**
- [ ] `ehem_kdf` with its macros; `test_kdf.c` green — bodies, guards with
      zero transport calls, okm-length PROTOCOL with the buffer zeroed, status
      mapping (`verifies: REQ-OPS-011`).
- [ ] `ehem_otp_generate` / `ehem_otp_verify` with `ehem_otp_params`,
      `ehem_otp_mode` and the macros; `test_otp.c` green — bodies, guards,
      verified true / false / malformed (`verifies: REQ-OPS-012`).
- [ ] crypto_ref `ref_hmac` (SHA1 … SHA512) on both backends; the SP 800-108
      and HOTP helpers; `test_otp_ref.c` green on the RFC 4226 Appendix D and
      RFC 6238 Appendix B vectors; tests_backend_free gate green.
- [ ] `implements: REQ-OPS-011 / REQ-OPS-012` tags; crypto.h docs incl. the
      replay duty; `exports_baseline_2.0.txt` gains the three names.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for the
      changed `src/` files.
- [ ] `./dev test it --virtual` (serialised), both backends:
      `test_kdf_live` and `test_otp_live` green — byte-exact against the
      locally known derived keys (SHA2-256, SHA2-512, SHA1), the SP800-108 /
      `ehem_hmac` cross-check, the SHA3 / SHA2 400s, the unknown-kid 404, the
      verify window edges.
- [ ] API-GUIDE rows for every new symbol.
- [ ] REQ-OPS-011 / REQ-OPS-012 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
