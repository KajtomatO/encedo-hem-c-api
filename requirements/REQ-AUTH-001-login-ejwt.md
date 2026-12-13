---
id: REQ-AUTH-001
title: Passphrase login — credential derivation and eJWT token acquisition
status: verified
priority: must
revision: 6   # 2026-12-03 (STEP-M14-300, record only): criterion 1 ticked — test_crypto `test_x25519_shared` now asserts the two RFC 7748 §5.2 single-iteration vectors and the stale comment saying the shim rejects them is deleted (the shim's wc_curve25519_generic does no u validation); criterion 6's test_zeroize citation moved to its new lines; no meaning change, status kept. The X25519 criterion's evidence also records the wolfSSL shim's new small-order refusal (backend parity with OpenSSL). Rev 5: 2026-12-02 (STEP-M14-300, record only): criteria 2–6 ticked with current evidence (the records sweep found at STEP-M14-195 — set verified in M2 without ticking); criterion 1 left open — the unit test asserts RFC 7748 §6.1 vectors, not the §5.2 ones the criterion names (test_crypto.c:164-168 says the shim rejects them; a scratch probe now shows both §5.2 vectors pass), reported to the RC gate for a decision; no meaning change, status kept. Rev 4: 2026-11-26 (M14): record only — firmware 1.3.1 facts (12 h cap / 5 min default of the issued exp, `alg` mandatory in the signed-request header, `jti` single-use, `lbl` always present), Known-discrepancy paragraph corrected, the stale `exp = min(…)` criterion text fixed; no meaning change, status kept
source: ARCHITECTURE.md §5; encedo-hem-api-doc auth/token.md; encedo-hem-python-api auth.py (build_ejwt — WORKING against the dev device, live-proven 2026-07-16); encedo-manager assets/build.js postAuthToken + pbkdf2KeyDerive (same derivation; minimal eJWT header, see Known discrepancy); rev 2 = M9 sweep record (2026-08-06, header-enforcement fact); rev 3 = KDF correction (2026-10-06: the Manager derives with PBKDF2, not Argon2; `sub` reading corrected; Argon2 unsupported — user decision 2026-10-05); rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — OAS 1.3.1 204-243, 643-653, 716-777, 9382-9406, 9474-9485 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml), firmware Firmware/src/api_auth.c:400-414 and Firmware/src/main.h:147-149 (lifetime), Firmware/src/3rd/libjwt/libjwt/jwt.c:507-521 (`alg` required), Firmware/src/api.c:225-230 (bearer `ecdh` rule) at tag 1.3.1; the scope claim's grammar and sets move to REQ-AUTH-013 / REQ-AUTH-014
depends_on: ["REQ-API-001", "REQ-API-003", "REQ-API-004", "REQ-SYS-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session"]
---

# Passphrase login — credential derivation and eJWT token acquisition

The SDK SHALL provide `ehem_login(ctx, passphrase)` implementing the HEM
challenge–response authentication flow:

1. `GET /api/auth/token` → challenge `{eid, spk, jti, exp, lbl?}`;
2. derive the user X25519 keypair from the passphrase (KDF below);
3. ECDH(user_private, `spk`) → shared secret;
4. build a compact eJWT — header `{"ecdh":"x25519","alg":"HS256","typ":"JWT"}`
   (hardcoded byte string, never re-serialized), claims
   `{jti, aud: spk, exp: now + requested lifetime, iat, iss: user
   public key (standard base64 WITH padding), scope}`, segments base64url
   WITHOUT padding, HMAC-SHA256 tag keyed with the raw shared secret;
5. `POST /api/auth/token {"auth": "<ejwt>"}` → `{token}` (scoped bearer).

**Token lifetime — `exp` is the requested lifetime, NOT capped at the
challenge (amended STEP-M2-045, firmware-confirmed):** the eJWT `exp` claim
is `now + AUTH_TOKEN_LIFETIME` (the client's requested lifetime, currently
3600 s) emitted verbatim. It is deliberately NOT `min(requested,
challenge.exp)`. The challenge `exp` is the response DEADLINE — enforced
server-side by the time-based `jti` nonce (`nonce_validate_time_based`) — and
on the dev device is a hardcoded `now+60 s` (`gen_auth_token`, `crypto.c`).
The firmware copies the eJWT `exp` straight into the issued bearer
(`api_post_auth_token`, `api_auth.c:252-299`; no `exp ≤ challenge.exp`
check) (fw 1.2.2, history; 1.3.1 still copies it, capped at 12 h — see
Revision 4), so capping at the ~60 s deadline yielded ~60 s bearers and a re-login
on almost every authenticated call. Live-proven 2026-07-16 (fw 1.2.2, history): requesting
`now+3600` returns a 3600 s bearer; `now+8h` returns a ~28800 s bearer;
`exp=0` is rejected (the eJWT would itself be expired at the device). NOTE:
this diverges from the reference python client's `build_ejwt`, which still
caps at `challenge.exp` (and thereby re-logins per call — its own MVP-OQ-2
fix does not actually take effect on this firmware); the byte-exact fixture
is unaffected because its inputs have `requested < challenge` (so capped ==
uncapped). Divergence recorded here per REQ-MGMT §8.

**KDF (pinned to the proven implementation):** PBKDF2-HMAC-SHA256,
**600 000 iterations**, output 32 bytes, salt = the challenge `eid` value
as its **raw UTF-8 base64 string** (NOT base64-decoded). This is the
python client's derivation and it authenticates against the dev-machine
HEM today (live-proven 2026-07-16: config write + reboot succeeded).

**Rationale:** the device stores only the user's X25519 public key
(UserKey), registered at init; login works iff the client re-derives the
same private key. The KDF is therefore fixed by how the target device was
initialised, not negotiable per session.

**Reference clients (corrected 2026-10-06, rev 3):** Encedo Manager
(`assets/build.js`: `pbkdf2KeyDerive`, called from `initFinal`,
`postAuthToken`, `updateCfg` and the password change — checked at
encedo-manager `b33c236`), the HEM API test suite
(`hem-api-tester/libs/lib.php`) and the python client all use the KDF
pinned above, so every one of them derives the same key from the same
passphrase; Manager login to the dev device with the test passphrase
succeeded on the same day `test_auth_live` passed (attended check,
2026-10-06). Revisions 1–2 of this requirement said the Manager derives
with Argon2 and that a Manager-initialised device would reject PBKDF2;
that described the Manager's legacy files (`assets/encedo.js`,
`assets/core2.js`), which the current Manager does not run. **Argon2 is
not supported** (user decision 2026-10-05). An older Manager release most
likely did derive with Argon2; a device initialised by one would reject
this login, and whether any such device exists is not known
(ARCHITECTURE.md §12 risk 2).

**Known discrepancy (recorded, not smoothed over):** the Manager sends a
minimal eJWT header `{"ecdh":"x25519"}` (`build.js:918-920`) where this
SDK sends `{"ecdh":"x25519","alg":"HS256","typ":"JWT"}`. Both header
forms pass because the firmware reads ONLY the `ecdh` header field —
`alg` and `typ` are documentation convenience, not validation gates
(DISCREPANCIES-HEM-TEST, recorded at the M9 sweep 2026-08-06).
*(Corrected in rev 4 — the paragraph above was wrong on 1.2.2 already:
the Manager's callers pass `{"ecdh":"x25519"}`, but its
`jwt_generate_hs256` adds `alg` / `typ` before signing (build.js:1981-1987,
REQ-AUTH-011 rev 3), and the firmware refuses a signed request JWT
without `alg` = HS256 with 401 (libjwt `jwt.c:512` at 1.2.2,
`jwt.c:516-521` at 1.3.1). There is no header discrepancy: the Manager
and this SDK send the same three members.)*

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** record only; the
login flow and the KDF are unchanged on 1.3.1 (the M14 baseline of
2026-11-26: test_auth_live green on the virtual HEM, `v1.3.1-sim`).
- **Lifetime:** the issued `exp` is the eJWT `exp` capped at 12 h
  (`AUTH_TOKEN_MAX_LIFETIME`, main.h:149; api_auth.c:404-414), counted
  from the device clock once the RTC is set, else from `iat`; an absent
  `exp` gives 5 min (was 60 s), `exp < iat` gives `iat` + 30 s (OAS 231,
  9474-9485). The SDK's `now + 3600` stays far below the cap, so nothing
  changes for passphrase logins (user decision D10: the SDK keeps 3600 s;
  a lifetime option is a BACKLOG item).
- **Header rules:** a signed request JWT keeps `{"ecdh":"x25519",…}` —
  the HMAC key is X25519(session key, `iss`) (OAS 216-220); the "string
  `ecdh` member → 401" rule applies only to an `Authorization` bearer
  (OAS 210-213; api.c:225-230), which the SDK only ever fills with
  device-issued tokens. A JWT header `iss` / `sub` / `aud` that differs
  from the claim of the same name → 401 (OAS 827); the SDK's header has
  none.
- **Challenge:** `{exp, spk, jti, lbl, eid}` — `lbl` is now always
  present (OAS 9384). Check order 403 (`trusted_ts` on and RTC not set) →
  409 (not initialised) → 409 (busy: software install or the post-init
  disk format, new in 1.3.1) (OAS 643-646); the 403 recovery of this REQ
  is unchanged, and the mapping of a remaining 403 / 409 is REQ-AUTH-003's.
- **`jti`:** single-use within 120 s; consumed only after the signature,
  `exp` and `iss` checks pass, and a later scope 400 still burns it (OAS
  723-732). Every acquisition already fetches a fresh challenge.
- **Scope claim:** required and validated on 1.3.1 (OAS 263-268); the
  client-side grammar is REQ-AUTH-013 and the array form for a set of
  values is REQ-AUTH-014. A one-value scope is still the JSON string this
  REQ's fixture pins.
- **Remote lock:** after a check-in action `L` the user key is refused
  (401) until the next power-up and every token dies (OAS 709-711,
  219-221); the SDK
  sees 401 → one re-login → 401 → `EHEM_ERR_AUTH_FAILED`, which reads like
  a wrong passphrase — documented in include/ehem/auth.h, no code change.

**Acceptance criteria:**
- [x] Crypto shim provides PBKDF2-HMAC-SHA256, HMAC-SHA256 and X25519
      (keypair from 32-byte seed + ECDH) with unit tests against published
      vectors (RFC 7748 §5.2 X25519; RFC 4231 HMAC; a PBKDF2-SHA256 vector).
      — 2026-12-03 (STEP-M14-300): test_crypto `test_x25519_shared`
      (test_crypto.c:146-189: the two RFC 7748 §5.2 single-iteration
      vectors at :152-169 — the scalars given unclamped, the second u with
      bit 255 set — then the §6.1 Diffie-Hellman), `test_x25519_keypair`
      (:115-142, §6.1 key pairs from a seed, the clamped scalar),
      `test_hmac_sha256` (:80-112, RFC 4231 test cases 1 and 2) and
      `test_pbkdf2` (:51-77, the "password" / "salt" vectors at 1 and 4096
      iterations). The §5.2 outputs were cross-checked against a pure-Python
      RFC 7748 §5 ladder and python cryptography 41.0.7: both equal, and
      the RFC's decimal forms of the clamped scalars and masked u match.
      test_crypto 9/9 and the unit label 54/54 in scratch builds on
      wolfSSL 5.6.6 (gcc, clang, gcc ASan/UBSan), on OpenSSL 3.0.13 (gcc,
      clang), and in a Release build against the release prefix's
      wolfSSL 5.7.2 (deps/, run with its lib on LD_LIBRARY_PATH). A scratch
      mutant whose wolfSSL shim refuses a u with bit 255 set fails the
      second vector (test_crypto.c:167). The same test now also refuses a
      small-order peer (u = 0, u = 1: an all-zero shared secret) with
      `EHEM_ERR_PROTOCOL` on both backends — the OpenSSL shim always did
      (EVP_PKEY_derive), the wolfSSL shim does since STEP-M14-300
      (src/crypto_shim_wolfssl.c: wc_curve25519_generic does not check u;
      the shim refuses an all-zero result, constant-time, and zeroes the
      output — its comment had claimed so wrongly); green on wolfSSL
      5.6.6, OpenSSL 3.0.13 and the release prefix's wolfSSL 5.7.2; the
      unfixed shim fails it (test_crypto.c:196, `EHEM_OK` !=
      `EHEM_ERR_PROTOCOL`).
- [x] eJWT encoder reproduces byte-for-byte a fixture eJWT generated by the
      python client's `build_ejwt` from identical inputs (unit test).
      — 2026-12-02 (STEP-M14-300): test_ejwt
      `test_ejwt_matches_python_fixture` (test_ejwt.c:178-215: PBKDF2 at
      600 000 rounds → X25519 → the eJWT equals `EJWT_FX_EXPECT_EJWT`,
      tests/support/fixtures/ejwt_login_vector.h) and test_auth
      `test_login_full_sequence` (the login POST body is that fixture byte
      for byte); the fixture regenerated now with the python client's
      `build_ejwt` (encedo-hem-python-api 7ff80a0, the header's REGENERATE
      inputs) — identical, 354 characters. Passed in a gcc and in an ASan
      scratch build.
- [x] `ehem_login` performs GET→derive→POST against the fake transport;
      asserts request sequence, Authorization absent on the challenge GET,
      claim set and `exp = now + requested lifetime`, NOT capped at
      `challenge.exp` (unit test). *(Text fixed in rev 4: it read
      "`exp = min(now+lifetime, challenge.exp)`", which contradicted the
      STEP-M2-045 amendment of the statement above.)* — 2026-12-02
      (STEP-M14-300): test_auth `test_login_full_sequence`
      (test_auth.c:240-289: after `ehem_login` the first authenticated
      call sends exactly GET then POST /api/auth/token — the exchange runs
      at the first authenticated call, include/ehem/auth.h; no
      Authorization header on the GET; the POST body is the fixture eJWT,
      so the whole claim set jti / aud / exp / iat / iss / scope is
      pinned) and `test_login_exp_is_requested_lifetime`
      (test_auth.c:293-327: challenge `exp` now + 10, eJWT `exp`
      now + 3600 — not capped). Passed in a gcc and in an ASan scratch
      build.
- [x] Auth failures map per REQ-API-003: POST 401 → `EHEM_ERR_AUTH_FAILED`
      with `ehem_last_error` detail (unit test). — 2026-12-02
      (STEP-M14-300): test_auth `test_login_post_401_auth_failed`
      (test_auth.c:335-364: a 401 on the token POST →
      `EHEM_ERR_AUTH_FAILED`, `http_status` 401, a message with
      "HTTP 401", `device_payload` NULL — the token POST is on the secret
      path, REQ-API-014). Passed in a gcc and in an ASan scratch build.
- [x] Challenge GET 403 (device RTC unset) triggers the check-in flow
      (REQ-SYS-003) once and retries the challenge, unless
      `no_auto_checkin` is set — mirrors REQ-NET-005 semantics (unit test).
      — 2026-12-02 (STEP-M14-300): test_auth `test_rtc_unset_recovery`
      (test_auth.c:367-402: 403 → the three check-in legs → the challenge
      retried → the POST, 6 requests in that order),
      `test_rtc_unset_optout` (test_auth.c:407-433: `no_auto_checkin` →
      no leg, `EHEM_ERR_DEVICE` "device RTC not set", 1 request),
      `test_rtc_unset_recovery_still_403` (test_auth.c:438: one check-in
      only). Passed in a gcc and in an ASan scratch build.
- [x] All secret intermediates (KDF output/private key, shared secret,
      retained passphrase copies) are zeroized after use; ASan/LSan clean.
      — 2026-12-02 (STEP-M14-300): src/proto_auth.c:792-794 scrub the
      PBKDF2 seed, the private key and the shared secret on every path,
      :804 the signed eJWT; the retained passphrase is scrubbed by
      `scrub_passphrase` (proto_auth.c:114-122) after its first use with
      retention off (:860), on re-login (:1292, :1330) and on logout /
      context destroy (`ehem_auth_destroy`, :1247); the shims scrub their
      clamped scalars (src/crypto_shim_wolfssl.c:158, :187;
      src/crypto_shim_openssl.c:170). test_crypto `test_zeroize`
      (test_crypto.c:192-209) proves the scrub is not elided; the unit
      suite 54/54 under ASan/LSan in the scratch build, no report.
- [x] RESOLVED (STEP-M2-040, 2026-07-16): live authenticated round-trip
      against my.ence.do via the C SDK (tests/integration/test_auth_live.c)
      succeeds — the device accepts the **PBKDF2-HMAC-SHA256** derivation and
      returns a bearer with **`sub` = `U`** (the token's `iss` matched the
      stored UserKey; `M` would mean the MasterKey — firmware
      `api_auth.c:262-265`. The letter says nothing about the KDF or the
      client that initialised the device; gloss corrected 2026-10-06). The
      requested scope is echoed verbatim in the token's `scope` claim
      (verified for keymgmt:list / keymgmt:gen / system:config). This
      confirms the §5 KDF decision (ARCHITECTURE §12 risk 2; text updated at
      the M2 gate, STEP-M2-070, and corrected 2026-10-06).
