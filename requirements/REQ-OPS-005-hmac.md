---
id: REQ-OPS-005
title: Bindings for /api/crypto/hmac/hash and /api/crypto/hmac/verify — MAC by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criteria ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-100 done): needs-reverify → implemented — its steps 040 and 100 are done (c20a285: the SHA1-key leg → NOT_FOUND / 404 live); the strict mode-0 leg (L16) and the physical criterion are carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE (verify half) — `ehem_hmac_verify` reads the reply's `verified` field (true → EHEM_OK, false → EHEM_ERR_VERIFY_FAILED, any other reply → EHEM_ERR_PROTOCOL) instead of "empty-body 200 = match, 406 = mismatch"; mode-0 verify of a missing or non-HMAC symmetric key is 404 → EHEM_ERR_NOT_FOUND; device statuses per REQ-API-013, with hmac/hash keeping its all-failures-406 rule. Hash half record only: the raw-ECDH-secret HMAC key is re-confirmed on 1.3.1, `alg` is validated in mode 0, SHA1 / AES keys are refused, Ed25519 + ECDH works. The 1.2.2 live records move to History; verified → needs-reverify until STEP-M14-040 is done
source: ARCHITECTURE.md §6, §11 (M6); encedo-hem-api-doc crypto/hmac-hash.md, crypto/hmac-verify.md; encedo_firmware api_crypto.c api_post_crypto_hmac_hash/_verify + crypto.c CRYPTO_Hash/CRYPTO_HashVerify (fw v1.2.2); HEM-SDK-7 (HMAC), HEM-OP-1; approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D2 of the M14 decomposition (EHEM_ERR_VERIFY_FAILED; the device status mapping of REQ-API-013); ARCHITECTURE.md §11 M14 phase 2 (verify calls read `verified`); OAS 1.3.1 339 (verify endpoints answer 200 with `"verified": false`), 434-435 (status clean-up), 5295-5436 (`POST /api/crypto/hmac/hash`: key modes 5306-5317, access 5319-5326, all failures 406 5348-5351, statuses 5387-5431), 5437-5571 (`POST /api/crypto/hmac/verify`: always 200 for a valid request 5443-5447, status mapping 5491-5494, statuses 5515-5566), 11681-11692 (`CryptoHmacAlg`), 11724-11806 (`CryptoHmacHashRequest` — SHA1 and AES keys refused 11733-11736 — `CryptoHmacHashReply`, `CryptoHmacVerifyRequest` — `mac` ≤ 68 B 11781-11788 — and `CryptoHmacVerifyReply` 11796-11806) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:175 (`api_post_crypto_hmac_hash`), :421 (`api_post_crypto_hmac_verify`; 404 / 500 / `verify_reply` at :628-645) and :170 (`verify_reply`), Firmware/src/crypto.c:1205 (`CRYPTO_Hash`; modes 1/2 key the HMAC with the raw ECDH secret, :1272-1294) and :1388 (`CRYPTO_HashVerify`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items hmac-verify-result, hmac-hash, crypto-status-reform; design questions 1 and 20; SDK src/proto_crypto.c:643-659 returns EHEM_OK for any 200 body — fail-open on 1.3.1); baseline run 2026-11-26 on the virtual HEM (test_hmac_live: a tampered MAC comes back 200 `{"verified":false}` and the SDK reports EHEM_OK — root cause 1; finding N10: the derived-mode HMAC still keys on the raw ECDH secret)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-004", "REQ-API-003", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/hmac/hash and /api/crypto/hmac/verify — MAC by KID

The SDK SHALL provide `ehem_hmac(ctx, kid, alg, msg, msg_len, ext_kid,
pubkey, pubkey_len, &out)` over `POST /api/crypto/hmac/hash` (returning the
decoded `mac` bytes in a caller-owned struct) and its mirror
`ehem_hmac_verify(..., mac, mac_len)` over `POST /api/crypto/hmac/verify`
(`"verified": true` → `EHEM_OK`, `"verified": false` →
`EHEM_ERR_VERIFY_FAILED`, any other 200 reply → `EHEM_ERR_PROTOCOL`).

- **Public surface:** both signatures are kept; the return value of
  `ehem_hmac_verify` changes meaning as for `ehem_verify` (REQ-OPS-003):
  `EHEM_OK` only for a reply `"verified": true`; `false` →
  `EHEM_ERR_VERIFY_FAILED` with http_status 200 and the detail "MAC does
  not match"; a missing or non-boolean `verified`, an empty or non-JSON
  200 body → `EHEM_ERR_PROTOCOL` (fail closed). The 1.x "any 200 is a
  match" path (src/proto_crypto.c:643-659) is removed.
- **Two key flows** (OAS 5306-5317, 5449-5460):
  - **Direct, mode 0** (`ext_kid` / `pubkey` NULL): `kid` names a stored
    HMAC key (`SHA2-256` … `SHA3-512`); the hash is the key type's. The
    device validates a given `alg` (one of the six names, else 400) and
    then ignores it, so the SDK allows `alg == NULL` here. A `SHA1` (OTP
    seed, REQ-OPS-012) or AES key is refused (hash: 406; verify: 404).
  - **ECDH-derived, modes 1 / 2** (exactly one of `ext_kid` / `pubkey`,
    the peer rules and formats of REQ-OPS-004, Ed25519 + ECDH used as
    X25519): the **raw ECDH shared secret** is the HMAC key — no HKDF,
    unlike the cipher endpoints (OAS 5310-5312; crypto.c:1272-1294,
    re-confirmed live in the baseline run, N10). `alg` selects the hash and
    is required; the SDK pre-validates that, because on verify a missing
    `alg` would surface as `"verified": false`.
- **`alg` literals** (passed verbatim): `SHA2-256`, `SHA2-384`,
  `SHA2-512`, `SHA3-256`, `SHA3-384`, `SHA3-512` (OAS 11681-11692). The
  MAC is 32 / 48 / 64 bytes.
- **Scope:** exact `keymgmt:use:<kid>` on the primary kid, role `M`
  refused (OAS 5319-5326) — the shared per-KID cached token.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O; unchanged from 1.x):
  `kid` not 32 hex; NULL / empty `msg` or `msg_len` > 2048; `mac` absent or
  `mac_len` > 64 (verify — the device takes up to 68 bytes and answers
  `verified: false` for any length other than the digest size, so no valid
  MAC exceeds 64; study design question 20); `pubkey_len` > 67; both
  `ext_kid` and `pubkey`; a derived flow without `alg`; an empty `alg`. An
  `http://` context is refused by REQ-NET-007.
- **hmac/hash statuses** (REQ-API-013; OAS 5348-5351, 5387-5431): 400 →
  `EHEM_ERR_ARG` (http_status 400); 403 → `EHEM_ERR_SCOPE_DENIED`; **every
  failure of the operation is 406** on this endpoint — kid not found,
  repository not ready, a key that is not an HMAC key, a bad peer, an ECDH
  or HMAC failure — → `EHEM_ERR_DEVICE`; the SDK does not remap it (it
  cannot tell the causes apart) and the header says that, unlike the other
  crypto endpoints, "not found" is a 406 here; 409 (self-test failure, not
  initialised, busy) → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.
- **hmac/verify statuses** (OAS 5491-5494, 5515-5566, 11803-11806): mode
  0 kid not found, repository not ready or read error, or a symmetric key
  that is not an HMAC key (AES, `SHA1`) → 404 → `EHEM_ERR_NOT_FOUND`; an
  asymmetric key in mode 0 → `"verified": false`; in modes 1 / 2 every key
  or ECDH failure (also kid / `ext_kid` not found) → `"verified": false`,
  so `EHEM_ERR_VERIFY_FAILED` there also covers "no MAC could be computed"
  (documented in the header); 400 → `EHEM_ERR_ARG`; 403 →
  `EHEM_ERR_SCOPE_DENIED`; 409 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.

**Rationale:** M6 milestone core (ARCHITECTURE §11). HMAC keys became
creatable at M5 (REQ-TEST-004 matrix: `ATT,SHA2-256…` flag-sets); this
REQ makes them usable. The derived flow doubles as the only place the
device's ECDH+MAC composition is observable with a locally-known secret
(pubkey mode + shim X25519), which is what closes the HKDF conflict.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** hmac/verify now answers
every valid request with 200 and a boolean `verified` (OAS 339, 5443-5447,
11796-11806; api_crypto.c:628-645). The 1.x binding took any 200 as a
match, so on 1.3.1 a wrong MAC comes back `EHEM_OK` — seen live in the
baseline run (root cause 1). The verify half therefore follows the
contract of REQ-OPS-003: the appended `EHEM_ERR_VERIFY_FAILED` for a
completed negative check, fail closed otherwise (D2, study design question
1). The 1.3.1 status clean-up (OAS 434-435) gives verify a 404 for a
missing or non-HMAC key in mode 0, while hmac/hash deliberately keeps one
406 for every failure (OAS 5348-5351) — the binding documents the
difference instead of remapping. The hash half is unchanged in behaviour:
1.3.1 keeps the raw ECDH secret as the derived-mode HMAC key
(crypto.c:1272-1294; baseline N10), validates `alg` also in mode 0 (OAS
11690-11692) and refuses `SHA1` OTP seeds and AES keys (OAS 11733-11736).
The 1.2.2 records stay below (fw 1.2.2, history).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-040): the hash body carries exactly
      `{kid, msg(b64)}` + `alg` / `ext_kid` / `pubkey(b64)` only when given
      and the verify body adds `mac(b64)` (byte-exact, unchanged from 1.x);
      `mac` is decoded into a caller-owned buffer, `_free` NULL-safe;
      verify `{"verified":true}` → `EHEM_OK`, `{"verified":false}` →
      `EHEM_ERR_VERIFY_FAILED` with http_status 200.
      — 2026-11-27 (STEP-M14-040): tests/unit/test_hmac.c
      `test_hmac_direct_body_no_alg`, `test_hmac_derived_bodies` (bodies,
      decode, `_free(NULL)`), `test_hmac_verify_ok_and_token_share` (verify
      body byte-exact, `{"verified":true}` → OK, http_status 0),
      `test_hmac_verify_false_is_verify_failed` (mode 0 and the pubkey
      flow: VERIFY_FAILED, 200, message exactly
      `/api/crypto/hmac/verify: MAC does not match`; derived `true` → OK).
- [x] Unit: verify `{}`, `{"verified":"true"}`, `{"verified":1}` and an
      empty 200 body → `EHEM_ERR_PROTOCOL`; none returns `EHEM_OK`.
      — 2026-11-27 (STEP-M14-040): `test_hmac_verify_no_boolean_is_protocol`
      — those four plus `{"verified":null}`, a hash-shaped `{"mac":…}`, an
      empty 200 in the derived flow and a non-JSON body, each → PROTOCOL
      (message asserted); against the pre-change binding they return
      `EHEM_OK`. Review fix (strict body): trailing data (mode 0) and a
      second document (derived) → PROTOCOL / 0, a duplicated `verified` in
      either order → PROTOCOL / 200 "response has more than one
      'verified'", trailing `\n` still OK; the earlier helper returned
      `EHEM_OK` for them.
- [x] Unit: hash 406 → `EHEM_ERR_DEVICE` (no remap); verify 404 →
      `EHEM_ERR_NOT_FOUND`; 400 → `EHEM_ERR_ARG` (http_status 400), 403 →
      `EHEM_ERR_SCOPE_DENIED`, 409 → `EHEM_ERR_STATE` on both; the
      pre-validation list above (incl. a derived verify without `alg`) →
      `EHEM_ERR_ARG` with zero transport calls.
      — 2026-11-27 (STEP-M14-040): `test_hmac_device_errors` (hash 403 /
      400 / 409 / 406 / 500 → SCOPE_DENIED / ARG / STATE / DEVICE /
      DEVICE; verify 403 / 400 / 404 / 409 / 500 → SCOPE_DENIED / ARG /
      NOT_FOUND / STATE / DEVICE; each status in http_status),
      `test_hmac_arg_guards` — on BOTH calls: NULL ctx / kid / msg, a bad
      kid, msg_len 0 and 2049, ext_kid or pubkey without `alg`, an empty
      `alg`, both peers, a 68-byte pubkey (> `EHEM_ECDH_PUBKEY_MAX`), a
      NULL pubkey with a length, an ext_kid that is not 32 hex; on hash a
      NULL `out`; on verify a NULL / 0-byte / 65-byte mac — 0 requests
      (the NULL ctx / kid / msg, 2049-byte msg and pubkey cases on verify
      and the pubkey cases on hash added after review).
- [x] After a get/sign on the same kid, hmac ops perform no second token
      acquisition (unit test asserting request counts).
      — 2026-11-27 (STEP-M14-040): new `test_hmac_after_sign_no_second_token`
      (sign → hash → verify on one kid: 5 requests, one token);
      `test_hmac_verify_ok_and_token_share` (hash → verify: 4).
- [x] Rev 3: include/ehem/crypto.h documents the `verified` contract, the
      mode-0 `alg` validation, the SHA1 / AES refusals, the hash-406 /
      verify-404 difference and that a derived-mode
      `EHEM_ERR_VERIFY_FAILED` also covers an ECDH failure — no
      "empty-body 200" or "a mismatch is the device's 406" text is left.
      — 2026-11-27 (STEP-M14-040): the `ehem_hmac` doc (mode 0: `alg`
      validated then ignored, SHA1 / AES refused — 406 there, 404 on
      verify; modes 1 / 2: raw ECDH secret, fw 1.3.1; statuses 400 / 403 /
      409 / 500 and "every failure of the operation is the device's 406,
      not found included", not remapped) and the `ehem_hmac_verify` doc
      (the three outcomes, a mode-0 asymmetric kid and every derived-mode
      key / ECDH failure are `false`, the mode-0 404, 400 / 403 / 409 /
      500); `grep` finds neither phrase in the header.
- [x] Live direct mode on the virtual HEM: an `EHEMTEST` SHA2-256 HMAC key
      — `ehem_hmac` returns a 32-byte MAC, `ehem_hmac_verify` of it →
      `EHEM_OK`, one flipped mac bit → `EHEM_ERR_VERIFY_FAILED` with
      http_status 200; a SHA3-384 key round-trips with a 48-byte MAC (key
      type decides); cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-040), `v1.3.1-sim`: test_hmac_live
      `test_direct_sha2_roundtrip_and_tamper` (32 B, `EHEM_OK` http 0,
      flipped bit `EHEM_ERR_VERIFY_FAILED` http 200 "MAC does not match",
      the intact MAC with `alg` SHA2-256 `EHEM_OK`) and
      `test_direct_sha3_family_length` (48 B, `EHEM_OK`); tracked cleanup.
- [x] Live mode-0 refusals: `ehem_hmac_verify` against an `EHEMTEST`
      AES256 key → `EHEM_ERR_NOT_FOUND` (http_status 404) and against an
      `EHEMTEST` ED25519 key → `EHEM_ERR_VERIFY_FAILED`; `ehem_hmac` with an
      unknown kid → `EHEM_ERR_DEVICE` (http_status 406); `ehem_hmac` on an
      `EHEMTEST` SHA1 key → `EHEM_ERR_DEVICE` (406) — this last case once
      `ehem_key_create` accepts type `SHA1` (REQ-KEY-005, STEP-M14-100).
      *(2026-11-27, STEP-M14-040, `v1.3.1-sim` — partly: test_hmac_live
      `test_direct_mode0_refusals` — verify on the AES256 key
      `EHEM_ERR_NOT_FOUND` http 404, hash on it `EHEM_ERR_DEVICE` http 406,
      `ehem_hmac` with a just-deleted kid `EHEM_ERR_DEVICE` http 406 (verify
      with it 404). Open: the ED25519 leg — the virtual HEM answers 404
      (`EHEM_ERR_NOT_FOUND`) where OAS 5491-5494 and the 1.3.1 source
      (crypto.c:1416-1419, api_crypto.c:632-644) say `verified: false`;
      the test accepts either, never `EHEM_OK` (docs/FW-1.3.1-DIFFERENCES.md),
      and the physical validation (STEP-M14-310) settles it; the SHA1 leg
      is STEP-M14-100's.)*
      *(2026-11-27, STEP-M14-100 — the SHA1 leg passes: `ehem_key_create`
      makes the `SHA1` OTP seed (`ATT,SHA1`); on `v1.3.1-sim` test_hmac_live
      `test_direct_sha1_seed_refused` — `ehem_hmac` on the `EHEMTEST` SHA1
      key → EHEM_ERR_DEVICE, http_status 406, and `ehem_hmac_verify` (mode 0,
      a 20-byte MAC) → EHEM_ERR_NOT_FOUND, http_status 404 (OAS 5348-5351,
      5491-5494, 11733-11736), alone under the hem.lock 10:20-10:21Z and in
      the full run; the differences log row. Still open: the ED25519 leg,
      for STEP-M14-310.)*
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_hmac_live (#74), settling L16.
      Verify in mode 0 on an EHEMTEST ED25519 key gives
      EHEM_ERR_VERIFY_FAILED, http 200 ('MAC does not match'), the OAS
      verified:false outcome; the virtual HEM's 404 differs. AES256 key:
      verify gives NOT_FOUND/404, hash gives DEVICE/406. Just-deleted kid:
      hash gives DEVICE/406, verify gives NOT_FOUND/404. SHA1 seed: hash gives
      DEVICE/406, verify gives NOT_FOUND/404. Caveat: the test accepts
      NOT_FOUND/404 as well, so the strict leg is shown by the printed
      outcome.
- [x] Live derived mode: the device MAC in the derived flow (pubkey mode,
      `SHA2-256`, an `EHEMTEST` CURVE25519 key and a local X25519 peer)
      byte-matches a local HMAC-SHA256 keyed with the raw ECDH secret, and
      `ehem_hmac_verify` of it in the same flow → `EHEM_OK` (re-prove on fw
      1.3.1, virtual HEM; the 2026-11-26 baseline run already saw the probe
      pass, N10).
      — 2026-11-27 (STEP-M14-040), `v1.3.1-sim`: test_hmac_live
      `test_derived_hkdf_conflict_probe` — byte-equal to the local
      raw-secret HMAC-SHA256; the derived verify `EHEM_OK` (now a real
      `{"verified": true}`, not "any 200"), and with one flipped bit
      `EHEM_ERR_VERIFY_FAILED` http 200.
- [x] Physical validation (STEP-M14-310): the direct round trip with the
      flipped-bit `EHEM_ERR_VERIFY_FAILED` and the derived-mode cross-check
      repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_hmac_live (#74). SHA2-256 own
      MAC: EHEM_OK, http 0. One flipped MAC bit: EHEM_ERR_VERIFY_FAILED, http
      200. test_derived_hkdf_conflict_probe: the derived-mode device MAC
      byte-equals a local HMAC-SHA256 keyed with the raw X25519 secret (no
      HKDF). The derived verify gives EHEM_OK, and a flipped bit gives
      VERIFY_FAILED, http 200.

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(the unit criterion is ticked when
moved here: the rev-2 `verified` status rests on STEP-M6-030 —
tests/unit/test_hmac.c, 5 cases; tests/integration/test_hmac_live.c, 3
cases live green 2026-07-17)*
- [x] Against the fake transport: hash body carries exactly
      `{kid, msg(b64)}` + `alg`/`ext_kid`/`pubkey(b64)` only when given;
      verify body adds `mac(b64)`; `mac` decoded into a caller-owned
      buffer, `_free` NULL-safe; empty-200 verify → `EHEM_OK`; error
      mapping and `EHEM_ERR_ARG` pre-validation with zero transport calls
      (unit tests asserting body bytes).
- [x] Live direct mode (test_hmac_live, my.ence.do fw v1.2.2-DIAG,
      2026-07-17): an `EHEMTEST` SHA2-256 HMAC key — `ehem_hmac` returned a
      32-byte MAC, `ehem_hmac_verify` of it → `EHEM_OK`, one flipped mac
      bit → 406/`EHEM_ERR_DEVICE`; a SHA3-384 key round-tripped with a
      48-byte MAC (key type decides); cleanup clean.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-17, test_hmac_live):** the
      device MAC in the derived flow byte-matches local **HMAC-SHA256
      keyed with the RAW ECDH secret** — the firmware applies NO HKDF
      (crypto.c:541-559 confirmed on-device); the doc's "ECDH + HKDF"
      claim is wrong (device > doc). Interop rule for off-device
      reproduction: key = raw shared secret. Recorded in the ehem_hmac()
      header doc; the probe asserts byte-equality so a firmware change
      surfaces as a failure.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      "ehem_hmac_verify … (empty-body 200 → `EHEM_OK`)"; "the request `alg`
      is ignored by the firmware (crypto.c:526 overwrites alg with the key
      type)"; "alg absent → firmware falls through to 406"; "Errors: 403 →
      `EHEM_ERR_SCOPE_DENIED`; 400 → `EHEM_ERR_DEVICE`; 406 (MAC mismatch /
      wrong key type / ECDH failure, indistinguishable) →
      `EHEM_ERR_DEVICE`" (CRYPTO_Hash crypto.c:502-629 of fw v1.2.2).
