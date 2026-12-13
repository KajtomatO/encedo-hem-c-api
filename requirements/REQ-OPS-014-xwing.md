---
id: REQ-OPS-014
title: Bindings for /api/crypto/pqc/xwing/encaps and /decaps — X-Wing on an ML-KEM-768 + X25519 key pair
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-220 done): approved → implemented — 13 of 15 criteria ticked (da5cdfa: ehem_xwing_encaps / ehem_xwing_decaps on a two-KID scope set, live on the virtual HEM incl. the OpenSSL 3.5.9 external checks); the COVERAGE criterion is carried by STEP-M14-270, the physical one by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D23 — X-Wing reuses ehem_mlkem_encaps_result / ehem_mlkem_secret with alg "X-Wing", X-Wing uses a two-value scope set (D4), kid == ext_kid → EHEM_ERR_ARG; decision D4 — scope sets in the token cache; decision D3 — X-Wing in the 2.0.0 scope, the X-Wing public-key assembly helper NOT (BACKLOG.md); decision D19 — secret-bearing buffers wiped; decision D2 — device-request status mapping); ARCHITECTURE.md §11 M14 phase 4 ("X-Wing encaps / decaps"); OAS 1.3.1 263-268 (scope arrays: 1..8 values, no duplicates), 286 (`keymgmt:use:<kid>` compared case-sensitively with the kid as sent), 395 (new routes), 4759-4760 and 11243-11244 (no X-Wing key type: an MLKEM768 + a CURVE25519 key), 5016-5018 (imported public keys usable for X-Wing encapsulation), 7171-7254 (`POST /api/crypto/pqc/xwing/encaps`: computation 7183-7188, keys 7190-7195, access 7197-7199, check order 7201-7205, statuses 7232-7254), 7256-7331 (`POST /api/crypto/pqc/xwing/decaps`: keys 7267-7270, implicit rejection 7272-7273, check order 7278-7281, statuses 7308-7331), 12493-12539 (`CryptoPqcXwingEncapsRequest` / `Reply`, `CryptoPqcXwingDecapsRequest` / `Reply`), 12439-12444 (shared secret 32 B) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:3962-3986 (`xwing_kids`: both scopes exact, built from the hex as sent, role M refused), :3989-4128 (`api_post_crypto_pqc_xwing_encaps`), :4131-4270 (`api_post_crypto_pqc_xwing_decaps`, `ct` exactly 1120 B), Firmware/src/crypto.c:3469-3530 (`xwing_mlkem_check`, `xwing_x25519_pub`, the SHA3-256 combiner `xwing_combine` with the label `\.//^\`), :3534-3598 (`CRYPTO_XWING_Encaps`), :3602-3637 (`CRYPTO_XWING_Decaps`) at tag 1.3.1; the M14 PQC study 2026-11-26 (items xwing-encaps, xwing-decaps, multi-scope-token, crypto-ref-pqc-hpke; design questions 3, 4, 11, 12, 14; SDK src/proto_auth.c:42-44 — the token cache keyed by one scope string today)
depends_on: ["REQ-OPS-007", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-013", "REQ-AUTH-014", "REQ-API-013", "REQ-API-014", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/pqc/xwing/encaps and /decaps — X-Wing on an ML-KEM-768 + X25519 key pair

The SDK SHALL provide `ehem_xwing_encaps(ctx, kid, ext_kid, &out)` over
`POST /api/crypto/pqc/xwing/encaps` and `ehem_xwing_decaps(ctx, kid,
ext_kid, ct, ct_len, &out)` over `POST /api/crypto/pqc/xwing/decaps`, each
authenticated by one bearer for the scope set `keymgmt:use:<kid>
keymgmt:use:<ext_kid>` and each returning the 32-byte X-Wing shared secret
— with, from encaps, the 1120-byte ciphertext — in the ML-KEM result
structs, zeroized on free.

- **Public surface** (include/ehem/crypto.h, each symbol with a
  docs/API-GUIDE.md entry — the docs_coverage gate):
  ```c
  #define EHEM_XWING_CT_LEN     1120  /* ct_M (1088) || ct_X (32) */
  #define EHEM_XWING_PUBKEY_LEN 1216  /* pk_M (1184) || pk_X (32); assembled by the caller */
  EHEM_API ehem_rc ehem_xwing_encaps(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                                     ehem_mlkem_encaps_result **out);
  EHEM_API ehem_rc ehem_xwing_decaps(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                                     const uint8_t *ct, size_t ct_len,
                                     ehem_mlkem_secret **out);
  ```
  The outputs are the existing `ehem_mlkem_encaps_result` (`alg`, `ss`
  32 B, `ct` 1120 B) and `ehem_mlkem_secret` (`alg`, `ss`), released by the
  existing zeroizing `ehem_mlkem_encaps_result_free` /
  `ehem_mlkem_secret_free` (decision D23); the header says the types are
  shared with ML-KEM and that `alg` then reads `"X-Wing"`. No host-side
  helper assembles the 1216-byte X-Wing public key from the two
  `ehem_key_get` results in 2.0.0 (decision D3; BACKLOG.md) — the header
  documents the concatenation `pk_M ‖ pk_X` (OAS 7177-7179).
- **Keys** (device-side, documented in the header): `kid` is an
  `MLKEM768` key, `ext_kid` a `CURVE25519` key carrying the `ECDH` flag
  (mode `ECDH` or `ECDH_RAW`; created, derived or imported). There is no
  X-Wing key type (OAS 4759-4760, 11243-11244). Encaps accepts public-only
  (imported) keys for both — sending to someone else's X-Wing key — and an
  `HPKE`-mode MLKEM768 `kid`; decaps needs an ATTESTED MLKEM768 private
  key without the `HPKE` flag and a CURVE25519 private key with `ECDH`
  (OAS 7190-7195, 7267-7270; crypto.c:3473-3507). Other ML-KEM sizes,
  `ED25519`, an `HPKE`-mode X25519 key (no `ECDH` flag) and, for decaps,
  public-only keys are the device's 400. The raw-ECDH policy of
  REQ-OPS-004 does not apply: Z never leaves the device.
- **Computation** (device-side, documented): `ss_M, ct_M` =
  ML-KEM-768.Encaps(`pk_M`), ephemeral X25519 key `e`, `ct_X` = `e·G`,
  `ss_X` = X25519(`e`, `pk_X`), `ss` = SHA3-256(`ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖
  "\.//^\"`), `ct` = `ct_M ‖ ct_X` (OAS 7183-7188; crypto.c:3510-3530).
  Decaps applies FIPS 203 implicit rejection to `ct_M`: a correctly sized
  but altered `ct_M` yields 200 with an unrelated `ss` (OAS 7272-7273), so
  the header tells callers to authenticate the derived key downstream.
- **Wire form:** encaps `{kid, ext_kid}`, decaps `{kid, ext_kid,
  ct(base64)}`, the KIDs exactly as the caller passed them (the device
  compares the scope with the hex as sent, case-sensitively — OAS 286,
  7028; api_crypto.c:3972-3979).
- **Authentication** (decisions D4, D23): the binding looks up the
  two-value set `keymgmt:use:<kid> keymgmt:use:<ext_kid>` (kid first),
  built from the same strings as the body. Per REQ-AUTH-014 an unexpired
  cache entry whose set contains both values serves it, a miss acquires
  the pair in one exchange (one passphrase login, or one phone
  confirmation in mobile mode), and the resulting entry also serves later
  single-value lookups of either key (`ehem_key_get`, `ehem_mlkem_*`,
  `ehem_ecdh` …). A single-value entry for one of the keys does not serve
  the pair. A 401 re-acquires the pair once (REQ-AUTH-003).
- **Reply:** encaps `{alg, ss, ct}` (OAS 12504-12515), decaps `{alg, ss}`
  (OAS 12532-12539). `ss` decodes to exactly 32 bytes and, for encaps,
  `ct` to exactly `EHEM_XWING_CT_LEN` bytes; any other length, a missing
  or non-string `ss` / `ct` or undecodable base64 is `EHEM_ERR_PROTOCOL`, with
  nothing left in `*out`. `alg` is copied into the struct as for ML-KEM
  (REQ-OPS-007: informational, not interpreted).
- **Secret hygiene:** the shared secret crosses the wire inside TLS by the
  endpoint's design; the response body, its JSON tree and the decode
  buffers are wiped before release (REQ-API-014, which lists both calls),
  and the struct frees zeroize `ss`.
- **Pre-validation** (`EHEM_ERR_ARG`, `http_status` 0, no network I/O and
  no token acquisition): NULL `ctx`, `kid`, `ext_kid` or `out`; `kid` or
  `ext_kid` not 32 hex characters; `kid` equal to `ext_kid` ignoring case
  (equal KIDs cannot form an X-Wing pair, and the device refuses a
  duplicate scope, OAS 266 — decision D23); decaps: NULL `ct` or
  `ct_len` ≠ `EHEM_XWING_CT_LEN` (the device's 400, OAS 12530). An
  `http://` context is refused by REQ-NET-007; both bodies stay far below
  its 7300-byte limit (decaps about 1.6 KB).
- **Device statuses** (REQ-API-013; OAS 7232-7254, 7308-7331): 400 (a
  KID malformed, a key of the wrong type or flags, a public-only key on
  decaps) → `EHEM_ERR_ARG` with http_status 400; 403 (a scope of either
  key missing, role `M`) → `EHEM_ERR_SCOPE_DENIED`; 404 (either key not
  found or unreadable) → `EHEM_ERR_NOT_FOUND`; 406 (ML-KEM, X25519 or
  combiner failure — on decaps e.g. a low-order `ct_X`, or a key load
  failure) → `EHEM_ERR_DEVICE`; 409 (self-test failure state, not
  initialised, busy, repository not ready) → `EHEM_ERR_STATE`; 500 →
  `EHEM_ERR_DEVICE`.

**Rationale:** firmware 1.3.1 adds X-Wing (draft-connolly-cfrg-xwing-kem),
a hybrid KEM that stays secure while either ML-KEM-768 or X25519 holds, on
two stored keys instead of a key type of its own (OAS 395, 7171-7331). It
is in the 2.0.0 scope (decision D3, ARCHITECTURE.md §11 M14 phase 4). The
endpoint needs both `keymgmt:use` values in ONE bearer (OAS 7197-7199;
`xwing_kids` checks both, api_crypto.c:3962-3986), which the 1.x token
cache, keyed by one scope string, cannot produce — hence the dependency on
the scope sets of REQ-AUTH-014 (decision D4). The output has the shape of
an ML-KEM result (a 32-byte secret and, for encaps, a ciphertext), so the
user chose to reuse those types and their zeroizing frees over a parallel
X-Wing type family (decision D23, study design question 3). Equal KIDs and
a ciphertext that is not 1120 bytes are deterministic device 400s, so they
are refused locally (decision D8). The X-Wing public-key assembly helper
stays out of 2.0.0 (decision D3): it is one concatenation of two
`ehem_key_get` outputs. External cross-checks need ML-KEM in the test
backend, which the deps wolfSSL 5.7.2 build lacks; they run on the
OpenSSL-backend build and report `CRYPTO_REF_UNSUPPORTED` elsewhere
(decision D13, study design question 11).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-220, tests/unit/test_xwing.c or a
      section of tests/unit/test_pqc.c): encaps sends exactly
      `{"kid":…,"ext_kid":…}`, decaps exactly `{kid, ext_kid, ct(b64)}`
      (body bytes asserted, KIDs in the caller's case); a reply with a
      32-byte `ss` and a 1120-byte `ct` fills `*out` and `alg` reads
      `"X-Wing"`.
      — 2026-11-27 (STEP-M14-220): tests/unit/test_xwing.c
      `test_xwing_bodies_and_one_login` (kid upper case, ext_kid lower
      case, both bodies byte-exact; `ss` / 1120-B `ct` / `alg` "X-Wing"
      filled; decaps `alg` "X-Wing").
- [x] Unit: the token acquisition of the first call carries the eJWT
      `scope` claim `["keymgmt:use:<kid>","keymgmt:use:<ext_kid>"]`
      (captured auth/token body decoded); a following `ehem_xwing_decaps`
      with the same pair, an `ehem_mlkem_encaps(kid)` and an
      `ehem_key_get(ext_kid)` perform no further acquisition (request
      counts asserted); a context holding only a single-value
      `keymgmt:use:<kid>` entry acquires the pair once.
      — 2026-11-27 (STEP-M14-220): test_xwing.c
      `test_xwing_bodies_and_one_login` (the decoded claim is the array;
      decaps, `ehem_mlkem_encaps(kid)` and `ehem_key_get(ext_kid)` carry
      the same bearer, 6 requests, one acquisition — the get record's
      shape is not asserted, it is REQ-KEY-003's) and
      `test_xwing_single_value_entry_acquires_pair` (an
      `ehem_mlkem_encaps(kid)` first — string claim — then the pair
      acquired once with the array claim and serving decaps; two
      acquisitions). Mutation: with a one-value scope the three set tests
      and the mobile case fail.
- [x] Unit: a 401 on the X-Wing request drops the pair's entry and the
      single re-acquisition requests the two-value set.
      — 2026-11-27 (STEP-M14-220): test_xwing.c
      `test_xwing_401_reacquires_pair` (the re-login's claim is the array,
      the retry on a fresh connection with the new bearer, which then
      serves decaps; two acquisitions).
- [x] Unit: NULL `ctx` / `kid` / `ext_kid` / `out` / `ct`, a malformed
      `kid` or `ext_kid`, `kid` equal to `ext_kid` (also when only the
      hex case differs), and decaps `ct_len` 0, 1119 and 1121 →
      `EHEM_ERR_ARG` with http_status 0 and zero transport calls (no token
      request either).
      — 2026-11-27 (STEP-M14-220): test_xwing.c `test_xwing_arg_guards`
      (both calls; also 31 / 33-character and non-hex KIDs, ct_len 1 and
      1088; `*out` NULL, the details asserted; zero requests, zero
      acquisitions). Mutation: without the same-key check the test
      fails.
- [x] Unit: an encaps reply whose `ct` decodes to 1119 or 1121 bytes, an
      `ss` of 31 or 33 bytes, a missing `ss` / `ct`, or bad base64 →
      `EHEM_ERR_PROTOCOL`, `*out` NULL, no leak (ASan).
      — 2026-11-27 (STEP-M14-220): test_xwing.c
      `test_xwing_bad_replies_are_protocol` (nine encaps replies incl. a
      non-string `ct`, and four decaps replies — PROTOCOL / 200, `*out`
      NULL); `./dev test asan` 41/41 with no leak report. Mutation: a `ct`
      of any length accepted → the test fails.
- [x] Unit: device 400 / 403 / 404 / 406 / 409 / 500 →
      `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` / `EHEM_ERR_DEVICE`, each with
      the device status in http_status, for both calls.
      — 2026-11-27 (STEP-M14-220): test_xwing.c
      `test_xwing_device_statuses`.
- [x] Unit (mobile mode, tests/unit/test_mobile.c): an `ehem_xwing_encaps`
      after `ehem_login_mobile` runs exactly one confirmation whose
      `ext/request` `scope` is the two-value JSON array.
      — 2026-11-27 (STEP-M14-220): test_mobile.c new
      `test_xwing_one_confirmation` (one ext/request with the body
      `{"epk":…,"scope":["keymgmt:use:<kid>","keymgmt:use:<ext_kid>"]}`,
      one event/new, one ext/token, then the X-Wing request with the
      bearer; one acquisition).
- [x] Docs: include/ehem/crypto.h documents both calls (keys, the
      combiner, the scope pair, implicit rejection, the shared result
      types with `alg` "X-Wing", `pk_M ‖ pk_X` for callers who publish the
      X-Wing public key); `EHEM_XWING_CT_LEN`, `EHEM_XWING_PUBKEY_LEN`,
      `ehem_xwing_encaps` and `ehem_xwing_decaps` have docs/API-GUIDE.md
      entries.
      — 2026-11-27 (STEP-M14-220): crypto.h (the X-Wing block; the
      combiner label written as its bytes so the header stays free of a
      trailing backslash) and two API-GUIDE rows; the docs_coverage gate
      green on every leg.
- [x] Docs (STEP-M14-270): docs/COVERAGE.md lists both routes as bound.
      — 2026-11-28 (STEP-M14-270): the rebuilt docs/COVERAGE.md (per OAS tag)
      has `POST /api/crypto/pqc/xwing/encaps` (OAS 7172) and
      `POST /api/crypto/pqc/xwing/decaps` (OAS 7257), build All, BOUND (2.0.0),
      `ehem_xwing_encaps` / `ehem_xwing_decaps`, REQ-OPS-014; the one-off path
      check (scratchpad step-m14-270/oas_paths_check.py) finds 89 / 89 paths
      and 94 / 94 operations, every BOUND row with a symbol and a REQ.
- [x] Live on the virtual HEM (STEP-M14-220): an `EHEMTEST` MLKEM768 key
      and an `EHEMTEST` CURVE25519 key (default mode `ECDH`):
      `ehem_xwing_encaps` → `alg` "X-Wing", 32-byte `ss`, 1120-byte `ct`;
      `ehem_xwing_decaps` of that `ct` → the same `ss`; cleanup per
      REQ-TEST-003.
      — 2026-11-27, `v1.3.1-sim`: tests/integration/test_xwing_live.c
      `test_xwing_roundtrip_one_login` on the gcc / wolfSSL 5.6.6, the
      OpenSSL 3.0.13 and the OpenSSL 3.5.9 builds — as stated, one
      acquisition (`ehem_auth_test_acquisitions`) for encaps, decaps and
      an `ehem_key_get` of each key; tracked cleanup.
- [x] Live: the same pair with one byte of `ct_M` changed → `EHEM_OK` with
      a different `ss` (implicit rejection); with `ct_X` replaced by 32
      zero bytes (a low-order point) → `EHEM_ERR_DEVICE`, http_status 406.
      — 2026-11-27, the same runs: as stated.
- [x] Live: `ext_kid` an `EHEMTEST` ED25519 key, `ext_kid` an
      `EHEMTEST` CURVE25519 key created with mode `HPKE`, and `kid` an
      `EHEMTEST` MLKEM512 key → `EHEM_ERR_ARG`, http_status 400; `kid` an
      `EHEMTEST` MLKEM768 key created with mode `HPKE` → encaps `EHEM_OK`,
      decaps `EHEM_ERR_ARG` with http_status 400 (HPKE pairs open only
      through `hpke/open`, OAS 7267-7270); an unknown `ext_kid` →
      `EHEM_ERR_NOT_FOUND`, http_status 404.
      — 2026-11-27, the same runs: `test_xwing_key_rules` — as stated (the
      unknown ext_kid a CURVE25519 key deleted in the test), plus an
      imported (public-only) MLKEM768 kid: encaps OK, decaps ARG / 400.
- [x] Live, external cross-check (a build on the OpenSSL backend, OpenSSL
      ≥ 3.5; a wolfSSL or OpenSSL 3.0 build reports
      `CRYPTO_REF_UNSUPPORTED` and the case is recorded as skipped):
      tests/support crypto_ref generates an ML-KEM-768 and an
      X25519 key pair whose public keys are imported as `EHEMTEST` keys;
      the device encapsulates to the imported pair and a local X-Wing
      decapsulation (crypto_ref ML-KEM-768 + X25519 + SHA3-256 and the
      combiner above) yields the same `ss`; in the other direction a local
      X-Wing encapsulation to `ehem_key_get(kid).pubkey ‖
      ehem_key_get(ext_kid).pubkey` of the device pair is decapsulated by
      `ehem_xwing_decaps` to the same `ss`; decaps on the imported pair →
      `EHEM_ERR_ARG`, http_status 400.
      — 2026-11-27: `test_xwing_external_crosscheck` on the deps-openssl
      scratch build (OpenSSL 3.5.9; tests/support/xwing_ref.c on
      crypto_ref ML-KEM-768 / X25519 / SHA3-256, itself checked against
      the SHA3-256 / SHAKE256 / RFC 7748 vectors and a local round trip,
      scratchpad step-m14-220/refcheck): all three legs as stated; the
      wolfSSL and OpenSSL 3.0.13 builds printed "SKIP …
      CRYPTO_REF_UNSUPPORTED (ML-KEM needs OpenSSL >= 3.5)".
- [x] Recorded in docs/FW-1.3.1-DIFFERENCES.md: whether the virtual HEM
      serves both routes as the OAS describes (scope array accepted,
      statuses above).
      — 2026-11-27 (STEP-M14-220): the X-Wing row — both routes and the
      scope array as the OAS; 403 / 409 not probed (noted).
- [x] Physical validation (STEP-M14-310): the encaps → decaps round trip
      and the low-order `ct_X` 406 repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): the physical 1.3.1-release PPA: test_xwing_live green
      on all three builds. -V log: 'X-Wing encaps -> EHEM_OK', 'X-Wing decaps
      -> EHEM_OK' (same ss, asserted), 'acquisitions for encaps + decaps + two
      gets: 1', 'X-Wing decaps with an all-zero ct_X -> EHEM_ERR_DEVICE, http
      406'. The OpenSSL 3.5.9 external cross-check also ran: device encaps ->
      local decaps and local encaps -> device decaps, same ss.
