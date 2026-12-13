---
id: REQ-OPS-004
title: Binding for /api/crypto/ecdh — raw ECDH shared secret by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-170 done): needs-reverify → implemented — 7 of 9 criteria ticked (f2819a5: full-length raw Z — P-256 32, P-384 48, P-521 66, X448 56 B — symmetric on the virtual HEM, X25519 equal to the local value, the raw-rule 403 hint unit-proven, HKDF-* refused, peer errors through the device table); the live policy rule's 403 leg (needs a module without raw_ecdh_enabled) and the physical criterion are carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE — raw Z (no `alg`) only with the device policy raw_ecdh_enabled or a key with mode ECDH_RAW, a 403 otherwise that keeps EHEM_ERR_SCOPE_DENIED with a detail hint (decision D15); raw Z is full length (32 / 48 / 66 / 32 / 32 / 56 B), the 1.2.2 truncation record is history; peer errors are 400 / 404 instead of 406 and device statuses follow REQ-API-013; `ehem_ecdh` refuses the HKDF-* algs (they belong to `ehem_ecdh_hkdf`, REQ-OPS-013); live raw tests use ECDH_RAW keys; verified → needs-reverify until STEP-M14-170 is done
source: ARCHITECTURE.md §6, §11 (M6); encedo-hem-api-doc crypto/ecdh.md; encedo_firmware api_crypto.c api_post_crypto_ecdh + crypto.c CRYPTO_ECDH/CRYPTO_DeriveKey (fw v1.2.2); HEM-SDK-7 (ECDH), HEM-OP-1; approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D15 (`ehem_ecdh` keeps raw / hashed output and rejects HKDF-* algs; raw Z full length; the raw 403 keeps EHEM_ERR_SCOPE_DENIED with the hint "needs device policy raw_ecdh_enabled or a key created with mode ECDH_RAW"; live raw tests create keys with mode ECDH_RAW), D2 (device status mapping, REQ-API-013) and D8 (HKDF inputs on `ehem_ecdh` made impossible) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 345 (403 for policy-gated features), 380-384 (device policy; ECDH_RAW keys give raw Z without the policy, DEV-520), 472-477 (ECDH_RAW mode; the raw rule checked after the agreement), 6575-6737 (`POST /api/crypto/ecdh`: curves and low-order peers 6582-6588, raw-secret policy 6590-6599, field check order 6632-6635, statuses 6685-6715), 11650-11660 (`pubkey` format, ≤ 70 B; X25519 u-coordinate for an Ed25519 `kid`), 12276-12312 (`CryptoEcdhRequest`, the `alg` vocabulary and the raw rule 12307-12312), 12348-12356 (`CryptoEcdhReply`: raw Z 32 / 48 / 66 / 56 B) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:2557 (`api_post_crypto_ecdh`; the raw policy check after the agreement at :2919-2924) and :145-167 (`crypto_ecdh_status`), Firmware/src/crypto.c:3094 (`CRYPTO_ECDH`; raw output at its full length :3164-3166) and :600 (`CRYPTO_DeriveKey`) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items ecdh-raw-policy, ecdh-raw-full-length, ecdh-peer-errors, ecdh-hkdf, crypto-status-reform; design questions 11, 15, 16) and cross-cutting study (item auth-403-remaps-unchanged); baseline run 2026-11-26 on the virtual HEM (test_ecdh_live: raw ECDH on plain `ECDH` keys → 403; findings N4 — P-384 raw Z 48 B, P-521 66 B, symmetric, with ECDH_RAW keys — and N5 — mode ECDH_RAW through `ehem_key_create` works, raw P-256 Z 32 B; the P-256 × X25519 family mismatch is 400; `GET /api/system/config` shows `policy: []`)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-KEY-006", "REQ-KEY-005", "REQ-API-013", "REQ-API-014"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Binding for /api/crypto/ecdh — raw ECDH shared secret by KID

The SDK SHALL provide `ehem_ecdh(ctx, kid, ext_kid, pubkey, pubkey_len,
alg, &out)` over `POST /api/crypto/ecdh`, performing ECDH between the
device key `kid` and exactly one peer — `ext_kid` (a key in the repo) or
`pubkey` (a caller-supplied raw public key, base64-encoded by the binding)
— and returning the decoded `ecdh` bytes, the full-length raw shared
secret Z or, with `alg`, its digest, in a caller-owned, zeroized-on-free
struct.

- **Scope:** exact `keymgmt:use:<kid>` on the primary kid, role `M`
  refused; no scope is checked on `ext_kid` (OAS 6601-6608, 11645-11648).
  Same cached per-KID token as get / sign (REQ-AUTH-002).
- **Keys and peers:** `kid` is an ECDH private key — P-256, P-384, P-521,
  secp256k1, X25519, X448, or Ed25519 with `ECDH` (used as X25519); the
  modes `ECDH_RAW` / `ECDH_RAW,ExDSA` carry `ECDH` too (OAS 6582-6588,
  12286-12290). A stored `ext_kid` carries `ECDH` and the curve of `kid`
  (X25519 and Ed25519 + ECDH are interchangeable). A `pubkey` has the
  curve's raw format: compressed X9.63 of 33 / 49 / 67 / 33 bytes for the
  NIST curves and secp256k1 (the format `ehem_key_get` returns, REQ-KEY-006,
  so get(peer) → ecdh(pubkey) composes), raw little-endian 32 / 56 bytes for
  X25519 / X448, and for an Ed25519 `kid` the 32-byte X25519 u-coordinate,
  not an Ed25519 point (OAS 11655-11660). The device lets `ext_kid` win
  when both are sent; the SDK stays stricter: both or neither →
  `EHEM_ERR_ARG`.
- **`alg`** (optional, passed verbatim, NULL omits): `SHA2-256`,
  `SHA2-384`, `SHA2-512`, `SHA3-256`, `SHA3-384`, `SHA3-512` — the device
  returns that digest of Z (32 / 48 / 64 bytes) instead of Z. An `alg`
  starting with `HKDF-` is refused locally with `EHEM_ERR_ARG` and a detail
  pointing to `ehem_ecdh_hkdf` (REQ-OPS-013, decision D15): this binding
  sends no HKDF parameters, and the device would not read any without an
  HKDF alg (OAS 6628-6630).
- **Raw Z** (no `alg`): returned at its full length — 32 bytes for P-256,
  secp256k1 and X25519, 48 for P-384, 66 for P-521, 56 for X448 (OAS
  12355-12356; crypto.c:3164-3166). The 1.2.2 truncation to 32 bytes is
  gone, so the raw value of a > 256-bit curve now equals what a local ECDH
  computes.
- **Raw-secret policy:** the device returns Z only when it has the policy
  `raw_ecdh_enabled` (set once at `auth/init`, REQ-AUTH-011) or `kid` has
  the `ECDH_RAW` flag (mode `ECDH_RAW` / `ECDH_RAW,ExDSA` at
  `ehem_key_create` / `ehem_key_derive`, REQ-KEY-005 / REQ-KEY-009);
  otherwise it answers 403, checked after a successful agreement, with Z
  wiped (OAS 380-384, 6590-6599; api_crypto.c:2919-2924). The SDK keeps
  `EHEM_ERR_SCOPE_DENIED` for it (the device audits it as a scope check)
  and, for a 403 on a request without `alg`, adds to the detail "raw ECDH
  needs device policy raw_ecdh_enabled or a key created with mode
  ECDH_RAW" (decision D15) — binding detail text on the REQ-API-013 row,
  with its `ehem_rc` unchanged; the endpoint has no binding remap. The
  digest variants are not gated.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx` / `kid`
  / `out`; `kid` or `ext_kid` not 32 hex characters; both or neither peer;
  `pubkey_len` 0 or above `EHEM_ECDH_PUBKEY_MAX` (67, the largest valid
  point — the device accepts up to 70); a NULL `pubkey` with a nonzero
  length; an empty `alg`; an `alg` starting with `HKDF-`. An `http://`
  context is refused by REQ-NET-007.
- **Device statuses** (REQ-API-013; OAS 6685-6715, `crypto_ecdh_status`
  api_crypto.c:145-167): 400 — field errors, and from the operation `kid`
  not an ECDH private key, `ext_kid` without `ECDH` or on another curve, a
  `pubkey` of the wrong length, not a valid point, or a low-order X25519 /
  X448 point (all-zero Z) → `EHEM_ERR_ARG` with http_status 400; 403 →
  `EHEM_ERR_SCOPE_DENIED` (above); 404 (kid not found, any `ext_kid` lookup
  failure) → `EHEM_ERR_NOT_FOUND`; 406 (agreement or digest failure) →
  `EHEM_ERR_DEVICE`; 409 → `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`.
- **Secret hygiene:** the response body, the JSON tree and the decode
  buffer of Z are wiped before release (REQ-API-014);
  `ehem_ecdh_secret_free` zeroizes.

**Rationale:** M6 milestone core (ARCHITECTURE §11); the PKCS#11 consumer
derives shared secrets (HEM-SDK-7). The raw endpoint stores nothing —
distinct from `/api/keymgmt/derive` (M7 territory) which HKDFs into a new
stored key.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** three device changes
meet this binding. (1) Raw Z became policy-gated: without `alg` 1.3.1
answers 403 unless the module was personalised with `raw_ecdh_enabled` or
the key carries the new `ECDH_RAW` flag (OAS 380-384, 472-477, DEV-520).
The baseline run saw every raw call of the 1.x live test refused with 403
on the virtual HEM, whose policy is empty, and the same raw call succeed
on a key created with mode `ECDH_RAW` through the unchanged pass-through
of `ehem_key_create` (N5). The user kept the existing rc and asked for a
hint in the detail (D15, study design question 16; the cross-cutting study
had suggested `EHEM_ERR_UNSUPPORTED` — the spec decides) and for live raw
tests on `ECDH_RAW` keys so that they do not depend on the module's
policy (design question 15). (2) Raw Z is returned at full length (OAS
12355-12356): the "doc/firmware conflict" of rev 1 is settled the doc's
way, and the 32-byte pin of the M6 probe now fails (baseline N4: P-384 48
bytes, P-521 66 bytes, both directions equal). (3) The status clean-up
(OAS 434-435) splits the 1.x catch-all 406: a wrong key, peer or curve is
400, a missing key or `ext_kid` 404, only a failed computation stays 406
(baseline: P-256 × X25519 mismatch → 400). 1.3.1 also adds HKDF
post-processing of Z; the user put it into a separate binding
(REQ-OPS-013) so that `ehem_ecdh` never carries HKDF parameters the device
might silently ignore (D15, D8). The 1.2.2 records stay below (fw 1.2.2,
history).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-170): the body carries `{kid}` plus
      exactly one of `{ext_kid}` / `{pubkey(b64)}` and `alg` only when
      given (byte-exact, unchanged from 1.x); `ecdh` is decoded into a
      caller-owned buffer of the decoded length (a 66-byte reply gives
      `secret_len` 66); `_free` NULL-safe and zeroizing.
      — 2026-11-27 (STEP-M14-170): tests/unit/test_ecdh.c 6/6 —
      `test_ecdh_ext_kid_body` (`{"kid":…,"ext_kid":…}` byte-exact on
      `/api/crypto/ecdh`, the 4 decoded bytes, `ehem_ecdh_secret_free(NULL)`),
      `test_ecdh_pubkey_and_alg_body` (`{"kid":…,"pubkey":"AQID",
      "alg":"SHA2-256"}`), new `test_ecdh_full_length_decode` (66-, 48-,
      56- and 32-byte raw replies decode intact, `secret_len` 66 / 48 / 56
      / 32); the zeroizing free: test_secret_wire `test_wire_ecdh` (the
      output's free inside the release window, no released block holds
      the secret).
- [x] Unit: both / neither peer, `pubkey_len` 0 and 68, a malformed kid or
      ext_kid, an empty `alg`, and `alg` `HKDF-SHA2-256` → `EHEM_ERR_ARG`
      with zero transport calls (the HKDF detail names `ehem_ecdh_hkdf`).
      — 2026-11-27 (STEP-M14-170): test_ecdh `test_ecdh_arg_guards` — NULL
      ctx / kid / out, kid "nope", both / neither peer, ext_kid "bad-kid",
      a NULL pubkey with length 3, a pubkey of length 0, a 68-byte pubkey,
      alg "", and `HKDF-SHA2-256` (ext_kid), `HKDF-SHA2-512` (pubkey),
      "HKDF-SHA3-256" → `EHEM_ERR_ARG`, `fake_transport_request_count`
      0, `*out` NULL; the HKDF refusal's detail contains `ehem_ecdh_hkdf`,
      http_status 0. test_arg_refusal `test_crypto_refusals`: the HKDF alg
      refusal replaces a stale device 500 (http_status 0, no payload,
      the detail naming `ehem_ecdh_hkdf`, nothing sent).
- [x] Unit: device 400 → `EHEM_ERR_ARG` (http_status 400), 404 →
      `EHEM_ERR_NOT_FOUND`, 406 → `EHEM_ERR_DEVICE`, 409 →
      `EHEM_ERR_STATE`; a 403 with `alg` NULL → `EHEM_ERR_SCOPE_DENIED`
      whose detail contains "raw_ecdh_enabled" and "ECDH_RAW"; a 403 with
      `alg` `SHA2-256` → `EHEM_ERR_SCOPE_DENIED` without that hint.
      — 2026-11-27 (STEP-M14-170): test_ecdh `test_ecdh_device_errors` —
      400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE, 500 → DEVICE,
      each with its http_status, no device_payload (secret reply), the
      path in the detail and no hint; a 403 to `alg` NULL →
      SCOPE_DENIED / 403, the detail "/api/crypto/ecdh: HTTP 403 (…);
      raw ECDH needs device policy raw_ecdh_enabled or a key created with
      mode ECDH_RAW"; a 403 to `alg` SHA2-256 → SCOPE_DENIED / 403 with
      neither "raw_ecdh_enabled" nor "ECDH_RAW". The hint is keyed on the
      route's own reply status (`ehem_proto_request_json_status`), so a
      403 of the bearer acquisition keeps its own detail. Mutation check:
      the hint removed, and the hint added with an `alg` too — both killed
      by test_ecdh.
- [x] Rev 3: include/ehem/crypto.h documents the raw-secret policy and the
      hint, the full-length raw sizes, Ed25519 + ECDH with an X25519
      `pubkey`, the HKDF refusal and the 1.3.1 statuses — no "TRUNCATED",
      "FIXED 32-byte" or "406 (not found / … indistinguishable)" text is
      left.
      — 2026-11-27 (STEP-M14-170): the `ehem_ecdh` block rewritten (the
      keys and modes incl. `ECDH_RAW`, Ed25519 + ECDH as X25519 and its
      X25519 u-coordinate `pubkey`, the full-length table 32 / 48 / 66 /
      32 / 32 / 56, the raw-secret rule with the hint text, the digest
      algs not gated, the `HKDF-*` refusal pointing to `ehem_ecdh_hkdf`,
      the status table 400 / 403 / 404 / 406 / 409 / 500);
      `EHEM_ECDH_PUBKEY_MAX` notes the device's 70-byte decode. `grep -n
      "TRUNCATED\|FIXED 32-byte\|indistinguishable\|LIVE-CONFIRMED"
      include/ehem/crypto.h` finds nothing.
- [x] Live X25519 cross-check on the virtual HEM: a local X25519 keypair
      from the crypto shim sends its pubkey against an `EHEMTEST`
      CURVE25519 key created with mode `ECDH_RAW`; the raw result equals
      the shim's `ehem_x25519_shared` against the key's public key from
      `ehem_key_get`, byte-exact; the `SHA2-256` variant equals the local
      SHA-256 of that secret (re-prove on fw 1.3.1, virtual HEM).
      — 2026-11-27 (STEP-M14-170, `v1.3.1-sim`, under the hem.lock):
      test_ecdh_live `test_x25519_local_crosscheck` — exactly this, green
      alone on the gcc / wolfSSL 5.6.6 build (17:43Z) and in both full
      legs (`EHEM_TEST_REPEAT=1 ./dev test it --virtual`, wolfSSL
      17:50-18:02Z, and `… --openssl`, OpenSSL 3.0.13 18:02-18:14Z: 24 /
      26 binaries each, the two failures test_wrap_live / test_logger_live
      of STEP-M14-070 / -180); alone again on OpenSSL at 18:15Z.
- [x] Live full length and symmetry: two `EHEMTEST` SECP256R1, two
      SECP384R1 and two SECP521R1 keys, each created with mode `ECDH_RAW` —
      `ecdh(A, ext_kid = B)` == `ecdh(B, ext_kid = A)` with 32 / 48 / 66
      bytes; the P-384 `SHA2-384` variant equals the local SHA-384 of the
      48-byte raw value (tests/support crypto_ref).
      — 2026-11-27 (STEP-M14-170, `v1.3.1-sim`): test_ecdh_live
      `test_nist_ext_kid_symmetry_and_mismatch` (P-256 32 B both ways) and
      `test_full_length_raw` (P-384 48 B, P-521 66 B, and two CURVE448
      `ECDH_RAW` keys 56 B, each equal in both directions; the P-384
      `SHA2-384` equal to the new crypto_ref `ref_sha384` of the 48-byte
      raw Z — wolfSSL and OpenSSL), alone 17:43Z and in both full legs
      (`EHEM_TEST_REPEAT=1 ./dev test it --virtual`, wolfSSL
      17:50-18:02Z, and `… --openssl`, OpenSSL 3.0.13 18:02-18:14Z: 24 /
      26 binaries each, the two failures test_wrap_live / test_logger_live
      of STEP-M14-070 / -180); alone again on OpenSSL at 18:15Z.
- [x] Live policy rule: an `EHEMTEST` CURVE25519 key created with plain
      mode `ECDH` gives a 32-byte `SHA2-256` result; without `alg` it gives
      `EHEM_ERR_SCOPE_DENIED` with the hint — asserted only when the
      module's `ehem_system_config` policy lacks
      `EHEM_POLICY_RAW_ECDH_ENABLED` (REQ-SYS-004; the virtual HEM had
      `policy: []` on 2026-11-26), skipped with a message otherwise
      (REQ-TEST-009).
      — 2026-11-27 (STEP-M14-170), partly — OPEN for the 403 leg: the
      lead re-initialised the virtual HEM at 17:19Z with policy 0x7
      (`raw_ecdh_enabled` set; docs/FW-1.3.1-DIFFERENCES.md, the lead's
      run), so test_ecdh_live `test_raw_policy_rule_and_peer_errors` reads
      the policy through `ehem_system_config` (`has_policy` true, 0x7) and
      takes the skip branch for the hint (printed), asserting instead the
      policy leg: the plain mode-`ECDH` CURVE25519 key gives a 32-byte
      `SHA2-256` result and, without `alg`, `EHEM_OK` with the full 32-byte
      Z equal to the local X25519 — green alone (17:43Z) and in both full
      legs. The 403-with-hint assertion (the other branch of the same
      test) needs a module personalised without `raw_ecdh_enabled`; the
      hint itself is unit-proven (test_ecdh `test_ecdh_device_errors`).
      Carried by the lead to STEP-M14-280 (the self-hosted playground, a
      fresh module with policy `[]`) or STEP-M14-310; the policy is set
      once at the init and this run had no wipe grant (L14). — 2026-11-27/28, lead — a FRESH local hem-playground module (f475f49, loopback only, the user's grant for this session) initialised with policy 0x0 by the replay's helper; the development tree at 6ec6723; scratchpad step-m14-280/ci/replay.sh: test_ecdh_live
      `test_raw_policy_rule_and_peer_errors` read policy 0x0 and asserted the
      403 leg: a plain mode-ECDH key without `alg` → EHEM_ERR_SCOPE_DENIED,
      the detail "/api/crypto/ecdh: HTTP 403 (scope, role or device policy;
      …); raw ECDH needs device policy raw_ecdh_enabled or a key created with
      mode ECDH_RAW"; the `SHA2-256` result 32 B; and the `ehem_ecdh_hkdf`
      functions green without the policy (REQ-OPS-013); verbose alone
      (22:25Z) and in the full run (27 / 27). Also seen at STEP-M14-280 on
      the pre-240 tree (19:26Z).
- [x] Live errors: a P-256 key against a CURVE25519 `ext_kid` →
      `EHEM_ERR_ARG`, http_status 400; an all-zero 32-byte X25519 `pubkey`
      → `EHEM_ERR_ARG`, http_status 400; an unknown `ext_kid` →
      `EHEM_ERR_NOT_FOUND`, http_status 404; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-170, `v1.3.1-sim`): test_ecdh_live
      `test_nist_ext_kid_symmetry_and_mismatch` (P-256 × CURVE25519
      `ext_kid`, raw and `SHA2-256` → ARG / 400) and
      `test_raw_policy_rule_and_peer_errors` (the all-zero X25519 `pubkey`
      → ARG / 400; the unknown `ext_kid` 0000…dead → NOT_FOUND / 404); the
      group's EHEMTEST keys swept in setup and deleted in teardown
      (REQ-TEST-003; residue a read-only list at 18:38Z: the module's two system records, no EHEMTEST key). The probe of the step adds a
      u = 1 X25519 peer, a 31-byte pubkey, X448 × X25519, an ExDSA-only
      kid / ext_kid → 400 (the difference log).
- [x] Physical validation (STEP-M14-310): the X25519 cross-check and the
      P-384 full-length symmetry repeat on the physical 1.3.1 device, and
      the policy rule is checked against the policy that device reports.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_ecdh_live (#73). X25519 raw Z
      on an ECDH_RAW key byte-equals the locally computed secret, and the
      SHA2-256 variant equals local SHA-256 (test passed; no printed line).
      P-384 raw Z is 48 bytes both ways, and SHA2-384 equals local SHA-384 of
      it; P-521 is 66 bytes and X448 is 56 bytes. Policy rule: the device
      reports policy 0x6 (no raw_ecdh_enabled), and raw on a plain ECDH key
      gives EHEM_ERR_SCOPE_DENIED, http 403, with the raw_ecdh_enabled /
      ECDH_RAW hint.

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(the unit criterion is ticked when
moved here: the rev-2 `verified` status rests on STEP-M6-020 —
tests/unit/test_ecdh.c, 5 cases; tests/integration/test_ecdh_live.c, 3
cases live green 2026-07-17)*
- [x] Against the fake transport: body carries `{kid}` plus exactly one of
      `{ext_kid}` / `{pubkey(b64)}` and `alg` only when given; `ecdh` is
      decoded into a caller-owned buffer; `_free` NULL-safe and zeroizing;
      both-or-neither peer args and oversize pubkey → `EHEM_ERR_ARG` with
      zero transport calls; 403/406 mapping (unit tests).
- [x] Live X25519 cross-check (test_ecdh_live, my.ence.do fw v1.2.2-DIAG,
      2026-07-17): a local X25519 keypair from the crypto shim sends its
      pubkey against an `EHEMTEST` CURVE25519 device key; the returned raw
      secret equals the shim-computed `ehem_x25519_shared` against the
      device key's pubkey from `ehem_key_get` — byte-exact; the `SHA2-256`
      variant equals the local SHA-256 of that secret.
- [x] Live ext_kid symmetry (same run): two `EHEMTEST` SECP256R1 mode-ECDH
      keys — `ecdh(A, ext_kid=B)` == `ecdh(B, ext_kid=A)` (32 bytes); a
      family-mismatched pair (P-256 × CURVE25519) → 406/`EHEM_ERR_DEVICE`.
- [x] ~~OPEN~~ **RESOLVED (live probe 2026-07-17, test_ecdh_live):**
      raw-mode P-384 ecdh returned **32 bytes — the firmware truncation is
      confirmed**; the doc's "full curve length" claim is wrong (device >
      doc). Both ext_kid directions agree on the same 32 truncated bytes;
      the `SHA2-384` variant returns 48 bytes (digest of the FULL 48-byte
      secret — so hashed algs are the usable path for >256-bit curves).
      Recorded in the ehem_ecdh() header doc; test pinned to 32 so a
      firmware fix surfaces as a failure to investigate.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      "`kid` must be ECDH-capable (mode `ECDH`); with `ext_kid` both keys
      must be the same family (firmware CRYPTO_DeriveKey type check,
      crypto.c:236) — violations are the device's 406"; "Wrong length → 406
      (device-side)"; "Raw-mode truncation (doc/firmware CONFLICT, device
      arbitrates): … firmware `CRYPTO_ECDH` crypto.c:1679 sets the output
      length to 32 unconditionally"; "Errors: 403 → `EHEM_ERR_SCOPE_DENIED`;
      400/406 → `EHEM_ERR_DEVICE` with detail (406 covers not-found /
      not-ECDH-capable / family mismatch / crypto failure
      indistinguishably)"; scope firmware cite api_crypto.c:1819-1834 (fw
      v1.2.2).
