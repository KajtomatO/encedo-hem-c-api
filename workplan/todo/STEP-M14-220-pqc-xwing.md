---
id: STEP-M14-220
title: "PQC 1.3.1 — ML-KEM error table and reliable decaps alg, ML-DSA modes (HashML-DSA-SHA256/384/512, ML-DSA-mu) as a `mode` parameter with per-mode length checks, the 30 s lock 409 and the 7300 B body, and X-Wing encaps / decaps over a two-value scope set"
milestone: M14
implements: ["REQ-OPS-007", "REQ-OPS-008", "REQ-OPS-014", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-040", "STEP-M14-160"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the post-quantum bindings match firmware 1.3.1. ML-KEM: the 1.3.1
error table (length mismatch / HPKE-flag key / public-only key → 400 → ARG,
404 → NOT_FOUND, 406 = decapsulation failure only, 409 → STATE), `alg`
reported reliably, encapsulation to imported and HPKE-mode keys documented,
a ciphertext length that fits no parameter set refused client-side. ML-DSA
(on top of STEP-M14-040's `verified` field): `ehem_mldsa_sign` /
`ehem_mldsa_verify` gain `const char *mode` right after `kid` (NULL = pure
ML-DSA) with the five device literals as macros and per-mode message
checks, the sign status table, the 30 s device lock (409 → STATE), verify on
imported ML-DSA public keys, and the 7300 B body limit documented per
parameter set (D14). X-Wing: `ehem_xwing_encaps` / `ehem_xwing_decaps` on an
MLKEM768 + CURVE25519 key pair, authenticated by one bearer for the scope set
`keymgmt:use:<kid> keymgmt:use:<ext_kid>` (STEP-M14-160), reusing the ML-KEM
result types with alg "X-Wing" (D23).

**Notes:**

*Device facts* —
- ML-KEM (OAS 7006-7169; schemas 12430-12491; firmware `crypto.c:3272-3467`):
  encaps takes any ML-KEM key with a public part — key pairs, public keys
  imported with `keymgmt/import` (800 / 1184 / 1568 B), HPKE-mode keys (OAS
  7021-7025); decaps needs an ATTESTED private key without the HPKE flag, and
  `ct` must match the key's set exactly (768 / 1088 / 1568), else 400 (OAS
  7145-7151); implicit rejection: a right-sized wrong `ct` → 200 with an
  unrelated `ss` (OAS 7108-7111); decaps `alg` is written correctly now
  (`api_crypto.c:3884`, DEV-481; OAS 12486-12491 required). Status tables
  OAS 7069-7091 (encaps), 7145-7169 (decaps).
- ML-DSA sign / verify (OAS 7590-7795; schemas 12703-12777): `mode` `ML-DSA`
  (default, msg 1..2048), `HashML-DSA-SHA256` / `-SHA384` / `-SHA512` (msg =
  the host's digest, exactly 32 / 48 / 64 B; verifies only in the same mode),
  `ML-DSA-mu` (msg = mu, exactly 64 B, no `ctx`); an unknown mode or a msg /
  ctx not fitting it → 400 (OAS 7600-7612, 12703-12711; `mldsa_mode_parse`
  `api_crypto.c:83-125`); ctx 1..255. Signatures are hedged (OAS 7596-7597).
  Sign: 400 bad input / not an ATTESTED ML-DSA key, 404 not found (also the
  seed-regeneration lock timeout), 406 signing failed, 409 lock not obtained
  at the signing step, 500 DRBG / memory (OAS 7614-7623, 7633-7635,
  7673-7703). Verify: 200 `{"verified": …}` (STEP-M14-040), any key with a
  public part incl. imported public keys (OAS 7715-7717), 409 when the 30 s
  lock is not obtained (OAS 7729-7730), body ≤ 7300 B — ML-DSA-87 leaves about
  780 B of msg (OAS 7732-7734; the study computes 798 / 726 / 537 B for ctx 0 /
  64 / 255 from the SDK's unformatted body, ML-DSA-65 with ctx 255: 1857 B).
  The device lock wait (30 s, `crypto.c:54`) equals the SDK's default total
  timeout (`EHEM_DEFAULT_TOTAL_TIMEOUT_MS`, `include/ehem/ehem.h:136`), so with
  defaults a contended lock surfaces as EHEM_ERR_NETWORK before the 409.
- X-Wing (OAS 395, 7171-7331; schemas 12493-12539; `api_crypto.c:3989-4270`,
  `crypto.c:3470-3637`): `kid` = MLKEM768 with a public part, `ext_kid` =
  CURVE25519 with the ECDH flag (ECDH_RAW keys qualify; ED25519 and
  HPKE-mode X25519 → 400); both may be public-only for encaps; decaps needs
  both private, no HPKE flag. ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖
  `\.//^\`), ct = ct_M ‖ ct_X = 1120 B, the X-Wing public key pk_M ‖ pk_X =
  1216 B assembled by the host (OAS 7176-7188). One token whose scopes contain
  exactly `keymgmt:use:<kid>` and `keymgmt:use:<ext_kid>`, role M refused (OAS
  7197-7199); check order OAS 7201-7205. Decaps: ct exactly 1120 B else 400;
  406 = decapsulation / X25519 (low-order ct_X) / combiner failure; implicit
  rejection for ct_M (OAS 7256-7331).

*Public API (D14, D23)* — `include/ehem/crypto.h`:
- `EHEM_API ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid, const
  char *mode, const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx,
  size_t sig_ctx_len, ehem_mldsa_signature **out);`
- `EHEM_API ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid, const
  char *mode, const uint8_t *msg, size_t msg_len, const uint8_t *sig_ctx,
  size_t sig_ctx_len, const uint8_t *sig, size_t sig_len);`
- `#define EHEM_MLDSA_MODE_PURE "ML-DSA"`, `EHEM_MLDSA_MODE_HASH_SHA256
  "HashML-DSA-SHA256"`, `EHEM_MLDSA_MODE_HASH_SHA384`,
  `EHEM_MLDSA_MODE_HASH_SHA512`, `EHEM_MLDSA_MODE_MU "ML-DSA-mu"`.
- `EHEM_API ehem_rc ehem_xwing_encaps(ehem_ctx *ctx, const char *kid, const
  char *ext_kid, ehem_mlkem_encaps_result **out);` and `EHEM_API ehem_rc
  ehem_xwing_decaps(ehem_ctx *ctx, const char *kid, const char *ext_kid, const
  uint8_t *ct, size_t ct_len, ehem_mlkem_secret **out);` — results freed (and
  ss zeroized) by the existing `ehem_mlkem_encaps_result_free` /
  `ehem_mlkem_secret_free`; `#define EHEM_XWING_CT_LEN 1120` and
  `EHEM_XWING_PUBKEY_LEN 1216` (names as REQ-OPS-014 fixes them).
- `EHEM_PQC_ALG_SIZE` (16) keeps its value (fits "X-Wing"); its comment loses
  the "may be EMPTY … uninitialized buffer" text (:447-451) and says the
  field is reliable on 1.3.x and also holds "X-Wing" (REQ-OPS-007).

*Code* — `src/proto_crypto.c`:
- ML-KEM (:1270-1478): `ehem_mlkem_decaps` refuses a ct_len other than 768 /
  1088 / 1568 (ARG, no I/O; today 1..1568, :1416-1421); the tolerant `alg`
  copy stays (`copy_alg` :1275-1283, study DQ13); statuses through the device
  table.
- ML-DSA (:1480-1693): `mldsa_build` appends `"mode"` last when non-NULL; ARG
  with no I/O for an empty mode string, and for the known literals: the Hash
  modes with msg_len ≠ 32 / 48 / 64, mu with msg_len ≠ 64 or with a sig_ctx;
  pure keeps 1..2048; unknown strings are sent verbatim (the device's 400 is
  the authority, as with `ehem_sign`'s alg). A body over 7300 B is refused by
  STEP-M14-030's generic pre-check; this step adds the ML-DSA hint to that
  detail for verify ("use HashML-DSA or ML-DSA-mu for long messages") and pins
  the boundary in a unit test with the final body builder.
- X-Wing (new, next to ML-KEM): kid and ext_kid exactly 32 hex and not equal
  ignoring case (the device refuses duplicate scopes, OAS 266) → ARG; the
  request declares the scope set `keymgmt:use:<kid> keymgmt:use:<ext_kid>`
  (kid first, each spelled as sent — the device compares case-sensitively)
  through STEP-M14-160's set request path; encaps body `{kid, ext_kid}`, `ss`
  via `decode_ss` (:1286-1303), `ct` must decode to exactly 1120 B (else
  PROTOCOL); decaps ct_len must be 1120 (else ARG), body `{kid, ext_kid, ct}`;
  alg copied tolerantly. ss is a secret response (REQ-API-014; STEP-M14-190's
  path and its `test_secret_wire` cases if done, else its retrofit list).
- Tags: `implements: REQ-OPS-007` (ML-KEM), `REQ-OPS-008` (ML-DSA),
  `REQ-OPS-014` (X-Wing); crypto.h header list gains REQ-OPS-014.

*Header* — crypto.h :442-544 rewritten: ML-KEM statuses (the "406 = not
ML-KEM / not found / crypto failure" text :476-478 and :489-494 goes),
implicit rejection, encaps to imported / HPKE-mode keys, decaps alg reliable;
ML-DSA: the modes (msg = digest / mu), hedged signatures, the sign table, the
verify result (040's text kept), imported-key verify, the seed-load 404 and
the 409 lock and the timeout advice (`total_timeout_ms` ≥ 65 s under
concurrent ML-DSA use, REQ-OPS-008 — a 30 s seed-load wait can precede the
30 s signing lock; no automatic extension), the per-set message limits;
X-Wing: key requirements, the scope
set (one login — one push in mobile mode — for the pair; `ehem_auth_prefetch`
can seed it), the host-assembled 1216-byte public key (a helper is BACKLOG
item 13).

*Test support (crypto_ref)* — `crypto_ref.h`, `crypto_ref_openssl.c`,
`crypto_ref_wolfssl.c`: SHA3-256 and SHAKE256 (both backends where present),
X25519 keygen / DH (both), ML-KEM-512 / 768 / 1024 keygen / encaps / decaps
and ML-DSA-44 / 65 / 87 keygen / sign (pure, with ctx) / verify — OpenSSL ≥
3.5 only; wolfSSL and OpenSSL 3.0 return `CRYPTO_REF_UNSUPPORTED` and the live
leg skips that part. A backend-free X-Wing combiner helper (SHA3-256 over the
OAS 7183-7186 input) that STEP-M14-230's `hpke_ref.c` reuses. The dev host's
system OpenSSL is 3.0.13 (no ML-KEM / ML-DSA): the external checks run in a
scratch build against the repository's `deps-openssl` prefix (OpenSSL 3.5.9;
`-DCMAKE_PREFIX_PATH=$PWD/deps-openssl -DEHEM_CRYPTO_BACKEND=openssl
-DEHEM_DEPS_LINK=static`), and later on CI's OpenSSL legs (Ubuntu 26.04's
libssl-dev — 3.5.x inferred, not verified).

*Unit tests* — `tests/unit/test_pqc.c` (`verifies: REQ-OPS-007,
REQ-OPS-008`): `test_mldsa_sign_and_verify_bodies` (:180-) — `"mode"` only
when given (NULL mode bodies byte-identical to rev 2; a 32-byte digest with
HashML-DSA-SHA256 ends in `"mode":"HashML-DSA-SHA256"`); ARG with zero
transport calls for HashML-DSA-SHA256 with msg 31 / 33, -SHA384 with 47,
-SHA512 with 63, mu with msg 63 / 65, mu + a 1-byte ctx, an empty mode; mu
with 64 bytes and no ctx sent; an unknown `"ML-DSA-X"` with a 100-byte msg
sent verbatim; the rev-2 guards still hold; sign 400 / 403 / 404 / 406 / 409 /
500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE and verify
400 / 403 / 404 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / STATE /
DEVICE, each with http_status; the 7300 B boundary (a 4627-byte sig with a
1000-byte msg → ARG with no request and no token request; with a 790-byte
msg → sent; one byte over / under the exact limit pinned too); ML-KEM:
decaps ct_len 0, 767, 1087, 1569 and NULL ct → ARG (http_status 0, zero
transport calls), 768 / 1088 / 1568 sent (the round trip's 4-byte ct becomes
1088 B); encaps and decaps 400 / 403 / 404 / 406 / 409 / 500 → ARG /
SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE (`test_pqc_device_errors`
:342- updated).
`test_mldsa_verify_out_of_range_status` (:249) is gone with STEP-M14-040. New
`tests/unit/test_xwing.c` (`verifies: REQ-OPS-014`): encaps body exactly
`{"kid":…,"ext_kid":…}`, decaps `{kid, ext_kid, ct}` (KIDs in the caller's
case); a 32-byte ss + 1120-byte ct reply fills `*out`, `alg` "X-Wing"; the
captured auth/token request's eJWT `scope` claim is the two-value array; the
set entry then serves `ehem_xwing_decaps` on the pair, `ehem_mlkem_encaps(kid)`
and `ehem_key_get(ext_kid)` with no further acquisition; a context holding
only a single-value `keymgmt:use:<kid>` entry acquires the pair once; a 401
drops the pair's entry and the single re-acquisition requests the two-value
set; NULL ctx / kid / ext_kid / out / ct, kid == ext_kid (also in differing
case) and malformed ids → ARG, http_status 0, no transport call and no token
request; decaps ct 0 / 1119 / 1121 → ARG; an encaps reply ct of 1119 / 1121 B,
an ss of 31 / 33 B, a missing ss / ct or bad base64 → PROTOCOL, `*out` NULL;
400 / 403 / 404 / 406 / 409 / 500 mapping for both calls.
`tests/unit/test_mobile.c` (`verifies: REQ-OPS-014`): `ehem_xwing_encaps`
after `ehem_login_mobile` runs exactly one confirmation whose `ext/request`
`scope` is the two-value JSON array.

*Live tests (virtual HEM, EHEMTEST keys)* —
`tests/integration/test_pqc_live.c` (`verifies: REQ-OPS-007, REQ-OPS-008`):
- `test_mlkem_roundtrips_and_alg_probe` (:90-): the truncated-ct probe
  (:114-118) → client ARG; a 768-byte ct to an MLKEM768 key → ARG with
  http_status 400; decaps `alg == "MLKEM768"` asserted (the probe :107-110
  becomes an assertion); MLKEM512 (768-byte ct) and MLKEM1024 (1568-byte ct)
  round trips; a 1087-byte ct → ARG with http_status 0 (local); a tampered
  right-sized ct → 200 and a different ss; an HPKE-mode MLKEM768 key: decaps
  → ARG / 400, encaps → OK; encaps on an MLDSA44 key → ARG / 400; an unknown
  kid → NOT_FOUND / 404.
- `test_mldsa_roundtrips_ctx_and_status_probe` (:139-): HashML-DSA-SHA256
  over `ref_sha256(MSG)` sign → verify in the same mode OK, verified as pure →
  VERIFY_FAILED; mu (SHAKE256 is in both backends — the deps wolfSSL defines
  `WOLFSSL_SHAKE256`): mu from the `ehem_key_get` pubkey, ctx and MSG → sign
  in mu mode → pure verify of MSG with that ctx OK, and a verify in mu mode
  with the same mu OK; sign with an ML-KEM kid → ARG / 400; sign and verify
  with an unknown kid → NOT_FOUND / 404; ML-DSA-87 with a 798-byte msg (pure,
  no ctx) → sign and verify OK, the same verify with a 2048-byte msg → ARG,
  http_status 0, no request.
- OpenSSL ≥ 3.5 builds: an ML-DSA-65 key pair from crypto_ref, the public key
  imported (EHEMTEST label, type MLDSA65), a local pure signature with ctx
  verified on the device → OK, a tampered copy → VERIFY_FAILED; ML-KEM-768
  from crypto_ref imported → device encaps → local decaps equal; local encaps
  to the device key's pubkey → device decaps equal.
New `tests/integration/test_xwing_live.c` (internal link for crypto_ref and
the acquisition count; `verifies: REQ-OPS-014`): an EHEMTEST MLKEM768 +
CURVE25519 (mode ECDH) pair — encaps (`alg` "X-Wing", 32-byte ss, 1120-byte
ct) → decaps equal ss with one login for the set; ED25519 ext_kid, HPKE-mode
CURVE25519 ext_kid and an MLKEM512 kid → ARG / 400; an HPKE-mode MLKEM768
kid → encaps OK, decaps ARG / 400; an unknown ext_kid → NOT_FOUND / 404;
tampered ct_M → 200 with a different ss; an all-zero ct_X → DEVICE / 406;
decaps with an imported (public-only) MLKEM768 kid → ARG / 400; OpenSSL ≥ 3.5:
device encaps to imported pk_M + pk_X whose secrets the test holds → local
X-Wing decaps equal, and local encaps to the device pair's public keys →
device decaps equal.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_xwing_encaps`,
`ehem_xwing_decaps`, `EHEM_XWING_CT_LEN`, `EHEM_XWING_PUBKEY_LEN`,
`EHEM_MLDSA_MODE_PURE`, `EHEM_MLDSA_MODE_HASH_SHA256`,
`EHEM_MLDSA_MODE_HASH_SHA384`, `EHEM_MLDSA_MODE_HASH_SHA512`,
`EHEM_MLDSA_MODE_MU`; the ML-KEM / ML-DSA rows corrected. "Migrating from
1.x": `ehem_mldsa_sign` / `ehem_mldsa_verify` gain `mode` (insert NULL for
pure — same symbol names, so the name-only export gate cannot see this break);
ML-KEM decaps length mismatch 406 → 400 ARG, alg reliable; ML-DSA 409 →
STATE. KNOWN-ISSUES' "PQC endpoint response bugs (fw v1.2.2)" closes in
STEP-M14-270.

*Exports* — append `ehem_xwing_encaps` and `ehem_xwing_decaps` to
`exports_baseline_2.0.txt`.

*Difference log* — X-Wing on `v1.3.1-sim` (both routes, the scope array
accepted, the statuses) and the ML-DSA modes; the 7300 B limit / 413 probed
with a raw HTTP client (a scratch program, not through the SDK); the
HPKE-flag decaps 400; anything the external OpenSSL checks disagree with.

*Cross-repo* — encedo-pkcs11 `src/hem.c:1406` and `:1480` call
`ehem_mldsa_sign` / `ehem_mldsa_verify` (a NULL mode inserted; it gains
`CKM_HASH_ML_DSA`); encedo-hem-tool names them in help text only
(`c/src/keytypes.c:72`). Record for both pin bumps.

*Size:* L.

**Definition of done**
- [ ] ML-KEM: decaps ct length guard, the 1.3.1 status table and docs;
      `test_pqc.c` ML-KEM cases green (`verifies: REQ-OPS-007`).
- [ ] ML-DSA: `mode` in both signatures, the five macros, the per-mode guards
      with zero transport calls, the sign table and verify 409 → STATE, the
      7300 B boundary; `test_pqc.c` ML-DSA cases green (`verifies:
      REQ-OPS-008`).
- [ ] X-Wing: `ehem_xwing_encaps` / `ehem_xwing_decaps` over the two-value
      scope set; `test_xwing.c` green incl. the array scope claim, one login
      for both calls, the single-value miss and the 401 set re-acquisition;
      the `test_mobile.c` one-confirmation case (`verifies: REQ-OPS-014`).
- [ ] crypto_ref: SHA3-256 / SHAKE256 / X25519 on both backends, ML-KEM and
      ML-DSA on OpenSSL ≥ 3.5 with `CRYPTO_REF_UNSUPPORTED` elsewhere; the
      X-Wing
      combiner helper; tests_backend_free gate green.
- [ ] crypto.h PQC section rewritten; `implements: REQ-OPS-007 / 008 / 014`
      tags; `exports_baseline_2.0.txt` gains the two X-Wing names.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_crypto.c`.
- [ ] `./dev test it --virtual` (serialised), both default backends:
      `test_pqc_live` and `test_xwing_live` green (device round trips,
      HashML-DSA, the status cases); the external checks green in one build
      against `deps-openssl` (OpenSSL 3.5.9) on the virtual HEM — the skips on
      the other builds printed, not silent.
- [ ] API-GUIDE rows for every new symbol; the ML-KEM / ML-DSA rows and the
      "Migrating from 1.x" rows written.
- [ ] REQ-OPS-007 / REQ-OPS-008 / REQ-OPS-014 criteria ticked with evidence
      (the STEP-M14-270 docs-sweep / COVERAGE criteria and the "Physical
      validation (STEP-M14-310)" criteria stay open for those steps);
      difference-log rows added; TRACE regenerated.
- [ ] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
