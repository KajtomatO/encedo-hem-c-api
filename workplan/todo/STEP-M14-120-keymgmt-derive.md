---
id: STEP-M14-120
title: "keymgmt/derive redesign — ehem_key_derive_params (optional peer, none = HMAC-SHA2 parent; hkdf_salt), HKDF-SHA512 encedo-derive:v1:<type> reproduced byte for byte, duplicate 409 STATE"
milestone: M14
implements: ["REQ-KEY-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-100", "STEP-M14-060"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_key_derive` takes one params struct — parent kid, label,
type, an optional peer (`ext_kid` or `pubkey`; none = an HMAC SHA2 parent
whose secret is the IKM), mode, descr, `hkdf_salt` — and its results are
reproduced byte for byte on the virtual HEM as HKDF-SHA512 with info
`encedo-derive:v1:<target type, lowercase>` (D16). Today the live probe pins
"not reproducible" and passes vacuously (baseline: `test_derive_live` passes
by construction, hidden root cause 9).

**Notes:**

*Device facts* — IKM = the ECDH Z of the parent and `ext_kid` / `pubkey`
(full length), or, with neither field, the secret of an HMAC SHA2-256 / 384 /
512 parent (SHA3, SHA1 and other parents → 406); both fields → 400 (OAS
5142-5153; firmware `api_keymgmt.c:2027-2055, 2180-2184`). KDF =
HKDF-SHA512, salt = `hkdf_salt` (1..128 B; absent = no salt), info =
`encedo-derive:v1:<target lowercase>` (e.g. `…:secp256r1`, `…:sha2-256`,
`…:sha1`, `…:aes256`); SECP* targets reduce L + 8 bytes to a scalar in
[1, n-1] (FIPS 186-5 A.2.1); X25519 / X448 / Ed25519 / Ed448 / HMAC / SHA1 /
AES targets store the output as is; keys derived by 1.2.x are not reproduced
(OAS 5155-5162). 18 targets incl. SHA1 (OAS 11590-11596); ML-KEM / ML-DSA /
unknown targets → 400 after the IKM; modes include ECDH_RAW and HPKE (OAS
5164-5170); deriving the same key twice → 409 (was 406; OAS 5170-5171,
5273-5277); an EXTAID descr → 400; scope `keymgmt:derive` or `keymgmt:gen`
(OAS 282, 5174-5176); pubkey ≤ 70 B decoded, type printable 1..16 (OAS
11603-11611, 5243-5244).

*Public API (D16)* — `include/ehem/keymgmt.h`:
`typedef struct ehem_key_derive_params { const char *kid; const char *label;
const char *type; const char *ext_kid; const uint8_t *pubkey; size_t
pubkey_len; /* at most one peer; none = HMAC-SHA2 parent */ const char
*mode; const uint8_t *descr; size_t descr_len; const uint8_t *hkdf_salt;
size_t hkdf_salt_len; } ehem_key_derive_params;`
`EHEM_API ehem_rc ehem_key_derive(ehem_ctx *ctx, const
ehem_key_derive_params *params, char *kid_out);`
(The optional record output and `return_pubkey` are STEP-M14-240's,
REQ-KEY-012.) ARG, no I/O: NULL `params` / `kid_out`; `kid` or a given
`ext_kid` not 32 hex; both peers; a NULL pubkey with a length, or a given
pubkey of length 0 or above 67 B (`EHEM_ECDH_PUBKEY_MAX`); a NULL salt with
a length, or a given salt of length 0 or over the 128-byte cap from
STEP-M14-060; the existing type cap (1..16 printable); label / descr /
EXTAID per STEP-M14-100. Neither peer is valid now. The scope stays
`keymgmt:gen`.

*Code* — `src/proto_keymgmt.c` `ehem_key_derive` (:705-796): the params
struct, the optional peer (the "exactly one" rule at :739-742 goes),
`hkdf_salt` in the body; statuses from the device table (409 → STATE, 400 →
ARG, 406 → DEVICE). `implements: REQ-KEY-009`.

*Header* — keymgmt.h :355-397 rewritten to the documented pipeline; the
"HKDF-SHA256 `encedo-<type>`", "undisclosed transformation", stale-stack
caveat and "406 dedup" texts go.

*Unit tests* — `tests/unit/test_keymgmt.c` (`verifies: REQ-KEY-009`):
`test_derive_ext_kid_body` / `test_derive_pubkey_full_body` move to the
params struct (same bodies); new `test_derive_hmac_parent_body` (no peer
member), `test_derive_salt_body`, `test_derive_409_duplicate` (STATE), 400
→ ARG, 500 → DEVICE, 403 → SCOPE_DENIED; `test_derive_arg_guards`: both
peers, a 68-byte pubkey, a NULL pubkey with a length, a 17-char type, a
65-byte label, a 129-byte or `EXTAID…` descr, a zero-length / NULL-with-length
/ 129-byte salt and a malformed `ext_kid` → ARG with zero requests; neither
peer, a 67-byte pubkey and a 128-byte salt sent; `test_derive_406_device`
kept.

*Live tests (virtual HEM, EHEMTEST keys, wolfSSL and OpenSSL builds)* —
`tests/integration/test_derive_live.c`: `test_hkdf_pipeline_byteexact`
(:117-, today `assert_memory_not_equal`) → `assert_memory_equal` of a
SHA2-256 child derived from a CURVE25519 parent and a local X25519 peer
against `ref_hkdf(REF_SHA512, Z, salt, "encedo-derive:v1:sha2-256")`
(crypto_ref from STEP-M14-060), checked through `ehem_hmac` with the child
vs a local HMAC; the derive-twice probe (:181-227) → STATE / 409 (replacing
the STEP-M14-030 interim pin); `test_secp521_stale_stack_probe` (:245-) →
X25519 → SECP521R1 now derives (no longer refused); new: an HMAC-parent
derive whose parent was itself derived (its secret known locally) →
byte-exact; an HMAC parent of `SHA3-256` → DEVICE / 406; a salt changes the
child; a CURVE25519 target compared through the shim's
`ehem_x25519_keypair_from_seed` against `ehem_key_get`; a SHA1 target (the
20-byte seed STEP-M14-210's OTP live test uses); SECP* targets for
determinism only (a second identical derive → STATE / 409; the shim has no
scalar · G); an HPKE-only parent → DEVICE / 406; a target `MLKEM768` → ARG
/ 400. `test_exact_derive_scope_probe` (:267-) asserts the 200 of the exact
`keymgmt:derive` scope through the internal request path.

*Docs* — API-GUIDE entry for `ehem_key_derive_params` (docs_coverage); the
keymgmt row (:298 "device-side-only reproducibility" → reproducible
HKDF-SHA512). "Migrating from 1.x": the `ehem_key_derive` signature, the
optional peer, the KDF change (1.2.x-derived keys differ). Cross-repo:
encedo-hem-tool `keys derive`.

*Difference log* — byte-exactness per target class and the SECP L + 8
determinism as the virtual HEM shows them.

*Size:* M.

**Definition of done**
- [ ] `ehem_key_derive_params` and the new `ehem_key_derive`; optional peer;
      `hkdf_salt`; the ARG rules; `implements: REQ-KEY-009`.
- [ ] Unit cases listed above green (`verifies: REQ-KEY-009`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef); MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_keymgmt.c`.
- [ ] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_derive_live` green with the byte-exact legs (ECDH parent, HMAC
      parent, salt, CURVE25519 target, SHA1 target) and the 406 / 409 / 400
      refusal legs; no integration test green before this step fails after
      it.
- [ ] keymgmt.h docs, the API-GUIDE entry and the "Migrating from 1.x" rows
      written.
- [ ] REQ-KEY-009 criteria ticked with evidence; difference-log rows added;
      TRACE regenerated.
