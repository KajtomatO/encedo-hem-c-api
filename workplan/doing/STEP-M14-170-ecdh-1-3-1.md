---
id: STEP-M14-170
title: "ECDH 1.3.1 — the raw-secret rule (device policy raw_ecdh_enabled or an ECDH_RAW key) with a 403 hint, full-length raw Z, 400 / 404 peer errors, HKDF-* refused by ehem_ecdh, and the new ehem_ecdh_hkdf over hkdf_args (1..8 derivations, outputs zeroized on free)"
milestone: M14
implements: ["REQ-OPS-004", "REQ-OPS-013", "REQ-API-013"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-060", "STEP-M14-080"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_ecdh` works on firmware 1.3.1 for raw and hashed output:
raw Z comes back at its full length (32 / 48 / 66 / 56 B for P-256 /
P-384 / P-521 / X448; 32 for secp256k1 / X25519), a raw-mode 403 says that
the key needs mode `ECDH_RAW` or the device policy `raw_ecdh_enabled`, the
peer and lookup errors arrive through the device table (400 → ARG, 404 →
NOT_FOUND, 406 → DEVICE, 409 → STATE), and an `HKDF-*` alg is refused with
EHEM_ERR_ARG; the new `ehem_ecdh_hkdf` sends 1..8 HKDF derivations as
`hkdf_args` and returns every output in a caller-owned result that is
zeroized on free (D15). The live ECDH tests create their raw-mode keys with
mode `ECDH_RAW` (no dependence on the module's policy) and check the HKDF
outputs byte for byte against a local HKDF.

**Notes:**

*Device facts* — POST /api/crypto/ecdh (OAS 6575-6720; schemas
CryptoEcdhHkdfArgsItem 12250-12274, CryptoEcdhRequest 12276-12346,
CryptoEcdhReply 12348-12362):
- Raw rule: without `alg`, Z is returned only with the device policy
  `raw_ecdh_enabled` (set once in `cfg.policy` of auth/init) or when `kid`
  carries the `ECDH_RAW` flag (mode `ECDH_RAW` / `ECDH_RAW,ExDSA`); otherwise
  403 — checked after the agreement, so every field 400 and the lookup /
  ECDH 404 / 400 / 409 / 406 / 500 come first, Z is wiped, audit
  `FAILED_SCOPE_CHECK` with data `raw_ecdh_enabled` (OAS 380-384, 472-477,
  6590-6599, 6699-6703; firmware `api_crypto.c:2919-2924`). Hashed and HKDF
  algs are not gated. Baseline: all three `test_ecdh_live` functions fail
  with 403 on plain ECDH keys (the module's config reports `policy:[]`); a
  key created with mode `ECDH_RAW` through today's pass-through gives 200
  (finding N5).
- Raw Z full length (OAS 12355-12356; `crypto.c:3164-3167`): the 1.2.2
  32-byte truncation is gone (finding N4: P-384 48 B, P-521 66 B, symmetric).
- Peers: an X25519 or Ed25519+ECDH `kid` (converted to X25519) accepts an
  X25519 or Ed25519+ECDH `ext_kid` (OAS 6585-6587); 400 for a kid that is not
  an ECDH private key, an ext_kid without ECDH or on another curve, a pubkey
  of the wrong length / not a point, a low-order X25519 / X448 peer; 404 for
  an unknown kid and for any ext_kid lookup failure; 406 = computation /
  hash / HKDF failure; 409 = FLS / not initialised / busy / repository not
  ready (OAS 6685-6715; `crypto_ecdh_status`, `api_crypto.c:145-167`).
  pubkey ≤ 70 B decoded on the device — the SDK keeps its 67-byte cap
  (`EHEM_ECDH_PUBKEY_MAX`, the largest valid key) and its both / neither → ARG
  rule (the device lets ext_kid win when both are sent).
- HKDF: algs `HKDF-SHA2-256` / `-384` / `-512`; IKM = Z, salt =
  `hkdf_salt`, info = `hkdf_ctx` used as is (no Encedo label), `hkdf_len`
  16..128 (default 32 / 48 / 64); `hkdf_args` = 1..8 items {`hkdf_salt`,
  `hkdf_ctx`, `hkdf_len`}, each field optional with the single fields'
  rules; the reply is the array `hkdf` in item order and never Z; it excludes
  the single fields, needs an HKDF alg, and is validated in full before
  anything is derived (OAS 6594-6599, 6632-6635, 6649-6684, 12250-12346;
  `api_crypto.c:2688-2911`, `crypto.c:3211-3259`). A decoded `hkdf_ctx`
  starting `encedo-` → 400 (OAS 385-387). Without an HKDF alg the hkdf_*
  fields are not even read (OAS 6626-6630) — the reason the HKDF inputs live
  in their own function.

*Public API (D15)* — `include/ehem/crypto.h`:
- `#define EHEM_ECDH_HKDF_SHA2_256 "HKDF-SHA2-256"`,
  `EHEM_ECDH_HKDF_SHA2_384`, `EHEM_ECDH_HKDF_SHA2_512`;
  `#define EHEM_ECDH_HKDF_ITEMS_MAX 8`, `EHEM_HKDF_LEN_MIN 16`,
  `EHEM_HKDF_LEN_MAX 128`; salt / info caps are `EHEM_HKDF_SALT_MAX` /
  `EHEM_HKDF_CTX_MAX` (128 each), which STEP-M14-060 introduces (REQ-OPS-006).
- `typedef struct ehem_hkdf_item { const uint8_t *salt; size_t salt_len;
  const uint8_t *info; size_t info_len; size_t len; /* 0 = the alg's default
  32 / 48 / 64 */ } ehem_hkdf_item;`
- `typedef struct ehem_hkdf_outputs { size_t count; uint8_t
  *okm[EHEM_ECDH_HKDF_ITEMS_MAX]; size_t okm_len[EHEM_ECDH_HKDF_ITEMS_MAX]; }
  ehem_hkdf_outputs;`
- `EHEM_API ehem_rc ehem_ecdh_hkdf(ehem_ctx *ctx, const char *kid, const char
  *ext_kid, const uint8_t *pubkey, size_t pubkey_len, const char *alg, const
  ehem_hkdf_item *items, size_t n_items, ehem_hkdf_outputs **out);`
- `EHEM_API void ehem_hkdf_outputs_free(ehem_hkdf_outputs *o);` — zeroizes
  every output; NULL-safe.
- `ehem_ecdh` keeps its signature; an alg beginning `HKDF-` → ARG ("use
  ehem_ecdh_hkdf"), no I/O.

*Code* — `src/proto_crypto.c`:
- `ehem_ecdh` (:339-429): the HKDF-alg refusal; on EHEM_ERR_SCOPE_DENIED with
  http_status 403 and `alg == NULL`, the last-error detail gains "raw ECDH
  needs device policy raw_ecdh_enabled or a key created with mode
  ECDH_RAW" (REQ-OPS-004's text) (rc and http_status unchanged; the device
  audits it as a scope
  failure too); the hashed-mode 403 keeps the plain scope text. The output
  length comes from the decoded field — no code change for full-length Z.
- `ehem_ecdh_hkdf` (new): shares `check_peer_args` (:46-77) and
  `add_peer_fields` (:79-95); alg allowlist = the three HKDF literals (the
  SDK needs the hash to know the default lengths); ARG with no I/O for
  NULL ctx / kid / items / out, malformed kid / ext_kid, both / neither peer,
  n_items 0 or > 8, a NULL salt / info with a length, salt or info over 128
  B, an info whose first 7 bytes are `encedo-` (the prefix check
  STEP-M14-060 adds; `encedo` alone is sent), len not 0 and outside 16..128.
  Body `{kid, ext_kid | pubkey, alg, hkdf_args: [{hkdf_salt?, hkdf_ctx?,
  hkdf_len?}, …]}` — a zero salt_len / info_len / len omits that member; one
  derivation is one item (the device makes the same wc_HKDF call either way,
  `api_crypto.c:2869` vs `crypto.c:3244-3253`). Reply: `hkdf` must be an array
  of exactly n_items strict-base64 strings, each decoding to its item's len
  (or the alg default) — anything else, and a reply carrying `ecdh` instead
  of `hkdf`, → PROTOCOL with the partial outputs zeroized and `*out` NULL.
  Scope `keymgmt:use:<kid>` as sent (OAS 6601-6608).
- `src/json.h` (:90-111, the object builders — no array builder) /
  `src/json.c`: an
  array-of-objects builder (e.g. `ehem_json *ehem_json_add_array(ehem_json
  *obj, const char *key)` + `ehem_json *ehem_json_array_add_object(ehem_json
  *arr)`); STEP-M14-160 adds a string-array builder — whichever lands first
  adds the shared array primitive.
- `implements: REQ-OPS-004` stays at `ehem_ecdh`; `implements: REQ-OPS-013`
  at `ehem_ecdh_hkdf`; the crypto.h file header `implements:` list gains
  REQ-OPS-013.
- Secret hygiene: Z and the HKDF outputs are secret responses (REQ-API-014).
  If STEP-M14-190 is done, both bindings use its secret request path; if not,
  STEP-M14-190's retrofit list covers them.

*Header* — crypto.h :136-195 rewritten: the "FIXED 32-byte length …
TRUNCATED … LIVE-CONFIRMED" caution (:169-175) goes; the full-length table;
the raw rule and the `ECDH_RAW` mode; Ed25519+ECDH as X25519; the statuses
(400 → ARG with http_status 400, 404 → NOT_FOUND incl. every ext_kid lookup
failure, 406 → DEVICE, 409 → STATE) replace "400 and 406 … indistinguishable"
(:179-181); HKDF algs → `ehem_ecdh_hkdf`. The new function's doc: no Encedo
label (unlike cipher / wrap / derive), outputs in item order, zeroized on
free, not gated by the raw policy.

*Unit tests* — `tests/unit/test_ecdh.c` (`verifies: REQ-OPS-004`):
`test_ecdh_device_errors` (:228-236) → 400 → ARG (http_status 400), 404 →
NOT_FOUND, 406 → DEVICE, 409 → STATE, 403 with alg NULL → SCOPE_DENIED and
the detail names `ECDH_RAW`, 403 with alg SHA2-256 → no hint;
`test_ecdh_arg_guards` (:157-) gains `HKDF-SHA2-256` → ARG with
`fake_transport_request_count() == 0`; a 66-byte raw reply decodes intact.
New `tests/unit/test_ecdh_hkdf.c` (`ehem_add_unit_test`; `verifies:
REQ-OPS-013`): byte-exact bodies for a pubkey call with two items (one with
salt, info and len; one empty → `{}`), an ext_kid call with one item, and
eight items (members omitted when 0) — never a top-level `hkdf_*` field;
every guard above (also `alg` "SHA2-256" / "HKDF-SHA3-256" / NULL) → ARG
with zero transport calls; `encedo` (6 B) info sent; a two-output reply
decoded in order (`count` 2); reply with 1 element for 2 items → PROTOCOL;
an element one byte short → PROTOCOL; len 0 checks the default 32 / 48 / 64;
a non-array `hkdf`, a non-string element or an `ecdh` member instead of
`hkdf` → PROTOCOL with `*out` NULL; 400 / 403 / 404 / 406 / 409 mapping;
after `ehem_key_get` on the same kid no second token acquisition;
`ehem_hkdf_outputs_free` zeroizes and accepts NULL.
`tests/unit/test_json.c`: the array builder (nested objects, print bytes).

*Live tests (virtual HEM, EHEMTEST keys, both backends)* —
`tests/integration/test_ecdh_live.c` (`verifies: REQ-OPS-004, REQ-OPS-013`):
- `test_x25519_local_crosscheck` (:90-): the CURVE25519 key (:108) created
  with mode `ECDH_RAW`; raw Z equals the shim's local X25519
  (`ehem_x25519_shared`); the `SHA2-256` check against the local SHA-256
  stays.
- `test_nist_ext_kid_symmetry_and_mismatch` (:149-): SECP256R1 keys (:158-159)
  with mode `ECDH_RAW`; symmetric raw Z; the P-256 / X25519 family mismatch
  (:169-174) → ARG with http_status 400 (was 406 DEVICE).
- `test_p384_raw_truncation_probe` (:184-207) → a full-length test: P-384 48 B
  and P-521 66 B, symmetric in both directions; the P-384 `SHA2-384` variant
  equals the local SHA-384 of the 48-byte raw value (crypto_ref); CURVE448
  with `ECDH_RAW` 56 B symmetric (the shim has no X448 — symmetry only).
- New: a plain mode-`ECDH` key without alg → SCOPE_DENIED with the hint when
  the module's policy lacks `raw_ecdh_enabled` (read with
  `ehem_system_config` `policy`, STEP-M14-080, which precedes this step in the
  numbering — the virtual HEM reports `policy:[]`; skipped with a message when
  the policy has it; if the field is not there yet, the outcome is printed
  instead of asserted and that REQ-OPS-004 criterion stays open until the
  assertion runs), and the same key with SHA2-256 → 32 bytes; an unknown
  ext_kid → NOT_FOUND; an all-zero X25519 pubkey →
  ARG / 400.
- New: `ehem_ecdh_hkdf` on a plain-ECDH CURVE25519 key with a local X25519
  peer: HKDF-SHA2-256 with two items (salt + info + 32; info only + 64) and
  HKDF-SHA2-512 with one item of `len` 0 (the 64-byte default) — each output
  equals `ref_hkdf(REF_SHA256 / REF_SHA512, Z_local, salt, info, len)`
  (crypto_ref from STEP-M14-060); two plain-ECDH SECP256R1 keys A and B give
  equal outputs for `ehem_ecdh_hkdf(A, ext_kid = B)` and `(B, ext_kid = A)`
  with the same items; an unknown ext_kid → NOT_FOUND (http_status 404);
  works without the raw policy.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_ecdh_hkdf`,
`ehem_hkdf_item`, `ehem_hkdf_outputs`, `ehem_hkdf_outputs_free`,
`EHEM_ECDH_HKDF_SHA2_256`, `EHEM_ECDH_HKDF_SHA2_384`,
`EHEM_ECDH_HKDF_SHA2_512`, `EHEM_ECDH_HKDF_ITEMS_MAX`, `EHEM_HKDF_LEN_MIN`,
`EHEM_HKDF_LEN_MAX` (the docs_coverage gate demands each); the `ehem_ecdh` row
(:310, "raw mode truncates to 32 B on fw v1.2.2") rewritten. "Migrating from
1.x" rows: raw output is now full length (a caller that sized 32 bytes for
P-384 / P-521 / X448 gets 48 / 66 / 56); raw needs the policy or an `ECDH_RAW`
key (403 → SCOPE_DENIED with the hint); `HKDF-*` algs only through
`ehem_ecdh_hkdf`; device 400 → ARG.

*Exports* — append `ehem_ecdh_hkdf` and `ehem_hkdf_outputs_free` to the
working `tests/unit/exports_baseline_2.0.txt` (STEP-M14-020).

*Difference log* — rows: the raw-rule order on `v1.3.1-sim` (an unknown kid
without alg → 404 before the 403, OAS 6594-6597); full-length Z (baseline N4);
`hkdf_args` and the single HKDF fields served by the sim; the low-order peer
400; the ECDH_RAW pass-through (N5).

*Cross-repo* — encedo-pkcs11 `src/hem.c:1249` (CKM_ECDH1_DERIVE TBD) can bind
`ehem_ecdh` now that Z is full length; encedo-hem-tool only names `ehem_ecdh`
in help text (`c/src/keytypes.c:54,60`). Record for their pin bumps.

*Size:* M.

**Definition of done**
- [ ] `ehem_ecdh`: `HKDF-*` alg → ARG with zero transport calls; the raw-mode
      403 carries the hint (SCOPE_DENIED, http_status 403), the hashed 403
      does not; 400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE in
      `test_ecdh.c` (`verifies: REQ-OPS-004`).
- [ ] `ehem_ecdh_hkdf`, `ehem_hkdf_outputs_free`, the two types and the
      macros in crypto.h; `test_ecdh_hkdf.c` green — byte-exact 1- and 8-item
      bodies, every guard with zero transport calls, count / length
      mismatches → PROTOCOL (`verifies: REQ-OPS-013`); the JSON array builder
      covered in `test_json.c`.
- [ ] crypto.h ECDH text rewritten (no truncation caution; raw rule;
      Ed25519+ECDH; the status table); `implements: REQ-OPS-004` /
      `REQ-OPS-013` tags at the bindings and in the file header list.
- [ ] `exports_baseline_2.0.txt` lists `ehem_ecdh_hkdf` and
      `ehem_hkdf_outputs_free`; `export_symbols` green.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (export_symbols,
      public_headers_dep_free, docs_coverage, ascii_strings,
      tests_backend_free, consumer_interface, subdir_consumer); MinGW
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_crypto.c`
      and `src/json.c`.
- [ ] `./dev test it --virtual` (serialised: no `-j`, no concurrent run on the
      module), wolfSSL and `--openssl` builds: `test_ecdh_live` green — raw Z
      of `ECDH_RAW` keys full length and symmetric (P-256 32, P-384 48, P-521
      66, X448 56), X25519 raw equal to the local value, family mismatch →
      ARG / 400, unknown ext_kid → NOT_FOUND, low-order peer → ARG / 400, the
      plain-ECDH raw 403 with the hint (policy off), HKDF outputs byte-equal
      to `ref_hkdf` for SHA2-256 and SHA2-512, symmetric SECP256R1 HKDF
      outputs, `ehem_ecdh_hkdf` unknown ext_kid → NOT_FOUND.
- [ ] API-GUIDE rows for every new symbol, the `ehem_ecdh` row corrected, the
      "Migrating from 1.x" rows written.
- [ ] REQ-OPS-004 / REQ-OPS-013 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310);
      difference-log rows added; TRACE regenerated
      (`scripts/trace/trace_gen.py requirements/TRACE.md`).
- [ ] Tracing (lead decision 2026-11-27): this step carries REQ-API-013's ECDH live leg (a family-mismatched peer → `EHEM_ERR_ARG`, http_status 400) and depends on STEP-M14-080 for `ehem_config_info.policy`, so REQ-OPS-004's policy-dependent live criterion is asserted (not only printed).
