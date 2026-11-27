---
id: REQ-OPS-013
title: ECDH with HKDF derivations (hkdf_args) — ehem_ecdh_hkdf
status: approved
priority: must
revision: 1
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D15 — `ehem_ecdh` keeps raw / hashed output and rejects the HKDF-* algs, a new `ehem_ecdh_hkdf` over `hkdf_args` with 1..8 items {salt, info, len}; decision D3 — ECDH HKDF derivations are in the 2.0.0 scope; decision D8 — the reserved HKDF prefix `encedo-` of a decoded `hkdf_ctx` pre-validated; decision D2 — device-request status mapping); ARCHITECTURE.md §11 M14 phase 4 and the decomposition decisions ("ECDH HKDF derivations"); OAS 1.3.1 385-387 (reserved prefix), 439-441 (`hkdf_args` among the 1.3.1 changes), 6575-6737 (`POST /api/crypto/ecdh`: HKDF over Z, `hkdf_args` needs an `HKDF-*` `alg` and never returns Z 6597-6599, field check order 6628-6635, examples 6649-6668, statuses 6685-6715), 12250-12274 (`CryptoEcdhHkdfArgsItem`), 12276-12346 (`CryptoEcdhRequest`: the HKDF algs and "no internal label" 12295-12312, `hkdf_args` 12336-12346), 12348-12362 (`CryptoEcdhReply` `hkdf`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:2557-2986 (`api_post_crypto_ecdh`; HKDF algs :2688-2700, `hkdf_args` validation :2788-2840, one ECDH then one `wc_HKDF` per item :2842-2911, statuses `crypto_ecdh_status` :145-167), Firmware/src/crypto.c:3211-3259 (the single-HKDF path, the same `wc_HKDF` call) and Firmware/src/crypto.h:33-35 (`CRYPTO_HKDF_SALT_MAX_LENGTH` / `CRYPTO_HKDF_CTX_MAX_LENGTH` 128, `CRYPTO_ECDH_HKDF_ARGS_MAX` 8) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (items ecdh-hkdf, hkdf-reserved-and-silent-ignores, crypto-ref-gains; design question 11; SDK src/json.h:93-111 — no array builder yet)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-OPS-004", "REQ-API-013", "REQ-API-014"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# ECDH with HKDF derivations (hkdf_args) — ehem_ecdh_hkdf

The SDK SHALL provide `ehem_ecdh_hkdf(ctx, kid, ext_kid, pubkey,
pubkey_len, alg, items, n_items, &out)` over `POST /api/crypto/ecdh`,
always sending an `HKDF-SHA2-*` `alg` with an `hkdf_args` array of 1..8
items and returning every item's HKDF output, in item order, in a
caller-owned result that is zeroized on free.

- **Public surface** (include/ehem/crypto.h, each symbol with a
  docs/API-GUIDE.md entry):
  ```c
  #define EHEM_ECDH_HKDF_SHA2_256  "HKDF-SHA2-256"
  #define EHEM_ECDH_HKDF_SHA2_384  "HKDF-SHA2-384"
  #define EHEM_ECDH_HKDF_SHA2_512  "HKDF-SHA2-512"
  #define EHEM_ECDH_HKDF_ITEMS_MAX 8
  #define EHEM_HKDF_LEN_MIN        16
  #define EHEM_HKDF_LEN_MAX        128
  typedef struct ehem_hkdf_item {
      const uint8_t *salt; size_t salt_len;   /* 1..EHEM_HKDF_SALT_MAX; NULL/0 = no salt */
      const uint8_t *info; size_t info_len;   /* 1..EHEM_HKDF_CTX_MAX; NULL/0 = empty info */
      size_t         len;                     /* 0 = alg default (32/48/64); else 16..128 */
  } ehem_hkdf_item;
  typedef struct ehem_hkdf_outputs {
      size_t   count;
      uint8_t *okm[EHEM_ECDH_HKDF_ITEMS_MAX];
      size_t   okm_len[EHEM_ECDH_HKDF_ITEMS_MAX];
  } ehem_hkdf_outputs;
  EHEM_API ehem_rc ehem_ecdh_hkdf(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                                  const uint8_t *pubkey, size_t pubkey_len, const char *alg,
                                  const ehem_hkdf_item *items, size_t n_items,
                                  ehem_hkdf_outputs **out);
  EHEM_API void ehem_hkdf_outputs_free(ehem_hkdf_outputs *o);   /* zeroizes; NULL-safe */
  ```
  `EHEM_HKDF_SALT_MAX` and `EHEM_HKDF_CTX_MAX` (128 each) are the shared
  HKDF limits of REQ-OPS-006. `ehem_hkdf_item` is caller-allocated without
  `abi_size`, so its layout is fixed for the 2.x line (REQ-API-012).
- **Wire form:** `{kid, ext_kid | pubkey(base64), alg, hkdf_args:[…]}`,
  one object per item: `hkdf_salt` (the item's `salt`), `hkdf_ctx` (its
  `info`) and `hkdf_len` (its `len`), each present only when given — an
  item with nothing given is `{}` (no salt, empty info, the alg's default
  length). The top-level `hkdf_salt` / `hkdf_ctx` / `hkdf_len` fields are
  never sent (the device refuses them next to `hkdf_args`, OAS
  12342-12346); one derivation is one item, which the device computes with
  the same `wc_HKDF` call as the single form (api_crypto.c:2842-2911 vs
  crypto.c:3211-3259). An internal JSON array-of-objects builder is added
  to src/json.h. Eight full items are about 3.3 KB of body, inside the
  7300 B limit of REQ-NET-007.
- **Derivation (device-side, documented):** one ECDH of `kid` with the
  peer gives the full-length Z, then per item HKDF (RFC 5869) with the
  hash of `alg`, IKM = Z, salt = the item salt (absent = none), info = the
  item info **as is — no internal label** — and L = the item length or the
  alg default 32 / 48 / 64 (OAS 12250-12274, 12295-12312). Z itself never
  leaves the device on this path, so the raw-output policy of REQ-OPS-004
  does not apply: plain `ECDH`-mode keys work without `raw_ecdh_enabled`
  (OAS 6597-6599).
- **Peer and key rules:** those of REQ-OPS-004 — exactly one of `ext_kid` /
  `pubkey` (both or neither → `EHEM_ERR_ARG`, stricter than the device,
  which lets `ext_kid` win); `pubkey` ≤ `EHEM_ECDH_PUBKEY_MAX` (67) in the
  curve's raw format; `kid` an ECDH private key, an Ed25519 + ECDH key
  working as X25519.
- **Reply:** `{"hkdf": [<base64>, …]}` (OAS 12348-12362). The array has
  exactly `n_items` strings and each decodes to that item's effective
  length; otherwise — and for a reply carrying `ecdh` instead of `hkdf` —
  the call is `EHEM_ERR_PROTOCOL`. Outputs decoded before the failure is
  detected are zeroized and freed; nothing is left in `*out`.
- **Scope:** exact `keymgmt:use:<kid>` on the primary kid, role `M`
  refused; no scope is checked on `ext_kid`; the per-KID cached token is
  shared with the other uses of the key.
- **Secret hygiene:** `ehem_hkdf_outputs_free` overwrites every output
  before releasing it; the request body, the response body and the JSON
  tree are scrubbed (REQ-API-014).
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx`, `kid`,
  `items` or `out`; `kid` or `ext_kid` not 32 hex characters; a peer
  violation; `pubkey_len` 0 or above 67; `alg` not one of the three
  `HKDF-SHA2-*` literals; `n_items` 0 or above 8; per item a `salt_len` or
  `info_len` above 128, a NULL pointer with a nonzero length, a `len`
  other than 0 or 16..128, an `info` whose first 7 bytes are `encedo-`
  (OAS 385-387, 12261-12267).
- **Device statuses** (REQ-API-013): 400 (field validation; `kid` not an
  ECDH private key; `ext_kid` without ECDH or of another curve; a `pubkey`
  of the wrong length, not a valid point, or a low-order X25519 / X448
  point) → `EHEM_ERR_ARG`; 403 (scope / role) → `EHEM_ERR_SCOPE_DENIED`;
  404 (kid not found, any `ext_kid` lookup failure) →
  `EHEM_ERR_NOT_FOUND`; 406 (ECDH or HKDF failure) → `EHEM_ERR_DEVICE`;
  409 → `EHEM_ERR_STATE` (OAS 6685-6715).

**Rationale:** 1.3.1 lets the ECDH endpoint post-process Z with HKDF —
one value through the single `hkdf_*` fields, or up to eight through
`hkdf_args` — and return only the derived keys, never Z (OAS 439-441,
6575-6599). That is the usable way to get key material out of an ECDH on
a device whose policy withholds raw Z (REQ-OPS-004). The user decided on a
separate function over `hkdf_args` (D15, study design question 11): one
code path covers 1..8 derivations, the device computes the identical HKDF
for one item as for the single form, and `ehem_ecdh` stays free of
HKDF parameters, which the device would not even read without an HKDF
alg (OAS 6628-6635) — the silent-drop class D8 closes. The checks listed
are deterministic device 400s (OAS 6685-6694, 12342-12346), so they run
locally; the reserved prefix protects the device's own HKDF labels.

**Acceptance criteria:**
- [ ] Unit (fake transport, STEP-M14-170): a `pubkey` call with two items
      (one with salt, info and len; one empty) sends exactly `{kid, pubkey,
      alg, hkdf_args:[{hkdf_salt, hkdf_ctx, hkdf_len}, {}]}`; an `ext_kid`
      call with one item sends `{kid, ext_kid, alg, hkdf_args:[…]}`; no
      top-level `hkdf_*` field ever appears (body bytes asserted).
- [ ] Unit: a reply with two outputs of the expected lengths is decoded in
      order into `*out` (`count` 2); a `len` 0 item with `HKDF-SHA2-384`
      expects 48 bytes.
- [ ] Unit: 0 and 9 items, `len` 15 and 129, salt / info of 129 bytes, an
      info "encedo-x" (while "encedo" passes), a NULL pointer with a
      nonzero length, `alg` "SHA2-256" / "HKDF-SHA3-256" / NULL, both and
      neither peer → `EHEM_ERR_ARG` with zero transport calls.
- [ ] Unit: a reply whose array length differs from `n_items`, an output
      of the wrong length, a non-string entry, or an `ecdh` member instead
      of `hkdf` → `EHEM_ERR_PROTOCOL`, `*out` NULL and no leak (ASan).
- [ ] Unit: `ehem_hkdf_outputs_free` zeroizes every output and accepts
      NULL; device 400 / 403 / 404 / 406 / 409 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_DEVICE` /
      `EHEM_ERR_STATE` with http_status; after `ehem_key_get` on the same
      kid no second token acquisition happens.
- [ ] Live on the virtual HEM: an `EHEMTEST` CURVE25519 key created with
      plain mode `ECDH` and a local X25519 peer: one call with
      `HKDF-SHA2-256` and two items and one call with `HKDF-SHA2-512` and
      one item (`len` 0, so the 64-byte default), each output
      equal to a local HKDF over the locally computed Z (crypto shim
      `ehem_x25519_shared` against the key's public key; tests/support
      crypto_ref HKDF-SHA256 / SHA512).
- [ ] Live: two `EHEMTEST` SECP256R1 `ECDH` keys A and B —
      `ehem_ecdh_hkdf(A, ext_kid = B)` and `ehem_ecdh_hkdf(B, ext_kid = A)`
      with the same items give the same outputs; an unknown `ext_kid` →
      `EHEM_ERR_NOT_FOUND`, http_status 404; cleanup per REQ-TEST-003.
- [ ] Physical validation (STEP-M14-310): the X25519 cross-check repeats
      on the physical 1.3.1 device.
