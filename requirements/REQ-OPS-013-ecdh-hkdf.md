---
id: REQ-OPS-013
title: ECDH with HKDF derivations (hkdf_args) — ehem_ecdh_hkdf
status: verified
priority: must
revision: 4   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 3: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 2: 2026-11-27 (STEP-M14-170 done): approved → implemented — 7 of 8 criteria ticked (f2819a5: ehem_ecdh_hkdf with 1..8 hkdf_args, byte-equal to ref_hkdf for HKDF-SHA2-256 / -512 on the virtual HEM, symmetric SECP256R1 outputs, outputs zeroized on free); the physical criterion is carried by STEP-M14-310. Rev 1: 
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
- [x] Unit (fake transport, STEP-M14-170): a `pubkey` call with two items
      (one with salt, info and len; one empty) sends exactly `{kid, pubkey,
      alg, hkdf_args:[{hkdf_salt, hkdf_ctx, hkdf_len}, {}]}`; an `ext_kid`
      call with one item sends `{kid, ext_kid, alg, hkdf_args:[…]}`; no
      top-level `hkdf_*` field ever appears (body bytes asserted).
      — 2026-11-27 (STEP-M14-170): new tests/unit/test_ecdh_hkdf.c 9/9 —
      `test_hkdf_pubkey_two_items_body` (`{"kid":…,"pubkey":"AQID",
      "alg":"HKDF-SHA2-256","hkdf_args":[{"hkdf_salt":"AQID",
      "hkdf_ctx":"CgsM","hkdf_len":40},{}]}` byte-exact on
      `/api/crypto/ecdh`), `test_hkdf_ext_kid_one_item_body`
      (`{"kid":…,"ext_kid":…,"alg":"HKDF-SHA2-384","hkdf_args":
      [{"hkdf_ctx":"ZW5jZWRv"}]}` — the 6-byte info "encedo" sent),
      `test_hkdf_eight_items_body` (eight items, each member omitted when
      its length is 0 — a non-NULL salt / info of length 0 included — the
      whole body asserted), `test_hkdf_eight_full_items` (8 × 128-byte salt
      and info, len 128: a 3.0-3.5 KB body sent, inside REQ-NET-007's
      7300 B). Every body is asserted whole, so no top-level `hkdf_salt` /
      `hkdf_ctx` / `hkdf_len` appears. The internal builder: tests/unit/
      test_json.c `test_array_of_objects_builder` (src/json.h
      `ehem_json_add_array` / `ehem_json_array_add_object`).
- [x] Unit: a reply with two outputs of the expected lengths is decoded in
      order into `*out` (`count` 2); a `len` 0 item with `HKDF-SHA2-384`
      expects 48 bytes.
      — 2026-11-27 (STEP-M14-170): test_ecdh_hkdf — the two-item call
      decodes 40 and 32 bytes in item order (`count` 2, `okm[2..7]` NULL /
      0), eight items 64 / 64 / 16 / 128 / 64 / 64 / 64 / 17 B in order;
      `test_hkdf_default_lengths` — `len` 0 with HKDF-SHA2-256 / -384 /
      -512 accepts 32 / 48 / 64 bytes and refuses 64 / 32 / 48
      (PROTOCOL); the one-item HKDF-SHA2-384 call of
      `test_hkdf_ext_kid_one_item_body` expects 48.
- [x] Unit: 0 and 9 items, `len` 15 and 129, salt / info of 129 bytes, an
      info "encedo-x" (while "encedo" passes), a NULL pointer with a
      nonzero length, `alg` "SHA2-256" / "HKDF-SHA3-256" / NULL, both and
      neither peer → `EHEM_ERR_ARG` with zero transport calls.
      — 2026-11-27 (STEP-M14-170): test_ecdh_hkdf `test_hkdf_arg_guards` —
      all of these, plus NULL ctx / kid / items / out, a malformed kid and
      ext_kid, pubkey_len 0 / 68, a NULL pubkey with a length, alg "" and
      "hkdf-sha2-256", the info "encedo-" itself, each per-item guard
      placed in the THIRD of three items (one bad item fails the call;
      the detail names `items[2]`), and an http:// context → ARG,
      http_status 0, `*out` reset to NULL from a sentinel, zero requests;
      "encedo" passes (`test_hkdf_ext_kid_one_item_body`).
      test_arg_refusal `test_crypto_refusals` gains three `ehem_ecdh_hkdf`
      refusals (NULL kid, NULL out, NULL alg).
- [x] Unit: a reply whose array length differs from `n_items`, an output
      of the wrong length, a non-string entry, or an `ecdh` member instead
      of `hkdf` → `EHEM_ERR_PROTOCOL`, `*out` NULL and no leak (ASan).
      — 2026-11-27 (STEP-M14-170): test_ecdh_hkdf
      `test_hkdf_reply_protocol` — 1 and 3 outputs and `[]` for 2 items,
      the second output 31 / 33 bytes after a good first one, unpadded
      base64 of the right length (not strict), a numeric entry, a string
      `hkdf`, no `hkdf`, `ecdh` instead of and beside a well-formed `hkdf`
      → PROTOCOL / 200 (details asserted); a malformed and a non-object
      body → PROTOCOL / 0 naming the path; `*out` NULL and device_payload
      NULL every time; green under `./dev test asan` (no LeakSanitizer
      report). The partial outputs are wiped: test_secret_wire
      `test_wire_ecdh_hkdf` (the refused variant decodes the marker into
      okm[0], then finds okm[1] one byte short).
- [x] Unit: `ehem_hkdf_outputs_free` zeroizes every output and accepts
      NULL; device 400 / 403 / 404 / 406 / 409 → `EHEM_ERR_ARG` /
      `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` / `EHEM_ERR_DEVICE` /
      `EHEM_ERR_STATE` with http_status; after `ehem_key_get` on the same
      kid no second token acquisition happens.
      — 2026-11-27 (STEP-M14-170): the zeroization — test_secret_wire
      `test_wire_ecdh_hkdf` (the outputs freed inside the release window:
      no released block holds the okm marker; a mutant without the
      zeroize is killed); NULL — `ehem_hkdf_outputs_free(NULL)` in
      `test_hkdf_pubkey_two_items_body`; test_ecdh_hkdf
      `test_hkdf_device_statuses` — 400 / 403 / 404 / 406 / 409 / 500 →
      ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE with
      http_status, no device_payload, no raw-secret hint on the 403;
      `test_hkdf_after_get_no_second_token` — get + ecdh_hkdf on one
      acquisition (4 requests, the same Authorization value).
- [x] Live on the virtual HEM: an `EHEMTEST` CURVE25519 key created with
      plain mode `ECDH` and a local X25519 peer: one call with
      `HKDF-SHA2-256` and two items and one call with `HKDF-SHA2-512` and
      one item (`len` 0, so the 64-byte default), each output
      equal to a local HKDF over the locally computed Z (crypto shim
      `ehem_x25519_shared` against the key's public key; tests/support
      crypto_ref HKDF-SHA256 / SHA512).
      — 2026-11-27 (STEP-M14-170, `v1.3.1-sim`, under the hem.lock):
      test_ecdh_live `test_hkdf_x25519_local_crosscheck` — HKDF-SHA2-256
      with (salt + info + 32) and (info only + 64), HKDF-SHA2-512 with one
      `{}` item (64 B): each output byte-equal to `ref_hkdf` over the
      local Z, alone on wolfSSL (17:43Z) and in both full legs (`EHEM_TEST_REPEAT=1 ./dev test it --virtual`, wolfSSL
      17:50-18:02Z, and `… --openssl`, OpenSSL 3.0.13 18:02-18:14Z: 24 /
      26 binaries each, the two failures test_wrap_live / test_logger_live
      of STEP-M14-070 / -180); alone again on OpenSSL at 18:15Z.
      The module has `raw_ecdh_enabled` (policy 0x7), so "without the
      policy" is not shown live here; the HKDF path is not gated by the
      firmware (api_crypto.c:2842-2911, the policy check is on the raw
      path only, :2919-2924) — STEP-M14-280 / -310 see a module without
      it.
- [x] Live: two `EHEMTEST` SECP256R1 `ECDH` keys A and B —
      `ehem_ecdh_hkdf(A, ext_kid = B)` and `ehem_ecdh_hkdf(B, ext_kid = A)`
      with the same items give the same outputs; an unknown `ext_kid` →
      `EHEM_ERR_NOT_FOUND`, http_status 404; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-170, `v1.3.1-sim`): test_ecdh_live
      `test_hkdf_nist_symmetry_and_errors` — HKDF-SHA2-384 with three
      items (info "encedo" + default 48 B, salt + 16 B, `len` 128) equal
      in both directions; the unknown `ext_kid` → NOT_FOUND / 404; the
      keys deleted in the teardown (residue a read-only list at 18:38Z: the module's two system records, no EHEMTEST key).
- [x] Physical validation (STEP-M14-310): the X25519 cross-check repeats
      on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): Physical 1.3.1 PPA, test_ecdh_live
      test_hkdf_x25519_local_crosscheck (#73), on a plain ECDH key.
      ehem_ecdh_hkdf HKDF-SHA2-256 with two items (32 B and 64 B) equals local
      HKDF over the locally computed X25519 Z. HKDF-SHA2-512 with the default
      64 B equals local HKDF over Z (OpenSSL). P-256 HKDF-SHA2-384 with three
      items (48/16/128 B) is symmetric.
