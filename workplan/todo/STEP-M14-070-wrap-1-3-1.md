---
id: STEP-M14-070
title: "Wrap/unwrap 1.3.1 — ehem_derive_args (hkdf_ctx + hkdf_salt), the KEK label encedo-wrap:v1:aes<bits>: reproduced byte for byte with HKDF-SHA512, exact KEK size in mode 0, unwrap up to 2064 B"
milestone: M14
implements: ["REQ-OPS-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-060"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_wrap` / `ehem_unwrap` take the shared `ehem_derive_args`
from STEP-M14-060 (D13), send `hkdf_ctx` + `hkdf_salt`, accept an unwrap
blob up to 2064 B (`EHEM_UNWRAP_MSG_MAX`, so a wrapped 2048-byte message
unwraps), and document the exact-KEK-size rule of mode 0. On the virtual HEM
the ECDH-derived KEK is reproduced byte for byte as HKDF-SHA512 with info
`encedo-wrap:v1:aes<bits>:` ‖ hkdf_ctx (baseline: `test_wrap_live` 2 of 3
functions failing — root cause 2 and finding N3).

**Notes:**

*Device facts* — the field is `hkdf_ctx` (was `ctx`; firmware
`Firmware/src/api_crypto.c:1237, 1541`), plus `hkdf_salt`, both 1..128 B
(OAS 11662-11679); modes 1 / 2: KEK = HKDF-SHA512(Z, salt = hkdf_salt or
none, info = `encedo-wrap:v1:aes<bits>:` ‖ hkdf_ctx, L = 16 / 24 / 32) — the
KEK size in the label is new in 1.3.1, material wrapped by 1.3.0 in modes
1 / 2 does not unwrap (OAS 497-501, 6313-6314, 6456-6457, 11718-11722). Mode
0: the KEK size of `alg` (default AES256) must equal the stored key size,
else 400 — an AES128 / AES192 key needs `alg` (OAS 6306-6309, 11718-11720).
Wrap `msg` 1..2048 B, not a multiple of 8 → 400 after the lookup, 8 B → 406
(OAS 12163-12170); unwrap `msg` 1..2064 B, a multiple of 8 (400 before the
lookup), under 24 B → 406 (OAS 12212-12219; firmware api_crypto.c:1479); iv
exactly 8 B (OAS 12173-12180); failure status by a second kid lookup:
404 / 409 / 400 / 406 (OAS 6348-6352); an integrity failure → 406 and the
output is wiped (OAS 6444-6445, 6542).

*Public API* — `include/ehem/crypto.h`:
`EHEM_API ehem_rc ehem_wrap(ehem_ctx *ctx, const char *kid, const char *alg,
const uint8_t *msg, size_t msg_len, const ehem_derive_args *derive /* NULL =
stored key */, const uint8_t *iv, size_t iv_len, ehem_wrapped **out);`
`EHEM_API ehem_rc ehem_unwrap(ehem_ctx *ctx, const char *kid, const char
*alg, const uint8_t *msg, size_t msg_len, const ehem_derive_args *derive,
const uint8_t *iv, size_t iv_len, ehem_unwrapped **out);`
`#define EHEM_UNWRAP_MSG_MAX 2064` (new); `EHEM_WRAP_MSG_MAX 2048` stays for
wrap.

*Code* — `src/proto_crypto.c` `build_wrap_body` (:1042-1101): `hkdf_ctx`
and `hkdf_salt` with the 128-byte caps and the `encedo-` prefix check from
STEP-M14-060; `derive != NULL` needs exactly one peer; the unwrap msg cap
becomes 2064 (today both share 2048, :1042-1046, so the 2056-byte blob of a
2048-byte wrap is refused client-side); the alignment stays a device rule
(the rev-1 decision; the device now answers clean 400 / 406). The three KEK
literals stay an allowlist. `implements: REQ-OPS-009` at wrap / unwrap.

*Header* — crypto.h :362-440: the KEK flow (HKDF-SHA256 `encedo-kek` →
HKDF-SHA512 `encedo-wrap:v1:aes<bits>:` ‖ ctx, salt), the exact KEK size
(the "AES-256 key serves an AES128 KEK" text :368-370 goes), alg NULL =
AES256, the statuses (400 → ARG, 404 → NOT_FOUND, 406 → DEVICE, 409 →
STATE), the 2064 cap.

*Unit tests* — `tests/unit/test_cipher.c` (`verifies: REQ-OPS-009`):
`test_wrap_direct_body` (derive NULL, body unchanged); `test_unwrap_derived_body`
(:399-428) → `"hkdf_ctx"` (not `"ctx"`) plus a salt case, mode 0 and mode 2
bodies byte-exact; `test_wrap_guards_and_406` (:432-470) → unwrap 2064 sent
/ 2065 → ARG, wrap 2048 sent / 2049 → ARG, `alg` "AES512", `iv_len` 7,
derive with both or neither peer, a 68-byte pubkey, hkdf_ctx / hkdf_salt
129 B, `encedo-x` (and `encedo` sent), a NULL pointer with a length → ARG
with zero requests; a 20-byte wrap msg sent (alignment device-side); 400 →
ARG, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 406 → DEVICE, 409 → STATE; a wrap
and an unwrap of one kid share one token.

*Live tests (virtual HEM, EHEMTEST keys)* — `tests/integration/test_wrap_live.c`:
`test_direct_roundtrip_tamper_width` (:93-) → the 32 → 40 round trip and the
tamper 406 kept; an AES128 KEK on an AES256 key → ARG / 400 (was OK,
:129-132); new: an AES128 key with alg NULL → ARG / 400, the same key with
alg `AES128` round-trips; an unknown kid → NOT_FOUND / 404.
`test_alignment_probes` (:140-) → 20 B → ARG / 400 (was 406), 8 B → DEVICE /
406, unwrap of 16 B → DEVICE / 406, a wrap of 2048 B + unwrap of the 2056-byte
blob round trip. `test_ecdh_kek_local_crosscheck` (:198-) → the local
HKDF-SHA256 through the shim's HMAC (one expand block) replaced by
`ref_hkdf(REF_SHA512, Z, salt, "encedo-wrap:v1:aes128:" ‖ ctx, 16)`
(crypto_ref from STEP-M14-060) with hkdf_ctx only, hkdf_salt only and both,
plus `alg` NULL under the `aes256` label and a 32-byte KEK; `ref_aes_keywrap`
kept (MSYS2 wolfSSL lacks `HAVE_AES_KEYWRAP` → `CRYPTO_REF_UNSUPPORTED`,
`crypto_ref_wolfssl.c:60-79`); an unwrap with the wrong ctx → 406.

*Docs* — API-GUIDE entry for `EHEM_UNWRAP_MSG_MAX` (docs_coverage) and the
crypto wrap row; "Migrating from 1.x": the wrap / unwrap signatures, the KEK
derivation change (blobs wrapped under 1.2.2- or 1.3.0-derived KEKs do not
unwrap), the exact KEK size, the unwrap cap 2064.

*Difference log* — the KEK label match, the alignment statuses and the
unwrap cap as the virtual HEM shows them.

*Size:* M.

**Definition of done**
- [ ] New wrap / unwrap signatures over `ehem_derive_args`; `hkdf_ctx` /
      `hkdf_salt` sent; unwrap cap 2064 via `EHEM_UNWRAP_MSG_MAX`;
      `implements: REQ-OPS-009`.
- [ ] Unit cases listed above green (`verifies: REQ-OPS-009`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      macro); MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_crypto.c`.
- [ ] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_wrap_live` green, the KEK cross-check byte-exact with and
      without salt (an unsupported key-wrap reference skips that comparison,
      printed and recorded); no integration test green before this step
      fails after it.
- [ ] crypto.h wrap docs, the API-GUIDE entry and the "Migrating from 1.x"
      rows written.
- [ ] REQ-OPS-009 criteria this step meets ticked with evidence;
      difference-log rows added; TRACE regenerated.
