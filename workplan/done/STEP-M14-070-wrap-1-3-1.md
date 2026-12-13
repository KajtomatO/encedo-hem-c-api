---
id: STEP-M14-070
title: "Wrap/unwrap 1.3.1 — ehem_derive_args (hkdf_ctx + hkdf_salt), the KEK label encedo-wrap:v1:aes<bits>: reproduced byte for byte with HKDF-SHA512, exact KEK size in mode 0, unwrap up to 2064 B"
milestone: M14
implements: ["REQ-OPS-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-060"]
evidence:
  commits: ["86688d5", "1c09593"]   # start; the implementation (wrap / unwrap on 1.3.1; cherry-picked from m14/070); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport, `verifies: REQ-OPS-009` added to the tests/unit/test_cipher.c header): test_cipher 9/9 — test_wrap_direct_body (mode 0 `{kid, msg, alg}` byte-exact, the 1.x body unchanged; alg NULL → no member, an 8-byte iv sent; mode 1 ext_kid + hkdf_ctx, a non-NULL hkdf_salt of length 0 omitted; the 24-byte `wrapped` decoded and compared; 5 requests), test_unwrap_derived_body (unwrap mode 0 with AES192, mode 2 pubkey + hkdf_ctx + hkdf_salt + iv with alg omitted, the mode-2 wrap with both inputs and with the salt alone — byte-exact, every body searched for `\"ctx\"` (absent); `unwrapped` decoded), test_wrap_guards_and_406 (on wrap and unwrap: NULL ctx / kid / msg / out, a bad kid, msg 0, wrap 2049 / unwrap 2065, seven alg strings incl. AES512, iv 7 / 9 / a pointer with length 0 / NULL with 8, thirteen derive cases incl. both / neither peer, pubkey 68, hkdf_ctx / hkdf_salt 129, NULL with a length, encedo-x and encedo- — each EHEM_ERR_ARG with http_status 0, zero requests; then sent: wrap 2048 and unwrap 2064 with byte-exact bodies, hkdf_ctx + hkdf_salt 128, hkdf_ctx `encedo`, a 20-byte wrap, a 20- and a 16-byte unwrap; 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE on both calls, each reply with a non-empty error body, http_status kept, no output, the body in device_payload for wrap and no device_payload for unwrap (secret path); a wrap and the unwrap of its blob = 4 requests, one token, the same Authorization). The other six test_cipher cases unchanged and green. (After the review: the unwrap NULL-kid case added and the status helper given an error body — before, an empty body made its device_payload check vacuous.)"
    - "2026-11-27, unit: tests/unit/test_secret_wire.c 24/24 — test_wire_wrap / test_wire_unwrap on the new signatures plus two new cases (`verifies: REQ-API-014`): test_wire_wrap_derived (a 2048-byte mode-2 wrap with pubkey + hkdf_ctx + hkdf_salt + iv, the key material's marker first) and test_wire_unwrap_derived (a 2064-byte mode-2 unwrap whose 2056-byte reply carries the marker) — success, malformed, refused and device-error replies: no released block holds the secret, raw or base64, and ehem_unwrapped_free wipes the reply; tests/unit/test_arg_refusal.c 8/8 — the wrap / unwrap refusals on the new signatures plus a derive with neither peer, an unwrap of 2065 bytes, a NULL unwrap msg and a NULL unwrap kid, each refusal naming its call with http_status 0 and no payload after a stale 500."
    - "2026-11-27, mutation check (scratchpad step-m14-070/mut, a copy of the tree, gcc; summary.txt): seven edits of src/proto_crypto.c each fail test_cipher — the derive's hkdf_ctx / hkdf_salt not sent by wrap (3 wrap cases), the unwrap cap back at 2048, the wrap cap at 2064, check_derive_args removed from wrap, the alg allowlist removed, the iv length check removed (test_wrap_guards_and_406 each), hkdf_ctx sent as the 1.x `ctx` in the shared helper (the three wrap cases and two cipher cases); the restored source 9/9. After the review fixes (scratchpad step-m14-070/mut_fix, a fresh copy, gcc; summary.txt), three more: the unwrap `kid == NULL` guard removed → test_cipher (test_wrap_guards_and_406, SIGSEGV on the NULL unwrap kid) and test_arg_refusal (test_crypto_refusals) fail; unwrap's EHEM_PROTO_SECRET dropped → test_cipher (device_payload set for the secret reply) and test_secret_wire (test_wire_unwrap, test_wire_unwrap_derived) fail; wrap put on EHEM_PROTO_SECRET → test_cipher (the error body lost its device_payload) and test_secret_wire (test_wire_wrap, test_wire_wrap_derived) fail; restored test_cipher 9/9, test_arg_refusal 8/8, test_secret_wire 24/24."
    - "2026-11-27, verification matrix on the final tree, after the review fixes to tests/unit/test_cipher.c and tests/unit/test_arg_refusal.c (scratchpad step-m14-070/matrix3: ci.log, ci_openssl.log, asan.log, matrix.rc ci=0 ci_openssl=0 asan=0): `./dev ci` — gcc 48/48, clang 48/48; `./dev ci --openssl` — gcc 48/48, clang 48/48; `./dev test asan` 48/48; export_symbols, public_headers_dep_free, docs_coverage (with EHEM_UNWRAP_MSG_MAX), ascii_strings, tests_backend_free, consumer_interface, subdir_consumer Passed on every leg; 0 warning lines; every tree builds the integration binaries with -Werror. (The same matrix before the review fixes: step-m14-070/matrix2, and before the last live-test probe was added: step-m14-070/ci.log etc., identical result. The review fixes touch unit tests only — no source, header or integration-test change, so the live evidence below stands without a rerun.) No exported function added or removed (signatures only): tests/unit/exports_baseline_2.0.txt unchanged, export_symbols green."
    - "2026-11-27, MinGW `x86_64-w64-mingw32-gcc` 13 `-std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_crypto.c, include/ehem/crypto.h alone, tests/unit/test_cipher.c, tests/unit/test_arg_refusal.c and tests/integration/test_wrap_live.c (before and after its last probe; cmocka.h from step010/mingw-inc) — step-m14-070/mingw.log; after the review fixes tests/unit/test_cipher.c and tests/unit/test_arg_refusal.c clean again — step-m14-070/mingw_fix.log. tests/unit/test_secret_wire.c is Linux-only (--wrap=free, malloc_usable_size) and not built for Windows."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`), full runs under the hem.lock: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (gcc / wolfSSL 5.6.6, 19:45:11-19:57:53Z, 762.6 s; live/it_gcc.raw) and `… --virtual --openssl` (OpenSSL 3.0.13, 19:57:53-20:09:43Z, 707.6 s; live/it_openssl.raw): 26 pass / 0 fail on both — test_wrap_live green for the first time on 1.3.x, every other binary green (none that passed before fails). No disruptive test, no wipe / init."
    - "2026-11-27, live, test_wrap_live alone on the final file (one probe added after the full runs — the 2064-byte unwrap), under the hem.lock: gcc / wolfSSL 20:09:45-20:10:24Z (live/wrap_gcc_final.log) and OpenSSL 20:10:24-20:11:00Z (live/wrap_openssl_final.log), 3/3 each — test_direct_roundtrip_tamper_width: AES256 key alg NULL 32 → 40 → the original, a flipped byte → DEVICE / 406, alg AES128 on it → ARG / 400, alg NULL on an AES128 key → ARG / 400, AES128 with AES128 16 → 24 → the original, a deleted kid → NOT_FOUND / 404 on wrap and unwrap; test_alignment_probes: wrap 20 → ARG / 400, wrap 8 → DEVICE / 406, unwrap 20 → ARG / 400, unwrap 16 → DEVICE / 406, 2048 → 2056 → the original, a 2064-byte unwrap that is no wrap → DEVICE / 406; test_ecdh_kek_local_crosscheck: 5 of 5 BYTE-EXACT per backend (AES128 × hkdf_ctx only / hkdf_salt only / both under HKDF-SHA512 `encedo-wrap:v1:aes128:`, AES192 under `aes192` with a 24-byte KEK, alg NULL under `aes256` with a 32-byte KEK), the HKDF-SHA256 `encedo-kek` and 1.3.0 size-less-label controls differ, the device unwraps its own mode-2 blobs, another hkdf_ctx and a left-out salt → DEVICE / 406; no CRYPTO_REF_UNSUPPORTED skip on either backend. A read-only key listing after each run (step-m14-070/tools/ehemtest_count): 0 EHEMTEST keys left. Earlier runs of the same functions before the probe: live/wrap_gcc.log (19:40-19:44Z, the start waited on the lock), live/wrap_openssl.log (19:44:24-19:45:02Z), same results."
  notes: "Public API (include/ehem/crypto.h, D13): `ehem_wrap(ctx, kid, alg, msg, msg_len, const ehem_derive_args *derive /* NULL = stored KEK */, iv, iv_len, out)` and `ehem_unwrap(ctx, kid, alg, msg, msg_len, derive, iv, iv_len, out)` exactly as REQ-OPS-009 (the five positional ext_kid / pubkey / pubkey_len / hkdf_ctx / hkdf_ctx_len parameters gone); new `#define EHEM_UNWRAP_MSG_MAX 2064`; EHEM_WRAP_MSG_MAX 2048 and EHEM_WRAP_IV_LEN 8 kept; the wrap block rewritten (the stored-KEK exact size with alg NULL = AES256, the HKDF-SHA512 `encedo-wrap:v1:aes<bits>:` ‖ hkdf_ctx KEK with hkdf_salt and L 16 / 24 / 32, the 1.3.0 / 1.2.2 blobs that do not unwrap, the iv, the device-side alignment 400 / 406 split, the statuses), both function docs (the ARG list, `implements: REQ-OPS-009`), the shared derive block now names wrap / unwrap. Names unchanged, so the export baseline is unchanged. Code (src/proto_crypto.c): build_wrap_body takes `msg_max` (EHEM_WRAP_MSG_MAX / EHEM_UNWRAP_MSG_MAX) and `derive`, validates through STEP-M14-060's check_derive_args (exactly one peer for a non-NULL derive, the 128-byte caps, a NULL pointer with a length, the reserved `encedo-` prefix) and builds `{kid, msg, alg?, peer, hkdf_ctx?, hkdf_salt?, iv?}` through add_b64_field / add_derive_fields (never `ctx`; the msg base64 wiped); the three KEK literals stay an allowlist; alignment stays the device's (rev-1 decision); `implements: REQ-OPS-009` at both bindings. In-tree callers updated: tests/unit/test_cipher.c, test_secret_wire.c, test_arg_refusal.c, tests/integration/test_wrap_live.c (no caller in src / examples / docs code). test_wrap_live rewritten: the local HKDF-SHA256 through the shim HMAC replaced by crypto_ref `ref_hkdf(REF_SHA512, …)` + `ref_aes_keywrap` (CRYPTO_REF_UNSUPPORTED → a printed `REQ-OPS-009 SKIP`). Docs: docs/API-GUIDE.md — the ehem_wrap / ehem_unwrap module rows rewritten (EHEM_UNWRAP_MSG_MAX indexed there and in the limits row), the ehem_derive_args row names wrap, three new 'Migrating from 1.x' rows (the signatures; the derived KEK — HKDF-SHA256 `encedo-kek` → HKDF-SHA512 sized label, 1.2.2- and 1.3.0-derived blobs do not unwrap; mode 0 exact size, the 2064 unwrap cap, the alignment statuses) and the cipher KEK row's wrap pointer. docs/FW-1.3.1-DIFFERENCES.md — three rows (the derived KEK label match, mode 0 size / unknown kid, the alignment statuses and the unwrap cap) and the run section. REQ-OPS-009: 10 of 11 rev-3 criteria ticked (open: the physical validation, STEP-M14-310); status not changed and TRACE not regenerated (the lead's). KNOWN-ISSUES.md entry 4 (`encedo-kek`, fw 1.2.2) left for STEP-M14-270's sweep."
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
- [x] New wrap / unwrap signatures over `ehem_derive_args`; `hkdf_ctx` /
      `hkdf_salt` sent; unwrap cap 2064 via `EHEM_UNWRAP_MSG_MAX`;
      `implements: REQ-OPS-009`.
      — include/ehem/crypto.h + src/proto_crypto.c (build_wrap_body over
      check_derive_args / add_derive_fields with `msg_max`); every in-tree
      caller updated; `implements: REQ-OPS-009` at both bindings and their
      header docs (evidence.notes).
- [x] Unit cases listed above green (`verifies: REQ-OPS-009`).
      — test_cipher 9/9 with the three wrap cases as the Notes list them
      (evidence.tests 1), seven binding mutations caught and three more
      after the review — the unwrap NULL-kid guard, unwrap off / wrap on
      the secret path (entry 3); test_secret_wire 24/24 with the mode-2 /
      cap cases, test_arg_refusal 8/8 with the new guards (entry 2).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      macro); MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_crypto.c`.
      — 48/48 on gcc, clang, gcc-openssl, clang-openssl and asan on the
      final tree, the seven gates Passed on every leg, 0 warnings; MinGW
      clean for proto_crypto.c, crypto.h alone and the three changed test
      files that build on Windows (evidence.tests 4-5).
- [x] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_wrap_live` green, the KEK cross-check byte-exact with and
      without salt (an unsupported key-wrap reference skips that comparison,
      printed and recorded); no integration test green before this step
      fails after it.
      — both full runs 26 / 26 (test_wrap_live green for the first time on
      1.3.x, nothing that passed before fails); alone on the final file 3/3
      per backend with 5 of 5 byte-exact KEK matches (hkdf_ctx only,
      hkdf_salt only, both; AES192; alg NULL / aes256) and no skip on
      either Linux backend (MSYS2's wolfSSL unverified) (evidence.tests
      6-7).
- [x] crypto.h wrap docs, the API-GUIDE entry and the "Migrating from 1.x"
      rows written.
      — the crypto.h wrap block and both function docs; API-GUIDE: the two
      module rows (with `EHEM_UNWRAP_MSG_MAX`), the limits and
      `ehem_derive_args` rows, three migration rows (signatures, the
      derived KEK and the blobs that do not unwrap, mode 0 / the 2064 cap
      / the alignment statuses).
- [x] REQ-OPS-009 criteria this step meets ticked with evidence;
      difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done — REQ-OPS-009
      10 of 11 rev-3 criteria ticked (open: the physical validation,
      STEP-M14-310); three difference-log rows and a run section. TRACE
      regeneration (and the status change) is the lead's — this run was
      told not to regenerate it.
