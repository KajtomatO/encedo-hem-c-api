---
id: STEP-M14-120
title: "keymgmt/derive redesign — ehem_key_derive_params (optional peer, none = HMAC-SHA2 parent; hkdf_salt), HKDF-SHA512 encedo-derive:v1:<type> reproduced byte for byte, duplicate 409 STATE"
milestone: M14
implements: ["REQ-KEY-009"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-100", "STEP-M14-060"]
evidence:
  commits: ["cf0393c", "eaaf2e3"]   # start; the implementation (keymgmt/derive on 1.3.1; cherry-picked from m14/120); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), derive (`verifies: REQ-KEY-009`, REQ-API-013): tests/unit/test_keymgmt.c 81/81 (was 76) on every build. test_derive_ext_kid_body / test_derive_pubkey_full_body moved to the params struct (same bodies; the ext_kid one asserts the keymgmt:gen token scope); new test_derive_hmac_parent_body (no peer: exactly {\"kid\",\"label\",\"type\"}, no ext_kid / pubkey member, scope keymgmt:gen, a 1.3.1 record reply's kid parsed), test_derive_salt_body (hkdf_salt last as std base64, \"c2FsdA==\" for the OAS 5207 example — with pubkey + mode + descr, and with the HMAC parent), test_derive_409_duplicate (STATE / 409, \"HTTP 409\", one request), test_derive_status_table (400 → ARG / 400 \"rejected input\", 500 → DEVICE / 500, 403 → SCOPE_DENIED / 403 naming 'keymgmt:gen'), test_derive_406_device kept (DEVICE / 406 + payload), test_derive_arg_guards (NULL ctx / params / kid_out / kid / label / type; both peers, also ext_kid + a NULL pubkey with a length; a 68-byte pubkey, a NULL pubkey with a length, a given pubkey of length 0; kid xyz / 33 chars, ext_kid xyz / non-hex 32; type 17 chars / empty / TAB / 0x7F; 65-byte label; 129-byte and EXTAID… descr; a given salt of length 0, a NULL salt with a length, a 129-byte salt → ARG, http_status 0, each its own message, 0 requests; after a device 409 a NULL-params and a NULL-salt-with-length refusal read http_status 0 and 'keymgmt/derive'; a kid-less / malformed-kid 200 → PROTOCOL), test_derive_bounds_sent (a 67-byte pubkey + a 128-byte salt and a 1-byte salt + a 64-byte label sent byte-exact). Mutation (scratchpad step-m14-120/mut: the 1.x exactly-one-peer rule, the salt never sent, no type printable check, a zero-length salt accepted): 4 of 81 fail (test_derive_arg_guards, _bounds_sent, _hmac_parent_body, _salt_body)."
    - "2026-11-27, verification matrix on the final source tree (scratchpad step-m14-120/ci.log, ci_openssl.log, asan.log, mingw.log): `./dev ci` gcc 40/40 and clang 40/40, `./dev ci --openssl` gcc 40/40 and clang 40/40, `./dev test asan` 40/40; export_symbols (no exported name added or removed — ehem_key_derive keeps its name; tests/unit/exports_baseline_2.0.txt untouched), public_headers_dep_free, docs_coverage (ehem_key_derive_params indexed), ascii_strings, tests_backend_free (ref_sha1 lives in crypto_ref_<backend>.c only), consumer_interface, subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (failures=0) for src/proto_keymgmt.c, tests/support/crypto_ref_wolfssl.c, crypto_ref_openssl.c (host OpenSSL 3.0.13 headers), tests/unit/test_keymgmt.c, tests/integration/test_derive_live.c (the step010 cmocka.h), include/ehem/keymgmt.h and tests/support/crypto_ref.h alone. crypto_ref ref_sha1 KAT (\"abc\" → a9993e36…) on wolfSSL and OpenSSL (scratchpad step-m14-120/kat)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`), test_derive_live alone under the hem.lock (scratchpad step-m14-120/live/, host redacted): wolfSSL build 11:33:28-11:35:49Z 8/8 and OpenSSL build 11:36:43-11:38:19Z 8/8, 15 MATCHES lines each — test_hkdf_pipeline_byteexact (SHA2-256 from a fresh CURVE25519 parent and a random local X25519 key, without and with a 16-byte salt: ehem_hmac = local HMAC-SHA256 under ref_hkdf(REF_SHA512, Z, salt, \"encedo-derive:v1:sha2-256\", 32), KID = SHA-1(output)[0..15], the salt gives another KID), test_hmac_parent_byteexact (that SHA2-256 key as an HMAC parent, no peer, a 24-byte salt: child byte-exact by HMAC and KID; an HMAC SHA3-256 parent → DEVICE / 406), test_ext_kid_peer_byteexact (AES256 by ext_kid = the imported local key, KID byte-exact; the same derive by pubkey → STATE / 409), test_curve25519_target (type PKEY,ECDH,CURVE25519; pubkey = ehem_x25519_keypair_from_seed(HKDF output), KID = SHA-1 of it), test_sha1_target (type SHA1; KID = SHA-1 of the 20-byte HKDF output), test_secp_targets_determinism (SECP256R1 / 384R1 / 521R1 / 256K1 with mode ExDSA from a 32-byte X25519 Z — SECP521R1 included: types PKEY,ExDSA,SECP*, points 33 / 49 / 67 / 33 B, KID = SHA-1 of the point, the second identical derive → STATE / 409, after a delete the same KID and point again), test_derive_refusals (HPKE-only CURVE25519 parent → DEVICE / 406, target MLKEM768 → ARG / 400, mode HPKE + AES256 → ARG / 400, no peer with a CURVE25519 parent → DEVICE / 406, AES128 twice → STATE / 409), test_exact_derive_scope_probe (keymgmt:derive → 200). Failure injection (a scratch copy with info `encedo-derive:v2:`, wolfSSL, 11:38:48-11:40:26Z, step-m14-120/mut_live): the five byte-exact functions fail (DIFFERS FROM), the three KDF-independent ones pass; teardowns cleaned up. Read-only residue check (step-m14-120/tools/residue.c) after the alone runs and after the full runs: the two system records only, 0 EHEMTEST, 0 EXTAID (deleted 1720, then 2102)."
    - "2026-11-27, full integration runs under the hem.lock, `EHEM_TEST_REPEAT=1` (scratchpad step-m14-120/live/it_*.log): the start commit exported read-only with git archive (step-m14-120/base) — `./dev test it --virtual` 11:41:09-11:49:08Z 17 pass / 4 fail, `--openssl` 11:58:07-12:05:25Z 17 / 4; this step — `./dev test it --virtual` 11:49:08-11:58:07Z 17 / 4, `./dev test it --virtual --openssl` 12:05:25-12:14:20Z 17 / 4. test_derive_live passes in all four (now 8 functions, non-vacuous); every binary green at the start commit is green; the failure lines of all four logs are identical (fail_*.txt: test_update_import_live :165/178/207, test_wrap_live :129/153/246, test_logger_live :52, test_ecdh_live :124/161/195 — STEP-M14-110 / -070 / -180 / -170's). Recorded in docs/FW-1.3.1-DIFFERENCES.md 'Run 2026-11-27 (STEP-M14-120 …)' and three rows."
    - "2026-11-27, review fixes (comments / docs only, no code path changed; scratchpad step-m14-120/fix/): the ehem_key_derive 409 list in include/ehem/keymgmt.h and the src/proto_keymgmt.c status comment name the self-test failure state (FLS, OAS 5274-5277, firmware api_keymgmt.c:1929-1932 at 1.3.1); ehem_key_derive_params.mode documents the targets that take / ignore it, the 400 of another printable 1..16-char value before the IKM, and the silent ignore of an empty / non-printable / > 16-char mode — a flagless SECP* key (OAS 11616-11621, api_keymgmt.c:2060-2089, misc.c isvalid_label); the 400 list gains the unknown mode; REQ-KEY-009's mode bullet says the same. Re-run on that tree: `./dev ci` gcc 40/40 and clang 40/40, `./dev ci --openssl` gcc 40/40 and clang 40/40, `./dev test asan` 40/40 (test_keymgmt 81/81), the seven gates Passed, 0 warning lines; MinGW -fsyntax-only failures=0 for the same seven inputs. No live rerun: no request or behaviour changed."
  notes: "Public API (include/ehem/keymgmt.h, D16): new `ehem_key_derive_params {kid, label, type, ext_kid, pubkey, pubkey_len, mode, descr, descr_len, hkdf_salt, hkdf_salt_len}` (caller-allocated, no abi_size, the doc says to zero it — STEP-M14-240 appends `return_pubkey`) and `ehem_key_derive(ctx, const ehem_key_derive_params *params, char *kid_out)` (record_out is STEP-M14-240's, REQ-KEY-012). The peer is optional (at most one; none = an HMAC SHA2 parent, no peer member in the body); `hkdf_salt` 1..EHEM_HKDF_SALT_MAX sent as std base64 last; ARG before I/O per REQ-KEY-009 (NULL params / kid_out / kid / label / type; kid or a given ext_kid not 32 hex; both peers; a NULL pubkey with a length, a given pubkey of 0 or > EHEM_ECDH_PUBKEY_MAX; type empty / > 16 / not printable 0x20..0x7E — the printable check is new; label / descr / EXTAID via check_label / check_descr; a NULL salt with a length, a given salt of 0 or > 128); the detail is cleared first (create / import's preamble); scope keymgmt:gen kept; statuses from the 2.0 table (400 ARG, 406 DEVICE, 409 STATE, 500 DEVICE) without remap. Header doc rewritten to the documented pipeline (IKM forms, HKDF-SHA512 + info, SECP scalar reduction, output as is, reproducible, KID rule, 1.2.x keys not reproduced, target flags, the full status paragraph); the HKDF-SHA256 `encedo-<type>`, 'undisclosed transformation', stale-stack caveat and '406 dedup' texts are gone. Code (src/proto_keymgmt.c): derive_params_ok (device check order, OAS 5178-5183) + ehem_key_derive, `implements: REQ-KEY-009` at both and at the status comment; the shared caps come from <ehem/crypto.h> (EHEM_ECDH_PUBKEY_MAX, EHEM_HKDF_SALT_MAX), the local KEYMGMT_PEER_PUBKEY_MAX is gone. Test support: crypto_ref gains `ref_sha1` (wolfSSL wc_ShaHash, CRYPTO_REF_UNSUPPORTED under NO_SHA; OpenSSL EVP_sha1) — the live test proves symmetric / SHA1 targets byte-exact through the KID (SHA-1 of the stored secret, Firmware/src/repo.c:4473-4483), since the OTP endpoint is STEP-M14-210's; tests/README.md lists it. In-tree callers: tests/unit/test_keymgmt.c and tests/integration/test_derive_live.c are the only ones (grep of tests/ and examples/). Docs: API-GUIDE keymgmt index row (`ehem_key_derive`, `ehem_key_derive_params` — reproducible HKDF-SHA512, the old 'device-side-only reproducibility' gone) and two 'Migrating from 1.x' rows (the signature / optional peer / salt / new ARG rules; the KDF change — 1.2.x-derived keys differ — and the outcomes 409 STATE, 400 ARG, SECP521R1-from-X25519, SHA1 target). Difference log: three rows (the KDF byte-exact per target class; SECP* determinism and 409; refusals and the scope) + the run section; no finding differs from the OAS. Not done here: TRACE regeneration and REQ statuses (the lead's), so the last DoD box stays unticked; every REQ-KEY-009 rev 4 criterion is now ticked, but the REQ statement names the final 2.0.0 signature with `record_out` / `return_pubkey`, which STEP-M14-240 completes (its lead decision of 2026-11-27: REQ-KEY-009 reaches implemented with that step). KNOWN-ISSUES.md (:213-229 'derive not reproducible', whose SDK-handling sentence now describes the 1.x binding) and docs/COVERAGE.md (:61-65) still state the 1.2.2 derive findings — STEP-M14-270's sweep. Cross-repo, not changed here: encedo-hem-tool `keys derive` moves to the params struct (and can offer hkdf_salt and the peerless HMAC-parent form) at its pin bump. Possible conflict for the lead's merge: STEP-M14-220 also adds functions to tests/support/crypto_ref.h / crypto_ref_*.c (SHA3 / SHAKE / X25519); ref_sha1 is placed right after ref_sha256 to keep the hunks apart."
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
- [x] `ehem_key_derive_params` and the new `ehem_key_derive`; optional peer;
      `hkdf_salt`; the ARG rules; `implements: REQ-KEY-009`.
      — 2026-11-27: include/ehem/keymgmt.h, src/proto_keymgmt.c
      (derive_params_ok + ehem_key_derive, tagged); evidence.tests 1.
- [x] Unit cases listed above green (`verifies: REQ-KEY-009`).
      — 2026-11-27: test_keymgmt 81/81 on gcc, clang, both OpenSSL legs and
      ASan; mutation 4 of 81 fail (evidence.tests 1).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green (docs_coverage with the new
      typedef); MinGW cross `x86_64-w64-mingw32-gcc -fsyntax-only` clean for
      `src/proto_keymgmt.c`.
      — 2026-11-27: 40/40 on each of the five legs, the seven gates Passed,
      0 warnings; MinGW failures=0 (evidence.tests 2).
- [x] `./dev test it --virtual` and `./dev test it --virtual --openssl`:
      `test_derive_live` green with the byte-exact legs (ECDH parent, HMAC
      parent, salt, CURVE25519 target, SHA1 target) and the 406 / 409 / 400
      refusal legs; no integration test green before this step fails after
      it.
      — 2026-11-27: 17 / 4 on the start commit and after, on both backends,
      identical failure lines; test_derive_live 8/8 alone on each backend
      (evidence.tests 3, 4).
- [x] keymgmt.h docs, the API-GUIDE entry and the "Migrating from 1.x" rows
      written.
      — 2026-11-27: the derive section of include/ehem/keymgmt.h; the
      API-GUIDE keymgmt row and two migration rows (evidence.notes).
- [x] REQ-KEY-009 criteria ticked with evidence; difference-log rows added;
      TRACE regenerated.
      — 2026-11-27: the eight rev 4 criteria ticked and three difference-log
      rows + a run section added; NOT ticked because TRACE regeneration is
      the lead's (not done in this run).
