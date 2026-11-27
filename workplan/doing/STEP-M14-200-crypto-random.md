---
id: STEP-M14-200
title: "ehem_random(ctx, buf, len) over GET /api/crypto/random/<n> — chunks of at most 8192 B, exact length or PROTOCOL, buf zeroized on failure, the any-token request posture (newest cached bearer, keymgmt:search on a miss, no header before any login); the IV harvest and REQ-OPS-002 retired"
milestone: M14
implements: ["REQ-OPS-010", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** `ehem_random(ctx, buf, len)` fills `buf` with `len` bytes of the
device's DRBG output from `GET /api/crypto/random/<n>`, in requests of at
most 8192 bytes, each reply required to carry exactly `n` bytes, with the
whole buffer zeroized on any failure (D12). It authenticates with the
any-token posture of D11 — the newest unexpired cached bearer, else a
`keymgmt:search` bearer, and no Authorization header at all for a context
that never logged in — which this step adds to the shared request path for
the other any-token endpoints (`hpke/seal` to a pubkey, STEP-M14-230; `POST
attestation` without kid, STEP-M14-260). The AES-IV harvest and its `kid`
parameter are gone; REQ-OPS-002 is superseded by REQ-OPS-010.

**Notes:**

*Device facts* — `GET /api/crypto/random` (32 bytes) and
`/api/crypto/random/{n}` (n = 1..8192, decimal digits, leading zeros allowed;
0, > 8192, trailing text → 400; a suffix without `/` → 404); bytes from the
wolfCrypt Hash_DRBG seeded from the TRNG — never raw TRNG output (OAS
392-393, 6872-7000, CryptoRandomN 9038-9048, CryptoRandomReply 12419-12428;
firmware `api_crypto.c:2989-3075`). Access: HTTPS only (418 before the
token); an uninitialised device needs no token; an initialised one accepts
any valid token — no scope check, every role (OAS 250-257, 6886-6889); a sent
but invalid token → 401 (dispatcher). Check order: 409 (FLS or busy — not
"not initialised") → 418 → 401 (initialised, no token) → suffix → 500 / 200
(OAS 6891-6894). No audit entry. Baseline: today's harvest fails with 400 for
any AES192 / AES256 key (the mode-0 exact-size rule, finding N3) and costs one
round trip per 16 bytes.

*Public API (D12)* — `include/ehem/crypto.h`:
`EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len);`
(`kid` removed); `#define EHEM_RANDOM_MAX_PER_REQUEST 8192`. ARG with no I/O:
NULL ctx / buf, len 0. The doc: device DRBG output (not "hardware RNG"),
one request per 8192 bytes, the access rule below; an `http://` context is
refused by STEP-M14-030's pre-check (TLS-only path).

*Any-token posture (D11)* — `src/proto_common.c` / `proto_common.h` /
`src/proto_auth.c` / `proto_auth.h`: an internal scope sentinel (e.g.
`EHEM_PROTO_SCOPE_ANY`) accepted by `ehem_proto_request_raw` / `_json`, in
REQ-OPS-010's order:
1. the token cache holds an unexpired bearer — any scope set, seeded or
   logged in for, with or without a session: send the most recently stored
   one (new `ehem_auth_any_cached(ctx, const char **token, const char
   **key)` over the cache — with STEP-M14-160's scope sets any entry
   counts); no login, no push;
2. no usable cached bearer but a session is in effect (`ehem_login` /
   `ehem_login_mobile` since context creation or the last `ehem_logout`):
   acquire `keymgmt:search` (the narrowest real read-only grant, study DQ2)
   through `ehem_auth_ensure_token` — one push in mobile mode, which the doc
   says; a credential-less miss (`no_credential_retention`) is AUTH_EXPIRED
   with no traffic, as today;
3. neither: send no Authorization header (works on an uninitialised
   device); a 401 → EHEM_ERR_AUTH_FAILED with the detail "device is
   initialised: log in first (ehem_login or ehem_login_mobile)", no retry.
   A 401 after a sent bearer (reused or acquired) drops that cache entry and
   retries once (REQ-AUTH-003), the retry's bearer coming from rule 2 — so
   without a session the 401 stays AUTH_FAILED.
`implements: REQ-OPS-010` at `ehem_random`; the posture is documented in
proto_common.h for the later any-token bindings.

*Code* — `src/proto_crypto.c` `ehem_random` (:1695-1747, the function at
:1700) rewritten: the
harvest over `ehem_encrypt` and its REQ-OPS-002 tag go; loop `n =
min(remaining, 8192)`, path `/api/crypto/random/<n>` (decimal, no leading
zeros), `rnd` strict base64 decoding to exactly n bytes (else PROTOCOL);
on any failure `ehem_zeroize(buf, len)` — the whole buffer, earlier chunks
included (today only the filled part, :1726-1727). The reply carries random
bytes that may become keys: a secret response under REQ-API-014 (STEP-M14-190's
path if done, else its retrofit list). crypto.h header `implements:` list:
REQ-OPS-002 → REQ-OPS-010 (no live tag names the superseded REQ afterwards).

*Unit tests* — `tests/unit/test_random.c` rewritten (`verifies: REQ-OPS-010`):
len 32 → one GET `/api/crypto/random/32` with no body; 8193 → GETs of 8192
and 1, concatenated; 16384 → two of 8192; never logged in → no
`Authorization` header (`fake_transport_request_header(t, i,
"Authorization") == NULL`) and no auth exchange; a cached unexpired
`keymgmt:use:<kid>` bearer (from a preceding `ehem_key_get`) → that bearer
sent, no acquisition; two cached bearers → the more recently stored one
sent; a session with an empty cache → one login whose eJWT `scope` claim is
`keymgmt:search`, then the GET, and a second `ehem_random` reuses it
(request count asserted); a 401 without a bearer → AUTH_FAILED, http_status
401, the hint, one request only; a 401 on a reused bearer → one
`keymgmt:search` acquisition and one retry; `rnd` one byte short, one byte
long, missing, non-string, not base64 → PROTOCOL with all `len` bytes of a
0xA5-prefilled buffer zeroed; a failure in the second chunk zeroes the
first chunk too; 409 → STATE, 418 → ARG, 500 → DEVICE, each with
http_status and `buf` zero; len 0 / NULL buf / NULL ctx and an `http://`
context → ARG with zero transport calls; after `ehem_logout` → no header
again. If STEP-M14-190 is done, `test_secret_wire` gains the `ehem_random`
cases (REQ-API-014). The old harvest tests
(`test_random_concat_and_tail` :96, `test_random_single_and_exact_block`
:131, `test_random_arg_guards_and_no_iv` :158) are replaced.

*Live tests (virtual HEM)* — new `tests/integration/test_random_live.c`
(`ehem_add_integration_test`, public API only; `verifies: REQ-OPS-010`):
after `ehem_login`, 32, 8192 and 8193 bytes; two 32-byte draws differ; no
EHEMTEST key is created for these; a `no_credential_retention` context that
ran `ehem_key_get` on an `EHEMTEST` key still gets 64 bytes (the cached
`keymgmt:use:<kid>` bearer was reused — a new acquisition would fail
AUTH_EXPIRED; cleanup per REQ-TEST-003); a second context that never logged
in → AUTH_FAILED, http_status 401 (the virtual HEM is initialised) with the
hint. The no-token path on an uninitialised device is unit-proven here and
stays an open REQ-OPS-010 criterion for an attended run (the virtual HEM
after a wipe in a session where the user grants it — D28 covered the
decomposition session only — or the physical device at STEP-M14-310 after
the wipe and before init); without the grant the deferral to STEP-M14-310
is recorded in `evidence.notes` (L14).

*Docs* — API-GUIDE `<ehem/crypto.h>`: the `ehem_random` row (:320 "harvested
from AES-CBC IVs; needs a caller-designated AES key") rewritten;
`EHEM_RANDOM_MAX_PER_REQUEST` row; "Scopes" (:178-187): the any-token
endpoints and their posture. "Migrating from 1.x": `ehem_random` loses `kid`
(no AES key needed); DRBG wording. The MFW `misc/rnd` item and COVERAGE rows
close in STEP-M14-270.

*Exports* — none (the name is unchanged; the signature change is a
migration-notes row).

*Difference log* — the sim's answer to `random/8192` and `random/8193` (400);
the 401 for a no-token request on the initialised module; the no-token
success on an uninitialised module (open until an attended run).

*Cross-repo* — encedo-hem-tool `c/src/random.c:98-106` creates a transient
AES key for `ehem_random(ctx, kid, …)`: the key handling goes at its pin bump;
encedo-pkcs11 `src/hem.c:1560` ("the device exposes no RNG endpoint") can bind
`C_GenerateRandom` to `ehem_random`. Record for both.

*Size:* S.

**Definition of done**
- [ ] `ehem_random(ctx, buf, len)` over `/api/crypto/random/<n>`, chunks ≤
      8192, exact-length check, whole-buffer zeroization on failure;
      `EHEM_RANDOM_MAX_PER_REQUEST`; the harvest code and every REQ-OPS-002 tag
      removed; `implements: REQ-OPS-010`.
- [ ] The any-token posture in the shared request path (cached bearer →
      `keymgmt:search` → no header before any login; 401 handling as above),
      documented in proto_common.h.
- [ ] `test_random.c` rewritten and green with the cases listed
      (`verifies: REQ-OPS-010`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/proto_crypto.c`, `src/proto_common.c` and `src/proto_auth.c`.
- [ ] `./dev test it --virtual` (serialised): `test_random_live` green on both
      backends (32 / 8192 / 8193 bytes, distinct draws, the
      `no_credential_retention` bearer reuse, the never-logged-in 401 →
      AUTH_FAILED).
- [ ] API-GUIDE rows and the "Scopes" text updated; "Migrating from 1.x" row
      written.
- [ ] REQ-OPS-010 criteria ticked with evidence (the uninitialised-device
      criterion left open for the attended run, its deferral recorded per
      L14; the "Physical validation (STEP-M14-310)" criterion stays open for
      STEP-M14-310); difference-log rows added; TRACE regenerated —
      REQ-OPS-002 shows no code or test tag.
- [ ] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
