---
id: REQ-OPS-010
title: ehem_random over GET /api/crypto/random (supersedes REQ-OPS-002)
status: verified
priority: must
revision: 5   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 4: 2026-12-13 (record only, STEP-M14-310 closed): the no-token draw on a physical unit recorded as not run — the user skipped the remaining physical tests. Rev 3: 2026-12-12 (record only, STEP-M14-310): the physical criterion ticked — 8193 B in two requests on the wire. Rev 2: 2026-11-27 (STEP-M14-200 done): approved → implemented — 13 of 14 criteria ticked (57e5d61: ehem_random(ctx, buf, len) over GET /api/crypto/random/<n> in 8192-byte chunks, exact length, the whole buffer zeroized on failure, the any-token rule; test_random_live on both backends; 828e297: a never-logged-in draw on the freshly wiped virtual HEM); the physical criterion is carried by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D12 — `ehem_random(ctx, buf, len)` without `kid` over `GET /api/crypto/random/<n>`, chunks ≤ 8192 B (`EHEM_RANDOM_MAX_PER_REQUEST`), exact length else EHEM_ERR_PROTOCOL, `buf` zeroized on failure, REQ-OPS-002 superseded, "device DRBG output" not "hardware RNG"; decision D11 — any-token endpoints reuse the newest unexpired cached bearer, acquire `keymgmt:search` on a miss, send no Authorization header from a context that never logged in); ARCHITECTURE.md §11 M14 phase 4 ("`crypto/random` (replaces the IV-harvest emulation of `ehem_random`; the MFW `misc/rnd` item closes)"); OAS 1.3.1 252-257 (endpoints that need a valid token but no scope; `random` accepts role M), 392 (new route), 497-499 (mode-0 `alg` must match the stored AES key size — the end of the IV harvest), 6872-6934 (`GET /api/crypto/random`), 6936-7000 (`GET /api/crypto/random/{n}`), 9038-9047 (`n` = 1..8192, decimal), 12419-12428 (`CryptoRandomReply` `rnd`) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:2989-3075 (`api_get_crypto_random`: 409 → 418 → 401 only when initialised and no token → suffix → `wc_RNG_GenerateBlock`) and Firmware/src/api.h:212-213 (`API_CRYPTO_RANDOM_DEFAULT` 32, `API_CRYPTO_RANDOM_MAX` 8192) at tag 1.3.1; the M14 classic-crypto study 2026-11-26 (item crypto-random, design questions 2-4; SDK src/proto_crypto.c:1695-1747 — the IV harvest — and include/ehem/crypto.h:546-565); baseline run 2026-11-26 on the virtual HEM, finding N3 (`ehem_random` with an AES256 key → EHEM_ERR_DEVICE, HTTP 400; with an AES128 key it works; no live test covers it)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-013", "REQ-NET-007", "REQ-API-014"]
supersedes: "REQ-OPS-002"
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# ehem_random over GET /api/crypto/random

The SDK SHALL provide `ehem_random(ctx, buf, len)` that fills `buf` with
exactly `len` bytes of device DRBG output read from
`GET /api/crypto/random/<n>`, in requests of at most
`EHEM_RANDOM_MAX_PER_REQUEST` (8192) bytes each, authenticating every
request by the any-token rule below.

- **Public surface (2.0 signature change):**
  `EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len);`
  and `#define EHEM_RANDOM_MAX_PER_REQUEST 8192`. The 1.x `kid` parameter
  is gone together with the IV harvest: no AES key, no cipher request, no
  per-KID token. The change is listed in docs/API-GUIDE.md "Migrating
  from 1.x" (REQ-API-012); encedo-hem-tool's `random` command follows in
  its own repository.
- **Chunking:** ⌈len / 8192⌉ requests, in order, each
  `GET /api/crypto/random/<n>` with `n` = min(remaining, 8192) written in
  decimal without leading zeros. The SDK always uses the `/<n>` form (never
  the bare 32-byte default route), so each request names the length it
  expects. No body is sent.
- **Reply:** `{"rnd": <base64>}` (OAS 12419-12428). The decoded length
  equals `n` exactly; a shorter or longer value, a missing or non-string
  `rnd`, or undecodable base64 is `EHEM_ERR_PROTOCOL`.
- **No partial output:** on every failure — local, transport, device or
  protocol, in any chunk — the whole of `buf[0 .. len)` is overwritten with
  zeros before the call returns; the reply bodies and their decode buffers
  are scrubbed as REQ-API-014 requires for random bytes.
- **Any-token rule (decision D11).** The endpoint checks no scope and
  accepts every role, `M` included; an uninitialised device needs no token
  at all, an initialised one any valid token (OAS 252-257, 6886-6889;
  api_crypto.c:3014-3018). Each request picks its `Authorization` header
  in this order:
  1. the context's token cache (REQ-AUTH-002) holds an unexpired bearer —
     any scope set, seeded or logged in for — → the most recently stored
     of them is sent; no login, no phone push;
  2. no usable cached bearer, but a session is in effect (`ehem_login` or
     `ehem_login_mobile` since context creation or the last
     `ehem_logout`) → a bearer for the scope `keymgmt:search` is acquired
     through the normal path (one passphrase exchange, or one push in
     mobile mode) and sent; it then serves later any-token requests by
     rule 1;
  3. neither → the request goes without an `Authorization` header. An
     uninitialised device answers it (OAS 6887); an initialised device
     answers 401, which maps to `EHEM_ERR_AUTH_FAILED` with the detail
     "device is initialised: log in first (ehem_login or
     ehem_login_mobile)" — no token was sent, so there is nothing to retry.
  A 401 on a request that carried a bearer (reused or acquired) runs the
  single drop-and-retry of REQ-AUTH-003; for this binding the retry's
  bearer comes from rule 2, so without a session the 401 stays
  `EHEM_ERR_AUTH_FAILED`. The chunks of one call each apply the rule;
  after the first chunk the cache normally holds the bearer the rest
  reuse. `keymgmt:search` is the narrowest real read-only grant (study
  design question 2); the device dispatcher validates every bearer that is
  sent (OAS 6888-6889), so a reused bearer is still checked.
- **Pre-validation** (`EHEM_ERR_ARG`, no network I/O): NULL `ctx` or
  `buf`, `len` 0. An `http://` context is refused before any token
  acquisition by REQ-NET-007 (the path is under `/api/crypto/`).
- **Device statuses** (REQ-API-013): 401 → `EHEM_ERR_AUTH_FAILED` (above);
  409 (self-test failure state or busy — not "not initialised", which is
  no 409 on this route, OAS 6920-6922) → `EHEM_ERR_STATE`; 418 →
  `EHEM_ERR_ARG`; 400 (bad `<n>`) and 404 (suffix without `/`) cannot be
  produced by the SDK's path builder and map to `EHEM_ERR_ARG` /
  `EHEM_ERR_NOT_FOUND` if they occur; 500 (allocation, DRBG or base64
  failure) → `EHEM_ERR_DEVICE`.
- **Wording:** the header and docs/API-GUIDE.md call the output "device
  DRBG output" — the wolfCrypt Hash_DRBG seeded from the TRNG, never raw
  TRNG bytes (OAS 6879-6880, 12426-12428; api_crypto.c:3051) — not
  "hardware RNG". The device writes no audit entry for it (OAS 6896).

**Rationale:** firmware 1.2.2 had no random endpoint, so REQ-OPS-002
harvested the device-generated IVs of `cipher/encrypt` (AES128-CBC over a
throwaway byte, one round trip per 16 bytes, on a caller-designated AES
key). Firmware 1.3.1 breaks the harvest and replaces it: a stored AES key
in mode 0 now has to match the `alg` size (OAS 497-499), so the fixed
AES128-CBC request fails with 400 on every AES192 / AES256 key — observed
live on the virtual HEM (baseline N3) — and 1.3.1 adds a native route
returning 1..8192 DRBG bytes per request (OAS 392, 6872-7000). The user
decided to rebind `ehem_random` to it without the `kid` parameter (D12)
and, because the route needs no scope, to authenticate it like every
"any valid token" endpoint (D11, shared with `hpke/seal` to a `pubkey`,
REQ-OPS-015, and `POST system/config/attestation` without `kid`,
REQ-SYS-019; REQ-AUTH-003 names them): reusing a cached bearer costs no
extra login and no phone confirmation, `keymgmt:search` grants nothing
beyond read-only key search, and sending no header from a context that
never logged in is what makes the call work on a fresh device. Requiring
the exact length and wiping the whole buffer on failure keeps a caller
from ever using a short or partial random value. The ARCHITECTURE MFW
item `misc/rnd` closes with this binding (phase 4).

**Acceptance criteria:**
- [x] Unit (fake transport, STEP-M14-200): `ehem_random(ctx, buf, 32)`
      sends one `GET /api/crypto/random/32` with no body, and a reply
      carrying 32 bytes fills `buf` exactly. — 2026-11-27
      (STEP-M14-200): tests/unit/test_random.c `test_random_one_request` —
      one GET `/api/crypto/random/32`, body NULL, no `Content-Type`, the
      reply's 32 pattern bytes in `buf`, http_status 0; `len` 1 → one
      `…/1`.
- [x] Unit: `len` 8193 → `GET …/8192` then `GET …/1`; `len` 16384 → two
      `…/8192`; `buf` is the concatenation in order. — 2026-11-27
      (STEP-M14-200): `test_random_chunks` — 8193 → `…/8192`, `…/1`; 16384
      → `…/8192` twice; 8192 → one request; each `buf` the two patterns in
      order.
- [x] Unit: a reply of 31 or 33 decoded bytes, a missing or non-string
      `rnd`, or bad base64 → `EHEM_ERR_PROTOCOL` with all of `buf` zero —
      also in the 8193 case when only the second reply is bad. — 2026-11-27
      (STEP-M14-200): `test_random_bad_rnd` — 31 and 33 bytes, 32 bytes
      unpadded and non-canonical, `rnd` missing / `null` / numeric, `!!!!`
      and `""` → PROTOCOL, http_status 200, `device_payload` NULL, a
      0xA5-prefilled `buf` all zero, one request; a malformed body and a
      non-object → PROTOCOL / 0; `test_random_second_chunk_fails` — 8193
      with the first reply good and the second 2 bytes, a 500 or a
      transport failure → PROTOCOL / DEVICE / NETWORK with all 8193 bytes
      zero (mutants that wipe only the filled part or nothing are
      killed).
- [x] Unit: NULL `ctx` / `buf` and `len` 0 → `EHEM_ERR_ARG` with zero
      transport calls; an `http://` context → `EHEM_ERR_ARG` with zero
      transport calls (REQ-NET-007). — 2026-11-27 (STEP-M14-200):
      `test_random_arg_guards` — NULL ctx (buf zeroed), NULL buf, len 0 →
      ARG naming `crypto/random`, http_status 0; a logged-in `http://`
      context → ARG / 0 "TLS required", `buf` zero, zero requests and no
      acquisition; test_arg_refusal `test_crypto_refusals` (the refusal
      replaces a stale device 500).
- [x] Unit (any-token rule): a context that never logged in sends no
      `Authorization` header; a 401 on it → `EHEM_ERR_AUTH_FAILED`,
      http_status 401, the "log in first" detail, no login exchange. —
      2026-11-27 (STEP-M14-200): `test_random_one_request` (no
      `Authorization`, no acquisition) and `test_random_no_session_401` —
      AUTH_FAILED, http_status 401, message `/api/crypto/random/32: HTTP
      401 (device is initialised: log in first (ehem_login or
      ehem_login_mobile))`, payload NULL, `buf` zero, one request;
      `test_random_after_logout` — no header again after `ehem_logout`.
- [x] Unit: with a cached unexpired `keymgmt:use:<kid>` bearer (from a
      preceding `ehem_key_get`) that bearer is sent and no token
      acquisition happens; with two cached bearers the more recently
      stored one is sent. — 2026-11-27 (STEP-M14-200):
      `test_random_reuses_cached_bearer` — after `ehem_key_get(KID_A)` the
      GET carries that bearer, acquisitions stay 1; after
      `ehem_key_get(KID_B)` the KID_B bearer (the newer) is sent;
      `test_random_newest_unexpired` — two seeded bearers without a
      session: the newer one, then (past its exp − 60 s) the older one,
      no acquisition.
- [x] Unit: with a session and an empty cache → one login whose eJWT
      `scope` claim is `keymgmt:search`, then the GET with that bearer; a
      second `ehem_random` reuses it (request count asserted); a 401 on a
      reused bearer → one `keymgmt:search` acquisition and one retry. —
      2026-11-27 (STEP-M14-200): `test_random_session_acquires_search` —
      challenge + POST with the scope claim `"keymgmt:search"`, then the
      GET with that bearer (3 requests, 1 acquisition); a second call 4
      requests; an 8193-byte call both chunks on the same bearer (6
      requests, still 1 acquisition); `test_random_mobile_one_push` —
      after `ehem_login_mobile` an empty cache → ONE confirmation whose
      `ext/request` scope is `"keymgmt:search"` (one `confirm_notice`
      with that scope, 1 acquisition), then the GET with its bearer (6
      requests); the next call reuses it with no second push (7
      requests); `test_random_401_reused_bearer` — two cached
      `keymgmt:use` bearers, a 401 to the newer → one `keymgmt:search`
      acquisition (not the other cached bearer) and one retry on a fresh
      connection (10 requests); only the refused entry dropped — once the
      short-lived `keymgmt:search` bearer expires, rule 1 sends the older
      `keymgmt:use` bearer, not the refused newer one (11 requests); a 401
      to that, the re-acquisition and a second 401 → AUTH_FAILED / 401
      (15 requests); `test_random_401_seeded_no_session` — a 401 to a
      seeded bearer without a session → AUTH_FAILED / 401 "log in first",
      no retry, the bearer dropped, the next call without a header;
      `test_random_credentialless_session` — `no_credential_retention`:
      the first login's bearer reused, after its expiry AUTH_EXPIRED with
      no I/O and `buf` zero; `test_random_credentialless_401` — a 401 to
      that session's reused bearer → AUTH_EXPIRED, http_status 0, "no
      credential retained for scope 'keymgmt:search'", nothing resent (4
      requests), the bearer dropped, `buf` zero. Mutants that skip the
      drop while a session is in effect, or let `ehem_login_mobile` start
      no session, are killed (scratchpad step-m14-200/mut/mut_review.log).
- [x] Unit: 409 → `EHEM_ERR_STATE`, 418 → `EHEM_ERR_ARG`, 500 →
      `EHEM_ERR_DEVICE`, each with http_status and `buf` zero. — 2026-11-27
      (STEP-M14-200): `test_random_statuses` — 409 → STATE, 418 → ARG, 500
      → DEVICE, 400 → ARG, 404 → NOT_FOUND, each with its http_status,
      `device_payload` NULL, `buf` zero, one request.
- [x] The IV harvest is gone: `ehem_random` calls no cipher binding, the
      1.x harvest unit cases are replaced, and include/ehem/crypto.h,
      docs/API-GUIDE.md (incl. the "harvested from AES-CBC IVs" line) and
      the "Migrating from 1.x" notes describe the 2.0 signature, the
      any-token rule, the chunk size and "device DRBG output"; the
      docs_coverage gate lists `EHEM_RANDOM_MAX_PER_REQUEST`. — 2026-11-27
      (STEP-M14-200): src/proto_crypto.c `ehem_random` sends only
      `GET /api/crypto/random/<n>` (no `ehem_encrypt`, no kid); the three
      harvest cases of test_random.c replaced by 16 cases; crypto.h (the
      2.0 prototype, `EHEM_RANDOM_MAX_PER_REQUEST`, "device DRBG output",
      the any-token rule, the statuses), docs/API-GUIDE.md (the
      `ehem_random` row rewritten — "harvested from AES128-CBC IVs" gone —,
      an `EHEM_RANDOM_MAX_PER_REQUEST` row, "Scopes" → "Any-token
      endpoints", the "Migrating from 1.x" `ehem_random()` row, the cipher
      row's AES128 advice removed); docs_coverage Passed on every leg
      with the new macro in the header.
- [x] Live on the virtual HEM (logged-in context, no `EHEMTEST` key):
      32, 8192 and 8193 bytes come back with exactly those lengths; two
      32-byte calls differ. — 2026-11-27 (STEP-M14-200):
      tests/integration/test_random_live.c `test_random_lengths` on
      `v1.3.1-sim` under the hem.lock, gcc / wolfSSL 5.6.6 (16:31Z) and
      OpenSSL 3.0.13 (16:34Z): 32, 32, 8192 and 8193 bytes EHEM_OK with
      http_status 0 and nothing written past `len`, the two 32-byte draws
      differ, key store records 2 before and 2 after. Re-run after the
      review fixes, with a 1-byte draw added (`…/random/1`, the shortest
      request): 3/3 on gcc / wolfSSL 5.6.6 (17:10:53Z) and OpenSSL 3.0.13
      (17:11:07Z) — 1, 32, 32, 8192 and 8193 bytes EHEM_OK, http_status 0,
      nothing past `len`, records 2 / 2. The module answers `/8193` with
      400 (probe, 16:32Z), so the 8193-byte EHEM_OK also shows that no
      request asked for more than 8192; that it is exactly two requests
      (8192 + 1) is unit-only (`test_random_chunks`).
- [x] Live: a context created with `no_credential_retention` that ran
      `ehem_key_get` on an `EHEMTEST` key (its passphrase is scrubbed
      after that first login) still gets 64 random bytes — proof that the
      cached `keymgmt:use:<kid>` bearer was reused, since any new
      acquisition would fail `EHEM_ERR_AUTH_EXPIRED`; cleanup per
      REQ-TEST-003. — 2026-11-27 (STEP-M14-200):
      `test_random_reuses_bearer_without_credential`, both builds: an
      `EHEMTEST` `AES256` key, `ehem_key_get` on the retention-off
      context, then `ehem_auth_prefetch("keymgmt:search")` →
      EHEM_ERR_AUTH_EXPIRED / 0 (no credential left), and
      `ehem_random(64)` → EHEM_OK; the key removed by the tracked
      cleanup. Green again in the 17:10Z / 17:11Z re-run (both builds).
- [x] Live: a context that never logged in → `EHEM_ERR_AUTH_FAILED`,
      http_status 401, with the "log in first" detail (the virtual HEM is
      initialised). — 2026-11-27 (STEP-M14-200):
      `test_random_never_logged_in`, both builds: EHEM_ERR_AUTH_FAILED,
      http_status 401, `/api/crypto/random/32: HTTP 401 (device is
      initialised: log in first (ehem_login or ehem_login_mobile))`, `buf`
      zero; a probe through the SDK's request path (scratch, 16:32Z): a
      well-formed but invalid bearer on a context without a session → 401
      → AUTH_FAILED with the log-in hint, no retry. Green again in the
      17:10Z / 17:11Z re-run (both builds).
- [x] Live on an uninitialised device (STEP-M14-310 between the attended
      wipe and `ehem_device_init`, or the virtual HEM after a wipe under
      the M14 session's grant, D28): a never-logged-in context gets 32
      bytes with no `Authorization` header on the wire. A session
      implementing STEP-M14-200 without the user's wipe grant defers this
      criterion to STEP-M14-310 and records that in the step's evidence
      (lead decision L14 of the M14 decomposition). — 2026-11-27
      (STEP-M14-200): DEFERRED to STEP-M14-310 — no wipe grant in this
      session (L14); unit-proven only (`test_random_one_request`: no
      `Authorization` header from a never-logged-in context). — 2026-11-27,
      lead, attended (the user's wipe grant for session 4cbe1fa3): between
      the classic wipe and `ehem_device_init` of the virtual HEM
      (`v1.3.1-sim`, after the check-in, `inited` false), a context that
      never logged in called `ehem_random(ctx, buf, 32)` twice → `EHEM_OK`
      both times, 32 non-zero bytes, the two draws differ — the any-token
      rule's no-header leg (the absence of the header itself:
      `test_random_one_request`).
- [x] Physical validation (STEP-M14-310): 8193 bytes on the physical
      1.3.1 device; any difference from the OAS is recorded in
      docs/FW-1.3.1-DIFFERENCES.md.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, v2.0.0-rc1; test_random_live
      on three crypto builds): `ehem_random` of 1 / 32 / 8192 / 8193 B →
      `EHEM_OK` with exactly those lengths, two 32-B draws differ, the key
      store's record count unchanged; a never-logged-in context → 401 →
      `EHEM_ERR_AUTH_FAILED` with the log-in-first hint.
      — 2026-12-12 (STEP-M14-310, the same unit; a scratch program linking
      the static library with `curl_easy_perform` wrapped to count the
      requests): `ehem_random(8193)` → `EHEM_OK` in exactly two device
      requests, `GET /api/crypto/random/8192` then `/1` (after the two
      token legs), 34 zero bytes in 8193 (~32 expected). Both rows of the
      difference log for this route agree with the OAS; nothing differs.
      The no-token draw on an uninitialised physical unit stays with the
      step's attended wipe.
      — 2026-12-13 (STEP-M14-310): the no-token draw on an uninitialised
      physical unit was not run. The user skipped the remaining physical
      tests on 2026-12-13 ("Skip remaning tests"), and STEP-M14-310
      closed without them. The uninitialised-device criterion stays
      ticked on the virtual HEM's record (2026-11-27).
