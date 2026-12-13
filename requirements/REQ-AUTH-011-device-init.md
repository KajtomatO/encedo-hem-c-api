---
id: REQ-AUTH-011
title: Device initialisation binding — /api/auth/init challenge and signed cfg commit
status: implemented
priority: should
revision: 7   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 6: 2026-11-29: rationale only — the attended-only note now reads with REQ-TEST-007 rev 3 (a disposable-class live test against a module the run itself created is allowed; hosted and physical modules stay attended); no meaning change, status kept. Rev 5: 2026-11-27 (STEP-M14-140 done): needs-reverify → implemented — every rev 4 criterion but the physical one ticked (1350e8d: ehem_init_params.policy as a JSON array of the EHEM_POLICY_* names, cc_mode not sent, the cfg length / storage_mode refusals, the 409 cause probe, 406 / 403 / 500 details, a token-less 200 is success — test_init 8/8, 20 mutants killed; 828e297: the attended init of the virtual HEM with policy 0x7, read back, a second init → STATE); the physical criterion is carried by STEP-M14-310. Rev 4: 2026-11-26 (M14): MEANING CHANGE (user decision D9) — `ehem_init_params.policy` bitmask sent as cfg.policy; cfg.cc_mode deliberately not sent; "already initialised" is 409 (was 406) → EHEM_ERR_STATE with one status probe naming the cause; 406 = config write failed (retryable); 200 without `token` = EHEM_OK with no cache seed; client-side length / enum checks; csr is base64 DER; no wait for the post-init PPA disk format; still ATTENDED-ONLY (REQ-TEST-007); verified → needs-reverify until STEP-M14-140 is done and the attended runs are recorded
source: user decision 2026-08-07 (auth/init moved into M10: "the SDK should be able to initialise a wiped device"); user decision 2026-10-07 (M10 scope, attended-only); ARCHITECTURE.md §11 (M10); Encedo Manager assets/build.js initFinal (build.js:655-770 at b33c236 — the authoritative client flow); encedo-hem-api-doc auth/init.md; encedo_firmware api_auth.c:330-368 (GET) and :369-830 (POST; completeness mask 0x3FFF at :705); approved 2026-10-07 (M10 decomposition, user go-ahead); rev 3 — header corrected after the first live init failed with 401 (2026-10-10; §6.2 report in chat, approved 2026-10-10, user "I approve steps"; STEP-M10-068): the Manager's jwt_generate_hs256 (build.js:1981-1987) adds alg/typ, and the firmware requires `alg` (libjwt jwt.c:512, api_auth.c:424-430); rev 4 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping, auth 403), D9 (policy bitmask, cc_mode not sent, 409 status probe, 406 retryable, 200 without token, cfg length / enum checks, no format wait) and D28 (the virtual HEM may be wiped and initialised in the M14 session), ARCHITECTURE.md §11 M14 phases 2-3 (device policy set once at `auth/init`); OAS 1.3.1 157-166, 380-384, 855-1056, 9565-9700, 10013-10016, 10063-10077 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_auth.c:526-576 (GET), :587-1100 (POST; policy :1018-1024, flash write → 406 :1055-1060, token :1085-1087), Firmware/src/3rd/libjwt/libjwt/jwt.c:516-521 at tag 1.3.1; M14 study auth.json items auth-init-status-mapping, auth-init-token-optional, auth-init-policy, auth-init-cfg-validation-docs, auth-init-post-format-busy, auth-init-challenge-and-keys, sys.json item device-init-policy, cross.json item init-explain-remap
depends_on: ["REQ-AUTH-001", "REQ-AUTH-002", "REQ-AUTH-003", "REQ-API-005", "REQ-API-013", "REQ-SYS-003", "REQ-TEST-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Device initialisation binding — /api/auth/init challenge and signed cfg commit

The SDK SHALL provide `ehem_device_init(ctx, const ehem_init_params *,
ehem_init_info **out)` implementing the two-step personalisation of an
uninitialised firmware 1.3.x device exactly as the Manager's `initFinal`
does it:

1. `GET /api/auth/init` (no auth) → challenge `{exp, spk, jti, genuine?,
   eid}` — `genuine` always present on PPA (possibly `""` or without its
   signature part), optional on EPA (OAS 866-875);
2. **user persona:** PBKDF2-HMAC-SHA256(passphrase, salt = the `eid`
   string, 600 000 iterations, 32 bytes) → X25519 keypair →
   `cfg.userkey` — REQ-AUTH-001's derivation, so the same passphrase
   logs in afterwards (`sub="U"`);
3. **master persona:** the caller's 32-byte master secret → X25519
   keypair → `cfg.masterkey` (a scalar-mult public key always passes the
   1.3.1 X25519 public-key check, OAS 9586-9595);
4. ECDH(master private key, `spk`) → shared secret; eJWT header
   `{"ecdh":"x25519","alg":"HS256","typ":"JWT"}` — byte-exact what the
   Manager sends (its callers pass `{"ecdh":"x25519"}`, its
   `jwt_generate_hs256` adds `alg`/`typ`, build.js:1981-1987) and the
   login header of REQ-AUTH-001; the firmware refuses a header without
   `alg` with 401 before checking the signature (libjwt `jwt.c:512` at
   1.2.2, `jwt.c:516-521` at 1.3.1) and keys the HMAC with ECDH only when
   `"ecdh":"x25519"` is present (`jwt-wolfssl.c:144-166`); claims `{jti, aud: spk, exp: the
   challenge's exp, iat, iss: master public key (standard base64), cfg}`,
   HMAC-SHA256 tag keyed with the raw shared secret. **The init JWT is
   signed by the master key** (`iss` = masterkey, `build.js:705-717`),
   not by the user key;
5. `POST /api/auth/init {"init": "<jwt>"}` → `{reboot_required?,
   instanceid, token?, csr?, genuine?}` returned as a typed, caller-owned
   `ehem_init_info` (freed by `ehem_init_info_free`); only `instanceid` is
   required (OAS 9671-9697). The returned bearer (`sub="U"`, scope
   `system:config`, 8 h — OAS 992) is placed in the context's token cache
   so a follow-up config write needs no login. A 200 WITHOUT `token` (it
   could not be built, the device IS initialised — OAS 9689-9692) is
   `EHEM_OK`: the passphrase session is recorded, nothing is cached, and
   the next authenticated call logs in normally. `csr` is base64 DER
   PKCS#10 (version 0), not PEM (OAS 9693-9697), passed through as given.

**`cfg`** (OAS 9565-9669): required in every build — `user`, `email`,
`masterkey`, `userkey`, `hostname`, `origin`, `trusted_ts`,
`trusted_backend`, `allow_keysearch`; required on PPA and ignored on EPA —
`ip` (`A.B.C.D/prefix`), `storage_mode`, `storage_disk0size` (in
SECTORS), `dnsd`; optional — `gen_csr` (default false), `ctx` (default
0), `cc_mode`, `policy`. The SDK sends every field the caller sets and the
Manager's defaults for the rest (`dnsd` false, `origin` "*", `ctx` 0, the
trust booleans true), and keeps requiring `ip`, `storage_mode` and
`storage_disk0size` from the caller in every build (the auth study's
design question 7: EPA ignores them, and an early `EHEM_ERR_ARG` is
kept). A refused init writes nothing and restores the running
configuration (OAS 943-946, 1011-1013).
- **Device policy** (rev 4, user decision D9): `ehem_init_params` gains
  `unsigned policy`, a bitmask of the constants shared with
  `ehem_config_info.policy` (REQ-SYS-004) —
  `EHEM_POLICY_RAW_ECDH_ENABLED 0x1u`, `EHEM_POLICY_PUBKEY_IN_SEARCH
  0x2u`, `EHEM_POLICY_PUBKEY_IN_LIST 0x4u`. Nonzero → `cfg.policy` is the
  array of the set names in that bit order (`raw_ecdh_enabled`,
  `pubkey_in_search`, `pubkey_in_list`); 0 → no `policy` member (all
  three off); an unknown bit → `EHEM_ERR_ARG` before any I/O. The policy
  is set once and is read-only afterwards (OAS 380-384, 9658-9664):
  `raw_ecdh_enabled` gates the raw ECDH output for keys without the
  `ECDH_RAW` mode (REQ-OPS-004), the other two gate public keys in
  search and list replies (REQ-KEY-010, REQ-KEY-011).
- **`cc_mode` is deliberately not sent** (D9): absent = 0 = CC mode,
  every self-test runs (OAS 9649-9657) — the Manager's default; skipping
  self-tests is an R&D choice the SDK does not offer.
- **Client-side checks** (rev 4; `EHEM_ERR_ARG`, no I/O): `user` or
  `email` over 63 bytes, `hostname` over 55 bytes, `origin` over 127
  bytes — the device would cut them silently (OAS 9572, 9576-9605; a cut
  hostname is a wrong TLS name) — and a `storage_mode` outside 80, 81,
  83, 160, 161, 163 (OAS 9626-9633); plus the existing NULL / missing
  field checks.

**Preconditions**, in firmware order (OAS 863-864, 934-941): RTC set (else
403 — the init endpoints require it regardless of `trusted_ts`; the SDK
does NOT auto-check-in here, the caller or tool runs REQ-SYS-003 first),
not already initialised (else 409), not busy (else 409), `fls_state == 0`
(else 409); the POST adds 400 (body, `cfg`, a field, `cc_mode` /
`policy`), 401 (JWT / `jti`), 406 (writing the configuration to flash
failed — the configuration is restored and the device stays
uninitialised, so a retry with a new challenge works; OAS 1035-1037) and
500 (the configuration may already be stored; OAS 1045-1054). Mapping
(REQ-API-013, REQ-AUTH-003) with `ehem_last_error` detail:
- 403 → `EHEM_ERR_DEVICE` "device RTC not set - run a check-in first";
- 409 → `EHEM_ERR_STATE`; the SDK then sends ONE unauthenticated
  `GET /api/system/status` and names the cause: `inited` absent →
  "device already initialised" (OAS 10013-10016); `format` present and
  not `done` → "busy formatting the disks" (OAS 10063-10069); `fls_state`
  ≠ 0 → "self-test failure state (fls_state 0x…)"; otherwise, or when the
  probe fails, "already initialised, busy, or in a self-test failure
  state". The probe never changes the rc;
- 406 → `EHEM_ERR_DEVICE` "writing the configuration failed; the device
  stays uninitialised - retry";
- 400 → `EHEM_ERR_ARG` (`http_status` 400) "cfg rejected - a field is
  missing or failed validation";
- 401 → `EHEM_ERR_AUTH_FAILED` "init JWT rejected (signature or jti)";
- 500 → `EHEM_ERR_DEVICE` "the device may already be initialised - check
  ehem_system_status before retrying".

**After the reply (PPA):** the device formats its disks in the background
and answers 409 on every `/api/` endpoint except `GET` status / version
until that is done (OAS 157-166; OAS 966-967 says "non-`/api/system/*`",
which contradicts 157-166 and the firmware — the difference log records
it). `ehem_device_init` does not wait (D9): the header tells the caller to
poll `ehem_system_status` until `format` is `done` before the next call;
the cached `system:config` bearer stays valid meanwhile.

Works over an `http://` device URL by design — a wiped device has no
TLS material, and `/api/auth/init` allows plain HTTP (OAS 861, 930-931).
The master secret, both private keys and the shared secret are zeroized
after use; the master secret is never retained.

**Rationale:** the Manager is the authoritative auth-flow reference
(user decision 2026-07-15) and its init flow is `build.js` `initFinal`:
PBKDF2 user key, master key from a BIP39 seed. The SDK takes the 32
master bytes and leaves mnemonic handling to the caller or tool
(REQ-TOOL-021). Deliberately unbound at 1.0 (no HEM-SDK-1..9 consumer
need); moved into M10 on 2026-08-07.

**Revision 4 (2026-11-26, M14 — firmware 1.3.1):** (1) the 1.2.2 facts of
rev 1-3 — "13 mandatory fields" behind the completeness mask `0x3FFF`
(fw 1.2.2 `api_auth.c:495-705`), "already initialised → 406", "409 =
`fls_state`" — are history: 1.3.1 requires nine fields everywhere plus
four on PPA, answers 409 for already initialised / busy / FLS alike, and
uses 406 for a failed flash write that leaves the device uninitialised
(OAS 1035-1040; api_auth.c:1055-1060). The 1.x texts would have told a
user with a transient flash failure to wipe the device, and described an
initialised device as a self-test problem; the one status probe makes the
409 exact (the auth study's design question 5). The SDK still sends all
13 of the 1.2.2 fields. (2) `cfg.policy` is the only way to enable raw
ECDH for ordinary keys and public keys in search / list — a device the 1.x
SDK initialised can never have them (the 2026-11-15 study's root cause 6;
OAS 380-384). (3) 200 without `token` is a success on 1.3.1 (OAS
9689-9692); the 1.x `EHEM_ERR_PROTOCOL` "init reply lacks token" made the
caller retry into a 409. (4) `csr` is base64 DER (OAS 9693-9697; the 1.x
header called it "PEM"), and `storage_disk0size` counts sectors (OAS
9637-9639; the 1.x header said bytes). (5) Mapping: 409 → `EHEM_ERR_STATE`
and 400 → `EHEM_ERR_ARG` (D2, REQ-API-013); the RTC 403 stays
`EHEM_ERR_DEVICE` (REQ-AUTH-003). Verification stays **attended-only**
(REQ-TEST-007); the user's grant of 2026-11-26 (D28) lets the M14 session
wipe and initialise the virtual HEM attended, with the same passphrase.

**Revision 6 (2026-11-29, rationale only):** since REQ-TEST-007 rev 3
(user decision 2026-11-29, STEP-M14-290), "attended-only" above means
attended on hosted and physical modules: device initialisation may have a live test of
the disposable class (`tests/disposable/`, REQ-TEST-010) against a module
the run itself created; no test under `integration` or `disruptive` calls
it.

**Acceptance criteria:**
- [x] Unit (fake transport): GET → derive → POST sequence; the posted
      JWT decodes to the claim set above (`iss` = master public key,
      `aud` = `spk`, `exp` = challenge exp) with all 13 mandatory `cfg`
      fields and the Manager defaults; the tag verifies against
      ECDH(master, spk) recomputed by the test; the returned token is
      cached for scope `system:config` (next config write sends it
      without a login round-trip). *(STEP-M10-020, 2026-10-08:
      tests/unit/test_init.c test_init_full + _defaults_and_optional.)*
- [x] Unit (rev 4, tests/unit/test_init.c): 403 → `EHEM_ERR_DEVICE`
      "device RTC not set"; 406 → `EHEM_ERR_DEVICE` with the
      retryable-write detail; 400 → `EHEM_ERR_ARG` (`http_status` 400);
      401 → `EHEM_ERR_AUTH_FAILED`; 500 → `EHEM_ERR_DEVICE` with the
      "may already be initialised" detail — on the challenge and the
      commit leg where the device can answer them; ASan/LSan clean;
      secret buffers zeroized. — 2026-11-27 (STEP-M14-140): test_init
      `test_init_device_errors` — challenge 403 → DEVICE / 403 `/api/auth/init
      challenge: HTTP 403 - device RTC not set - run a check-in first`, one
      request; challenge 500 → DEVICE / 500 "the challenge could not be built
      - retry" (not the commit's "may already be initialised"); a 1.2.2-style
      challenge 406 → DEVICE / 406 with the table's detail, no "already
      initialised", no "wipe"; the challenge's dispatcher 400 → ARG / 400
      and 401 → AUTH_FAILED / 401 (OAS 897-902) with the table's detail
      (`HTTP 400 (rejected input)`, `HTTP 401 (authentication)` — not the
      commit's "cfg rejected" / "init JWT" texts, no re-login), one request
      each; commit 406 → DEVICE / 406 "writing the
      configuration failed; the device stays uninitialised - retry with a new
      challenge" (no "wipe"); commit 500 → DEVICE / 500 "the device may
      already be initialised - check ehem_system_status before retrying";
      commit 400 → ARG / 400 "cfg rejected - a field is missing or failed
      validation"; commit 403 → DEVICE / 403 "commit … device RTC not set";
      commit 401 → AUTH_FAILED / 401 "init JWT rejected (signature or jti)";
      none of them sends a status probe (18 requests for the whole case) or
      leaves a session (`ensure_token` → AUTH_EXPIRED, no request). The 400 /
      401 / 406 texts are commit-only: the GET answers 400 / 401 only from its
      dispatcher (no cfg, no JWT sent) and 406 not at all. Reading of "on the
      challenge and the commit leg where the device can answer them" (the
      Preconditions paragraph's "the POST adds 400 … 500"): the
      "may already be initialised" 500 is the commit's; a challenge 500
      (OAS 914-916, after the GET's "already initialised" 409, OAS 863-864)
      gets "the challenge could not be built - retry" — this per-leg reading
      awaits the lead's explicit acceptance (STEP-M14-140 review, 2026-11-27;
      a lead decision or a §6.2 wording clarification). `./dev test asan`
      47/47, no AddressSanitizer / LeakSanitizer report; test_secret_wire
      `test_wire_init` (success, malformed, refused, device 409 — now
      followed by the probe) 21/21 green: no released block holds the init
      JWT signature or the bearer marker. Mutation (scratchpad
      step-m14-140/logs/mut.log): the 1.x 406 text, an unexplained commit
      500, a generic commit 403, the commit's texts on the challenge's 400 /
      401 / 406 and the commit's 500 text on the challenge are each killed by
      this case.
- [x] Unit (rev 4): 409 → `EHEM_ERR_STATE` and exactly one
      `GET /api/system/status` without an Authorization header; the
      detail is "already initialised" for a status without `inited`,
      "busy formatting the disks" for `inited:false` + `format:"status3"`,
      the self-test text for `inited:false` + `fls_state:4`, and the
      three-way text when the status GET fails. — 2026-11-27
      (STEP-M14-140): test_init `test_init_409_status_probe`, on the
      challenge AND the commit leg: STATE / 409, `device_payload` NULL,
      `/api/auth/init <leg>: HTTP 409 - …`, the request after the 409 is
      the only `GET /api/system/status` of the call (no body, no
      Authorization header, nothing sent after it although a further reply
      was queued); a status without `inited` → "device already initialised"
      — with `format:"status3"` (the initialised check comes first) followed
      by "; its disks are still being formatted - poll ehem_system_status
      until format is done" and no "busy formatting", with `format:"done"`
      or no `format` the plain text; `inited:false` + `format:"status3"` →
      "busy formatting the disks" (this REQ's fixture; firmware 1.3.1 does
      not produce it — it formats only an initialised device,
      Firmware/src/api_auth.c:1190, api_system.c:2460, and refuses a wipe
      while formatting — so the reachable form is the initialised one above;
      the REQ wording is the lead's to align, STEP-M14-140 review);
      `inited:false` + `fls_state:4` → "self-test failure state (fls_state
      0x04)"; `inited:false` + `format:"done"` + `fls_state:0` and a probe
      500 → "already initialised, busy, or in a self-test failure state";
      a probe transport failure (NETWORK) → STATE / 409 and the three-way
      text; no session left. Mutation: no probe, format checked before
      `inited`, the running format not named for an initialised device or
      named also when `done`, the fls branch dropped, the probe sent with a
      scope — each killed.
- [x] Unit (rev 4): `policy` 0 → no `policy` member; 0x7 →
      `["raw_ecdh_enabled","pubkey_in_search","pubkey_in_list"]`; 0x2 →
      `["pubkey_in_search"]`; 0x8 → `EHEM_ERR_ARG` with zero requests;
      `cc_mode` never appears in the posted `cfg`. — 2026-11-27
      (STEP-M14-140): test_init `test_init_policy` — the decoded cfg of 0x7
      holds the three names in bit order, 0x2 `["pubkey_in_search"]` (a JSON
      array for one name; the printed cfg contains
      `"policy":["pubkey_in_search"]`), 0x1, 0x5 →
      `["raw_ecdh_enabled","pubkey_in_list"]`, 0 → no member; `cc_mode`
      absent in all of them and in `test_init_full` /
      `_defaults_and_optional`; `test_init_arg_validation` — 0x8, 0x9, 0xF,
      0x10, 0x80000000 → ARG / 0 "policy has unknown bits", no payload, zero
      requests; a caller whose `abi_size` predates the member
      (`offsetof(ehem_init_params, policy)`) with 0x7 or 0x8 beyond it → OK,
      2 requests, no `policy` member (read as 0, not refused). Mutation: the
      policy never sent, reversed, one name as a JSON string, `cc_mode` 0
      sent, unknown bits accepted, `abi_size` ignored — each killed.
- [x] Unit (rev 4): `user` / `email` of 64 bytes, `hostname` of 56,
      `origin` of 128, `storage_mode` 82 → `EHEM_ERR_ARG` with zero
      requests; 63 / 63 / 55 / 127 bytes and each of the six
      `storage_mode` values are accepted. — 2026-11-27 (STEP-M14-140):
      test_init `test_init_arg_validation` — user 64 → ARG / 0 "user is 64
      bytes, over the device's 63", email 64, hostname 56 ("… over the
      device's 55"), origin 128 ("… 127"); storage_mode 0, -1, 1, 82, 84, 96,
      162, 164, 255 → ARG / 0 naming "80, 81, 83, 160, 161, 163";
      storage_disk0size 0 and -1 → ARG; zero requests over the whole case;
      `test_init_accepted_bounds` — 63 / 63 / 55 / 127 bytes accepted and
      sent unchanged in cfg, and 80, 81, 83, 160, 161, 163 each sent as
      `storage_mode` (two requests per init). Mutation: limits 56 / 62 /
      128, email unchecked, 82 accepted, 161 refused — each killed.
- [x] Unit (rev 4): a reply `{"instanceid":"u"}` without `token` →
      `EHEM_OK` with `instanceid` returned and no cache entry; the next
      `ensure_token("system:config")` runs a login exchange; a reply
      without `instanceid` → `EHEM_ERR_PROTOCOL`; a base64 DER `csr` is
      returned byte-exact (the PEM-shaped fixture of test_init.c
      replaced). — 2026-11-27 (STEP-M14-140): test_init
      `test_init_reply_without_token` — `{"instanceid":"u"}` and
      `{"instanceid":"u","token":""}` → OK, `instanceid` "u", 2 requests, 0
      acquisitions; the next `ensure_token("system:config")` sends
      `GET` + `POST /api/auth/token` (4 requests, 1 acquisition) and returns
      the login's bearer; `test_init_device_errors` — a 200 with token and
      csr but no `instanceid` → PROTOCOL "init reply lacks instanceid", no
      session; `test_init_full` — the csr fixture is now the OAS 1.3.1
      example (OAS 1000), base64 of a 384-byte DER SEQUENCE, returned
      byte-exact. Mutation: the token required again, an empty token seeded
      — each killed.
- [x] RESOLVED (STEP-M10-020, 2026-10-08) — fixture source: SDK
      self-consistency for the init JWT (the test rebuilds both personas
      from the fixture inputs and recomputes ECDH(master, spk) + the
      HMAC tag); the Manager's init JWT cannot be captured without
      initialising a device and the python client has no init. The
      master-secret side IS pinned to the Manager's own JavaScript
      (REQ-AUTH-012 vectors), and the login-side eJWT builder the init
      JWT reuses stays byte-pinned to the python fixture (test_ejwt).
      *(Rev 3 lesson: self-consistency cannot catch a wire-format error —
      the rev-2 test pinned the wrong header and passed.)*
- [x] Rev 3: the posted init JWT's header is byte-exact
      `{"ecdh":"x25519","alg":"HS256","typ":"JWT"}` (`EHEM_EJWT_HEADER`,
      shared with login); test_init asserts the bytes and the presence of
      `alg` and `ecdh`. *(STEP-M10-068, 2026-10-10, commit 925e831; unit
      47/47 gcc+clang.)*
- [x] Docs (rev 4): include/ehem/auth.h documents the `policy` bits and
      that they are set once, `cc_mode` not sent, `storage_disk0size` in
      sectors, `csr` base64 DER, the 409 causes and the probe, 406 as
      retryable, 200 without a cached bearer, and the PPA format wait
      (poll `ehem_system_status` until `format` is `done`); besides the
      rev 1 items — run check-in first, the `http://` usage, `masterkey`
      only changes by wipe + re-init, `ehem_tls_recover` (REQ-SYS-013)
      restores HTTPS afterwards. — 2026-11-27 (STEP-M14-140):
      include/ehem/auth.h — `ehem_init_params` (the `policy` member and the
      three `EHEM_POLICY_*` bits, "SET ONCE here and read-only afterwards",
      the byte limits and the storage_mode enum, `storage_disk0size` "in
      SECTORS, not bytes", the ARG refusals, "cfg.cc_mode is deliberately
      NOT sent"; auth.h now includes `<ehem/system.h>` for the bits),
      `ehem_init_info.csr` "base64 DER PKCS#10 (version 0) — no PEM armour",
      `ehem_device_init` (the full header, 200 without a token = EHEM_OK and
      nothing cached, the PPA disk format — "poll ehem_system_status() until
      `format` reads "done"", no wait inside the call, the no-login promise
      qualified; the 403 / 409 + probe causes / 406 retry before any reboot
      / 500 / 401 / 400 outcomes; check-in first, `http://`, masterkey only
      by wipe + re-init, `ehem_tls_recover()` afterwards); docs/API-GUIDE.md —
      the `ehem_device_init` remap row, five "Migrating from 1.x" rows
      (`ehem_init_params` layout and the policy, the outcomes, the local
      refusals, disk0size / csr, the calls after the init) and the module
      index row; `docs_coverage` Passed on every leg.
- [x] **Attended-only** (REQ-TEST-007), virtual HEM (the M14 session's
      grant, D28 — wiped, then initialised with the same passphrase): no
      live CTest. Recorded here: date, module `fwv`, the `policy` sent,
      `instanceid`, `reboot_required`, whether a `token` came back; then a
      passphrase login (`sub="U"`), `GET /api/system/config` listing the
      policy names, and a second `ehem_device_init` on the now-initialised
      module → `EHEM_ERR_STATE` with the "already initialised" detail. A
      session implementing STEP-M14-140 without the user's wipe grant
      defers this criterion to STEP-M14-310 and records that in the step's
      evidence (lead decision L14 of the M14 decomposition). — 2026-11-27
      (STEP-M14-140, attended by the lead, the user's grant for session
      4cbe1fa3): virtual HEM `Encedo nGINE FW v1.3.1-sim` (hwv PPA rev 2.2),
      classic wipe 17:19:35Z, check-in, then `ehem_device_init` 17:19:43Z
      with the same passphrase, the saved personalisation (storage_mode 81,
      disk0size 8 MiB), a NEW master mnemonic (handed to the user) and
      `policy` = `EHEM_POLICY_RAW_ECDH_ENABLED | _PUBKEY_IN_SEARCH |
      _PUBKEY_IN_LIST` → `EHEM_OK`: `instanceid` present,
      `reboot_required` false, `csr` absent (no gen_csr), `genuine`
      present; the token is not exposed by `ehem_init_info` — firmware
      1.3.1 api_auth.c:1083-1086 always adds a `system:config` token for
      sub `U` (the SDK's seed / no-seed handling is unit-proven). `format`
      reached `done` ~4 s after the init. Then a passphrase `ehem_login`
      (sub `U`) → OK; `ehem_system_config` → `policy` 0x7 (all three
      names), `instanceid` present, user / hostname unchanged; a second
      `ehem_device_init` → `EHEM_ERR_STATE` (HTTP 409) "/api/auth/init
      challenge: HTTP 409 - device already initialised" (the challenge leg
      checks first, L17). Scratch log step-m14-250/attended/run-*-run.log
      (findings only).
- [ ] **Attended-only** (REQ-TEST-007), physical validation
      (STEP-M14-310): the physical HEM upgraded to 1.3.1, wiped over
      `http://` and initialised with `ehem_device_init`; recorded as
      above, plus the PPA disk format observed through `ehem_system_status`
      until `format` is `done`.
      — 2026-12-13 (STEP-M14-310): not run: both 1.3.1 units were
      initialised by the user's own tooling, not by `ehem_device_init`.
      The user skipped the remaining physical tests on 2026-12-13 ("Skip
      remaning tests"), and STEP-M14-310 closed without them. Open.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit: 403 / 406 / 409 / 401 / 400 mapped with distinguishable
      detail; ASan/LSan clean; secret buffers zeroized. *(test_init.c
      test_init_device_errors / _arg_validation. Recorded deviation from
      the plain REQ-API-003 table: the challenge's 403 means "RTC not
      set" — a device-state precondition, not an authorisation failure —
      so it is reported as `EHEM_ERR_DEVICE` with that explanation, like
      406/409; header documents it. Rev 2.)*
- [x] **Attended-only** (REQ-TEST-007): no live CTest. Evidence to
      record here: date, device, the init result (`instanceid`,
      `reboot_required`), then a passphrase login (`sub="U"`) and
      `hem-tool status` succeeding on the initialised device. *(First
      attempt 2026-10-10, Windows release binary, wiped dev device: HTTP
      401 "init JWT rejected" — the rev-2 header; the device stayed
      uninitialised. **Passed 2026-10-10 with the rev-3 build**
      (v1.1.0-rc4 release binaries, dev device my.ence.do, FW v1.2.2),
      attended by the user: Windows — "device initialized, key created,
      text signed, recovery run [not needed]" (key creation and signing
      need a passphrase login; `recovery`'s healthy path is a status
      probe under system trust); Linux — "everything works" (the rc4
      binary with the companion libwolfssl beside it). The `instanceid` /
      `reboot_required` values were not captured in the reports.)*
- [x] The public header documents the preconditions (run check-in
      first), the `http://` usage, that `masterkey` cannot be rotated
      later (wipe + re-init only), and that `ehem_tls_recover`
      (REQ-SYS-013) restores HTTPS afterwards. *(include/ehem/auth.h,
      STEP-M10-020, 2026-10-08.)*
