---
id: REQ-AUTH-006
title: ExtAuth pairing bindings — init, validate, mac
status: verified
priority: must
revision: 4   # 2026-11-27 (STEP-M14-100 done): needs-reverify → verified — its steps 150 and 100 are done; the get-label leg ticked (c20a285). Rev 3: 2026-11-26 (M14): criteria revision — exact scope match; 409 = state / already paired / storage full (EHEM_ERR_STATE), 406 = storing failed, 400 = reply rejected (EHEM_ERR_ARG); label 1..64 printable; no pairing cap at validate; strict base64 for epk / pid; keymgmt/get returns the EXTAID descr (the rev 2 quirk is gone); the live dedup probe is 409; verified → needs-reverify until STEP-M14-150 is done
source: user decision 2026-07-22 (M8 decomposition); encedo-hem-api-doc auth/ext-init.md, ext-validate.md, ext-mac.md; encedo_firmware api_auth.c:838 (init), :980 (validate), :1174 (mac); hem-api-tester test_5.php; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (status mapping), D8 / D26 (strict base64 of caller-supplied epk / pid), ARCHITECTURE.md §11 M14 phases 2-3; OAS 1.3.1 360-372, 1068-1082, 1108-1110, 1144-1165, 1190-1229, 1243-1251, 1273-1294, 9172-9180 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_auth.c:1196-1365 (ext/init), :1383-1658 (ext/validate; import status :1579-1585), :1660-1813 (ext/mac), Firmware/src/repo.c:1234-1260 (REPO_ImportKey_status) at tag 1.3.1; M14 study auth.json items ext-pairing-access, ext-validate-status-remap, ext-b64-strict-args, ext-paired-key-record, cross.json items ext-validate-409, b64-caller-passthrough-strict; M14 baseline 2026-11-26 (test_ext_pair_live fails on the rev 2 descr pin)
depends_on: ["REQ-AUTH-003", "REQ-KEY-004", "REQ-API-013"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# ExtAuth pairing bindings — init, validate, mac

The SDK SHALL provide bindings for the three ExtAuth pairing endpoints —
`ehem_ext_init`, `ehem_ext_validate`, `ehem_ext_mac` — with typed results,
authenticated with the exact scope `auth:ext:pair`.

- **Access (all three; OAS 1068-1075, 1144-1147, 1243-1247):** a bearer
  with `sub="U"` and the scope `auth:ext:pair` or `system:config`, matched
  EXACTLY (a string, or any element of an array scope); an `M` token or an
  external-app token is refused. The SDK requests `auth:ext:pair` through
  the normal `ensure_token` path; in mobile mode the three calls fail fast
  (REQ-AUTH-010). Check order: 409 (FLS) → 409 (not initialised) → 409
  (busy) → 401 (no token) → 403 (scope / role, audit-logged) → 400 (body).
  No RTC check (OAS 1070-1071). Statuses map per REQ-API-013: 409 →
  `EHEM_ERR_STATE`, 401 → `EHEM_ERR_AUTH_FAILED`, 403 →
  `EHEM_ERR_SCOPE_DENIED`, 400 → `EHEM_ERR_ARG` with `http_status` 400.
- **Caller-supplied base64** (`epk_b64`, `pid_b64`): strict standard
  base64 of exactly 32 bytes — 44 characters ending in one `=`, standard
  alphabet, canonical (re-encoding the 32 decoded bytes gives the same
  string), no whitespace (OAS 360-372, 9172-9180). Anything else is
  `EHEM_ERR_ARG` before any I/O. The device also refuses an `epk` that is
  no valid X25519 key or a low-order point: 400 on init (OAS 1110); on mac
  an unimportable key is 400 (OAS 1275) and a low-order point 500 (OAS
  1294).
- **`ehem_ext_init(ctx, epk_b64, &out)`** → POST `/api/auth/ext/init`
  `{"epk": <base64 32-byte Curve25519 pub>}`; 200 → `{request, eid}`
  (`ehem_ext_init_info`). `request` is an opaque JWT the caller forwards to
  the authenticator: header `{"ecdh":"x25519","typ":"JWT","alg":"HS256"}`,
  HMAC key X25519(EID, `epk`); claims `jti` (a device nonce `ext/validate`
  accepts once within 24 h), `exp` = now + 24 h, `aud` = `epk` as sent,
  `iss` = EID, no `iat` (OAS 1077-1082). `eid` = the device EncedoID
  (base64 Curve25519 pub). No device state changes on this call.
- **`ehem_ext_validate(ctx, pid_b64, reply_jwt, &out)`** → POST
  `/ext/validate` `{"pid", "reply"}`; 200 → `{kid, code}`
  (`ehem_ext_validate_info`). Firmware facts (OAS 1140-1165, 1190-1229):
  - `reply` is HS256 with X25519(authenticator private, EID), carrying
    `jti` (the request's `jti`, single use, consumed from that check on),
    `iss` (the authenticator Curve25519 pub — refused with 400 when it
    fails the wolfSSL X25519 public-key check), `label` (1..64 characters
    0x20..0x7E, becomes the repo key label) and `epk` (strict base64 of
    32 B, the confirmation input).
  - On success the authenticator pubkey is stored as a `CURVE25519` repo
    key with descr `"EXTAID"` + the 32-byte pid. `code` = base64
    `HMAC-SHA256(reply-JWT-string, key=X25519(EID, epk-from-reply))` —
    the caller forwards it so the authenticator can verify acceptance;
    tests verify it locally via the crypto shim.
  - **No pairing cap here:** `ext/request` seals the scope only for the
    first 8 pairings it finds (OAS 1164-1165).
  - **Errors:** 409 → `EHEM_ERR_STATE`, detail "authenticator key already
    paired, key storage full or not ready, or the device is busy / not
    initialised / in a self-test failure state" (OAS 1220-1222); 406 →
    `EHEM_ERR_DEVICE`, detail "storing the authenticator key failed (flash
    write or repository read)" (OAS 1217-1219); 400 → `EHEM_ERR_ARG`
    (`http_status` 400), detail "reply rejected (pid, label, epk claim or
    authenticator key)" plus the note that a low-order `epk` claim is found
    only AFTER the key was stored (OAS 1151-1156) — the pairing then exists
    without an audit record, so the caller checks the EXTAID keys; the SDK
    deletes nothing on its own (the auth study's design question 13); 500 →
    `EHEM_ERR_DEVICE` (the key may already be stored, OAS 1227-1229).
- **`ehem_ext_mac(ctx, epk_b64, &out)`** → POST `/ext/mac` `{"epk"}`;
  200 → `{nonce, mac, eid}` (`ehem_ext_mac_info`): `nonce` = base64
  32-byte device nonce, `mac` = base64 `HMAC-SHA256(nonce_raw,
  key=X25519(EID, epk))`, `eid` as in init. A stateless liveness /
  identity proof: the device neither stores nor validates this nonce —
  replay rejection is the counterparty's job; like any unbound device
  nonce it would pass the `jti` MAC check of the other auth endpoints
  within their windows (OAS 1249-1251).
- **The pairing record** (1.3.1): `keymgmt/get` returns the list-style
  record with its label and the 38-byte descr `"EXTAID"` + pid
  (REQ-KEY-003); `keymgmt` create / import / derive / update refuse an
  `EXTAID` descr with 400, and an update of a pairing record that carries a
  descr gets 409 while the label may change (OAS 1158-1162; REQ-KEY-007).
  Unpairing is NOT a new binding: paired authenticators are ordinary repo
  keys removed via `ehem_key_delete` (REQ-KEY-004).
- **Firmware quirk (live-probed 2026-07-23, rev 2 — fw 1.2.2, history):**
  `/keymgmt/get` OMITS
  `descr` for the ext-paired CURVE25519 key (`descr_len` 0) even though
  BOTH list and search return the full 38-byte `"EXTAID"+pid` blob — and
  get reports the bare type `CURVE25519` where list shows the flag-set
  `ECDH,CURVE25519`. REPO_* source is absent from the fw checkout, so this
  is pinned from device behavior (test_ext_pair_live). Inspecting a
  pairing's pid therefore goes through search/list, never get. The
  `/ext/request` enumeration reads the repo directly and is unaffected.
  *(Gone on 1.3.1: the M14 baseline of 2026-11-26 read
  `descr` "RVhUQUlE…" and type `ECDH,CURVE25519` from get on the virtual
  HEM.)*

**Rationale:** pairing is the precondition for the M8 push-confirm login
flow (REQ-AUTH-007/009). Grouping the three endpoints in one REQ follows
the REQ-SYS-009 logger-family precedent. The base64 helper the firmware
uses for `code`/`nonce`/`mac`/`eid` values (`jwt_Base64encode`) must be
pinned live — standard-vs-url alphabet is not obvious from source alone.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** (1) the scope check is
an exact match (OAS 1068-1070; the 1.2.2 `strstr(scope,X)==scope` prefix
rule is history) and the 409 family gained "busy" (software install, PPA
disk format — OAS 1073-1074); (2) `ext/validate` maps a repository import
failure through `REPO_ImportKey_status` (api_auth.c:1579-1585): an
already-paired key, full or unready storage → 409; a bad key or label →
400; flash write / repository read → 406 — 1.2.2 answered 406 for every
import failure, and the SDK's "slots full (max 8) or already paired" text
described a cap `ext/validate` does not have; (3) the label rule is the
device's own 1..64 printable ASCII (OAS 1193-1194), not REQ-KEY-005's old
32; (4) base64 input is strict everywhere (OAS 360-372), so the lenient
1.x check (43..46 characters, unpadded or non-canonical accepted —
src/proto_ext.c:46-54) let values through that the device answers with
400; (5) the 1.3.1 rc split (409 → `EHEM_ERR_STATE`, 400 →
`EHEM_ERR_ARG`) is user decision D2 (REQ-API-013); (6) `keymgmt/get`
returns `descr` for the pairing record, so the rev 2 quirk is history.

**Acceptance criteria:**
- [x] Unit (fake transport, tests/unit/test_ext.c, 2026-07-23):
      request/response shapes for all three bindings and the scope
      `auth:ext:pair` requested (bearer on the wire) — the part of the rev 2
      unit criterion whose behaviour is unchanged.
- [x] Unit (tests/unit/test_ext.c): `ext/validate` 409 →
      `EHEM_ERR_STATE` with the already-paired / storage detail; 406 →
      `EHEM_ERR_DEVICE` with the storing-failed detail; 400 →
      `EHEM_ERR_ARG` with `http_status` 400 and the reply-rejected detail
      (naming the after-store `epk` case); 409 on init and mac →
      `EHEM_ERR_STATE`; 401 → `EHEM_ERR_AUTH_FAILED`; 403 →
      `EHEM_ERR_SCOPE_DENIED`. — 2026-11-27 (STEP-M14-150): test_ext
      `test_validate_406_and_args` — 409 → STATE / 409, 406 → DEVICE / 406,
      400 → ARG / 400, 500 → DEVICE / 500, each with its whole detail
      asserted (`/api/auth/ext/validate: HTTP 409 (authenticator key already
      paired, key storage full or not ready, or the device is busy / not
      initialised / in a self-test failure state)`, `... HTTP 406 (storing
      the authenticator key failed (flash write or repository read))`,
      `... HTTP 400 (reply rejected (pid, label, epk claim or authenticator
      key); a bad epk claim is detected after the key was stored - check the
      EXTAID keys)`, `... HTTP 500 (... the authenticator key may already be
      stored ...)`), one request each, no retry; 401 → one re-login + resend
      of the same body → AUTH_FAILED / 401 with the whole detail
      `/api/auth/ext/validate: HTTP 401 (reply rejected - its JWT
      (signature, alg, exp, nbf) or its jti (unknown, spent, older than
      24 h; start again with ehem_ext_init); refused again after one
      re-login and resend)` (4 requests); a 401 on that re-login keeps the
      login's `/api/auth/token: HTTP 401…` detail and does not resend; a
      login-challenge 409 met on the way keeps the login's detail (not the
      validate text — src/proto_ext.c `device_answered`);
      `test_init_missing_field_and_403` 409 → STATE
      (`/api/auth/ext/init: HTTP 409 (device state ...`), 403 →
      SCOPE_DENIED naming `auth:ext:pair`; `test_mac_happy_and_missing` 409
      → STATE, the device's epk 400 → ARG / 400 and 500 → DEVICE;
      `test_pairing_403_scope_denied` (validate / mac 403). Mutation (a copy
      of the tree with the 1.x proto_ext.c, and with the remap keyed on the
      status alone): the validate rows and the login-409 leg fail
      (scratchpad step-m14-150/mut); without the validate 401 branch the
      401 detail fails, with the 401 branch keyed on the status alone the
      re-login-401 leg fails (step-m14-150/fix2/mut, test_ext 16/17 each).
- [x] Unit: `epk_b64` / `pid_b64` of 43 characters (unpadded), 45 and 46
      characters, with a URL-safe character, with a non-canonical last
      character (`…B=` where the canonical form ends `…A=`), or with
      embedded whitespace → `EHEM_ERR_ARG` with zero transport calls; a
      canonical 44-character value is sent unchanged. — 2026-11-27
      (STEP-M14-150): test_ext `test_strict_b64_epk_pid` — 12 refused values
      (43 unpadded, 45, 46, URL-safe `_` and `-`, `…B=` of the zero key whose
      canonical form ends `…A=`, `…9=`, a space inside, a trailing LF, a
      leading space, a 31-byte `…Hg==`, `""`) through each of `ehem_ext_init`
      / `_validate` (pid) / `_mac` / `_request` (epk) → ARG, http 0, the
      whole detail `<call>: epk|pid must be strict standard base64 of exactly
      32 bytes (44 characters ending in one '=', canonical, no whitespace)`,
      0 requests (no login either); the canonical zero key (through init)
      and a `/`-carrying value (through validate as pid, mac and request as
      epk) are sent byte for byte — the whole body asserted on each of the
      four (`{"epk":…}`, `{"pid":…,"reply":"h.p.sig"}`, `{"epk":…}`,
      `{"epk":…,"scope":"keymgmt:list"}`). Checker:
      `is_b64_of_32` (src/proto_ext.c) = 44 chars, one `=`, the STEP-M14-080
      `ehem_b64_std_is_canonical`. Mutation (the 1.x lenient check): the
      test fails at its first value.
- [x] Live (virtual HEM, test_ext_pair_live): full simulated pairing —
      init → locally built reply → validate returns `kid` + `code`, `code`
      verified locally via the shim recipe; the request JWT's signature
      verifies with X25519(our ephemeral, eid); the EXTAID key inspected
      via `ehem_key_get` — pubkey == our identity key, label
      `EHEMTEST-extsim`, descr = `"EXTAID"` + pid (38 bytes) — and deleted
      in cleanup. — 2026-11-27 (STEP-M14-150, `v1.3.1-sim`, under the
      hem.lock, alone and in the suite; not ticked: the label part):
      test_ext_pair_live `test_pair_validate_mac_cycle` 1/1 — the request
      JWT verifies with X25519(ephemeral, eid), aud = our epk, iss = eid;
      validate → kid + `code` equal to the local HMAC (std base64);
      `ehem_key_get` → pubkey == our identity key and descr_len 38,
      `EXTAID` ‖ pid; the label `EHEMTEST-extsim` is asserted on the same
      record through `ehem_key_search` (descr prefix `EXTAID`), because
      `ehem_key_details` has no label member before STEP-M14-100 (D16) —
      the box waits for that member; tracked kid deleted in the
      teardown (no EXTAID record after the run).
      — 2026-11-27 (STEP-M14-100, `v1.3.1-sim`, under the hem.lock, alone
      10:21Z and in the full run): the label part — with
      `ehem_key_details.label` (REQ-KEY-003 rev 2), test_ext_pair_live
      asserts `ehem_key_get` of the pairing record returns the label
      `EHEMTEST-extsim` (and type `ECDH,CURVE25519`, descr_len 38, printed);
      `test_pair_validate_mac_cycle` 1/1; no `EXTAID` record after the runs
      (read-only list check). The search check of the same label stays.
- [x] Live (same run): `ehem_ext_mac` round-trip — `mac` verified
      locally against `HMAC-SHA256(nonce, ECDH(our_ephemeral_priv,
      eid))`; base64 variant of `code`/`nonce`/`mac`/`eid` = STANDARD
      with padding (byte-equal to the shim's std-b64 output). (re-prove on
      fw 1.3.1, virtual HEM) — 2026-11-27 (STEP-M14-150, `v1.3.1-sim`):
      test_ext_pair_live — `mac` and `code` string-equal to the shim's
      std-b64 HMAC; `eid` and `nonce` string-equal to the std-b64
      re-encoding of their decoded 32 bytes (new asserts); mac `eid` ==
      init `eid`.
- [x] Live probe (virtual HEM, same test): re-pairing an identical `iss`
      pubkey under a FRESH pid → HTTP 409 → `EHEM_ERR_STATE` with the
      already-paired detail; no second key is created. — 2026-11-27
      (STEP-M14-150, `v1.3.1-sim`): `ehem_ext_validate` → EHEM_ERR_STATE,
      HTTP 409, `/api/auth/ext/validate: HTTP 409 (authenticator key already
      paired, ...)`; the EXTAID search returns the same records as before the
      probe and none with the fresh pid (docs/FW-1.3.1-DIFFERENCES.md row).
- [x] Docs (rev 3): the include/ehem/auth.h comments of the pairing trio
      state the exact scope match, the 409 / 406 / 400 split above, strict
      base64 for `epk_b64` / `pid_b64`, and no pairing cap at validate
      (only the first 8 pairings are offered at login); no "8 slots" or
      "406 = duplicate" text remains (grep-checked). — 2026-11-27
      (STEP-M14-150): the ExtAuth pairing block (exact match, no cap at
      validate / first 8 at login, re-pair 409 → STATE, the strict 32-byte
      base64 rule, the 409 preconditions) and the init / validate (401 /
      409 / 406 / 400 / 500 each with its causes — the 401 after the SDK's
      one re-login and resend — the after-store epk case, the SDK deletes
      nothing) / mac comments; grep of auth.h and
      src/proto_ext.c: 0 hits for `8 slots`, `slots`, `406 = dup`,
      `duplicate public`; the proto_ext.c header no longer says PREFIX.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Unit (fake transport, tests/unit/test_ext.c, 2026-07-23):
      request/response shapes for all three bindings; scope
      `auth:ext:pair` requested (bearer on the wire); 401/403/406/409
      mapping; epk/pid argument validation (`EHEM_ERR_ARG` before any
      network I/O for non-32-byte input).
- [x] Live (test_ext_pair_live, 2026-07-23, 2/2 stable): full simulated
      pairing — init → locally-built reply → validate returns `kid` +
      `code`, `code` verified locally via the shim recipe; the request
      JWT's signature verifies with `ECDH(our_ephemeral, eid)`; EXTAID
      key inspected via get (pubkey == our identity key) + SEARCH
      (label + `"EXTAID"+pid` descriptor — get omits descr, see the
      quirk above) and deleted in cleanup.
- [x] Live probe (2026-07-23): re-pairing an identical `iss` pubkey
      under a FRESH pid → HTTP 406 with an EMPTY payload (repo dedup) —
      indistinguishable on the wire from slot exhaustion, as predicted;
      the SDK detail names both causes. Slot-exhaustion (8 pairings) not
      separately provoked — same wire shape, nothing more to learn.
