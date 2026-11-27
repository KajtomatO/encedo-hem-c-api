---
id: STEP-M14-150
title: "ExtAuth pairing, request and token on 1.3.1 — strict base64 epk/pid, validate 409 / 406 / 400 explained, re-pair dedup = STATE, ext/request scope grammar and ctx/note limits, ctx binding and token lifetime proven with ext_sim"
milestone: M14
implements: ["REQ-AUTH-006", "REQ-AUTH-007", "REQ-TEST-006"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the ExtAuth bindings follow firmware 1.3.1: caller-supplied
`epk` / `pid` are validated as strict base64 of 32 bytes before any I/O
(D8, D26); `ehem_ext_validate` explains 409 / 406 / 400 by their 1.3.1
causes and a re-pair is `EHEM_ERR_STATE`; `ehem_ext_request` applies the
scope grammar of STEP-M14-130 and the ctx / note byte limits; and the
authreply ctx binding, the sealed-scope rule and the token lifetime are
documented and proven live with the simulated authenticator. On the virtual
HEM `test_ext_pair_live` and `test_ext_login_live` pass (baseline: both
fail — the get descr pin, the 406 dedup pin, the `devid` body check).

**Notes:**

*Device facts* — `epk` / `pid`: strict base64 of 32 B, importable X25519,
not low-order → else 400 (OAS 1110, 1192, 1275, 1374; strict base64 rules
OAS 362-372, 9172-9180). ext/validate: 409 = FLS / not initialised / busy,
this app key already paired, repository not ready or no space (OAS
1220-1222); 406 = storing the app key failed (OAS 1217-1219); 400 = bad
key, label (1..64 printable), pid, an epk claim — a low-order epk claim is
found after the key was stored (OAS 1190-1229); no pairing cap at validate —
ext/request seals for the first 8 pairings found (OAS 1164-1165,
1337-1344). ext/request: `scope` follows the auth/token rules (OAS
1376-1379); ctx 1..64 BYTES, note 1..128 BYTES, out of range → 400 (OAS
1318-1326; was silently dropped). ext/token: the ctx is bound into the
authreq jti MAC — a different, missing, added or invalid ctx → 401 without
consuming the jti (OAS 413-414, 1318-1323, 1432-1438); the sealed plaintext
must pass the scope rules, else 406; exp = the authreply exp capped at now +
12 h, absent / not a number / -1 → now + 5 min, any other value ≤ 0 → 401
(OAS 1446-1458); replies padded to ≥ 500 ms (OAS 1440-1444). Scopes match
exactly (OAS 244-252).

*Code* — `src/proto_ext.c`: `is_b64_of_32` (:46-54, today 43..46 chars,
unpadded and non-canonical accepted) → exactly 44 chars, one trailing `=`,
canonical (via `ehem_b64_std_is_canonical` — added by STEP-M14-080 or here,
whichever lands first) → ARG with zero requests in `ehem_ext_init` (:113),
`_validate` (:186), `_mac` (:279), `_request` (:387). `ehem_ext_validate`
(:212-220), with REQ-AUTH-006's details: 409 → STATE "authenticator key
already paired, key storage full or not ready, or the device is busy / not
initialised / in a self-test failure state"; 406 → DEVICE "storing the
authenticator key failed (flash write or repository read)"; 400 → ARG
"reply rejected (pid, label, epk claim or authenticator key)" plus "a bad
epk claim is detected after the key was stored - check the EXTAID keys"
(explain only, no automatic delete); 500 → DEVICE (the key may already be
stored). `ehem_ext_request` (:371-443): the STEP-M14-130 value
validator (one value here; sets in STEP-M14-160); ctx / note limits in bytes
(the "firmware silently drops" comments :399-406 go). `ehem_ext_token`
(:455-516): the 401 detail adds "or the reply's ctx differs from the
request's (the reply nonce is not consumed then)", the 406 detail adds "or
the approved scope breaks the scope rules"; the no-token PROTOCOL branch
(:505-509) stays as a guard (a token build failure is now 500 → DEVICE).
`implements:` tags: REQ-AUTH-006 at init / validate / mac, REQ-AUTH-007 at
request / token.

*Header* — `include/ehem/auth.h` :240-382: exact scopes (the "prefix" text
in `src/proto_ext.c:8-12` too), busy in the 409 text, strict base64, no
8-slot cap at pairing (:247-250, :288-290), ctx / note in bytes and "the
device refuses" (:342-347), the 15-minute wording = the authreq lifetime,
not the bearer's (:348-353), the token exp rule (:365-377).

*ext_sim (REQ-TEST-006)* — `tests/support/ext_sim.c` / `.h` need no
functional change (the binding sits inside the device's jti MAC; the sim
echoes ctx); refresh the firmware line cites (ext_sim.h:20-26 → 1.3.1
`api_auth.c:2134-2183, 2476-2546`); recapture
`tests/support/fixtures/ext_authreq_fixture.h` from the virtual HEM — an
authreq with a `ctx`, a `note` and a two-value scope (sent as a JSON array
through the internal raw request path, since the SDK's array body lands in
STEP-M14-160), the header recording the capture date and fwv;
`tests/unit/test_ext_sim.c` verifies and decrypts it offline (plaintext =
the space-joined set) and keeps passing on the 1.2.2 fixture.
`supports:` / `verifies: REQ-TEST-006` tags kept.

*Unit tests* — `tests/unit/test_ext.c` (`verifies: REQ-AUTH-006,
REQ-AUTH-007`): strict base64 — a 43-char unpadded, a 45- / 46-char, a
URL-safe, a non-canonical (`…B=`) and a whitespace-carrying epk / pid → ARG
with zero requests, in each of the four calls, and a canonical 44-char value
sent unchanged; `test_validate_406_and_args` → 409 STATE (dedup), 406 DEVICE
(flash), 400 ARG, 500 DEVICE with their details; 409 on init and mac →
STATE; `test_request_arg_bounds` → ctx 0 / 65 and note 0 / 129 bytes
refused, 64 / 128 sent, a 64-byte multi-byte UTF-8 ctx (fewer than 64
characters) accepted; `test_token_happy_and_failures` (:486-494) → the 401
/ 406 details, 500 → DEVICE.

*Live tests (virtual HEM, ext_sim, EHEMTEST pairings)* —
`tests/integration/test_ext_pair_live.c` `test_pair_validate_mac_cycle`:
the get pin (:152-157, `descr_len == 0`, the fw-1.2.2 quirk) →
`descr_len == 38` (`EXTAID` ‖ pid); the dedup probe (:183-198, DEVICE /
406) → STATE / 409 and no key created; the STEP-M14-110 pairing-record leg
stays. `tests/integration/test_ext_login_live.c` `test_full_login_roundtrip`:
:270 `strstr(body, "devid")` → `"eid"` (devid removed, OAS 437); new
negative legs before the good redeem — an authreply with ctx `other` →
AUTH_FAILED / 401, without ctx → 401, then the correct authreply → 200 (the
jti was not consumed); an authreply exp of now + 2 days → bearer exp ≤
now + 43200; no exp → bearer exp ≈ now + 300; the sim seals an invalid scope
(`bogus`) → AUTH_FAILED / 406. `test_notify_session_live.c` unchanged
(`keymgmt:list` is a valid scope). The pairings use the fixed EHEMTEST
labels and are deleted pass or fail (REQ-TEST-003).

*Docs* — API-GUIDE auth rows (ExtAuth); "Migrating from 1.x": strict epk /
pid (non-canonical → ARG), re-pair → STATE (was DEVICE), the ext_request
scope grammar (was ≤ 1023 bytes of free text), ctx / note out of range →
ARG. KNOWN-ISSUES M8 items 2 (dead delay) and 4 (get omits descr) are closed
by STEP-M14-270's sweep.

*Difference log* — ext/validate 409 on re-pair, the ctx-binding 401, the
sealed-scope 406, the ext/token padding, whether api.encedo.com accepts
broker sessions for the virtual module's eid (`test_notify_session_live`).

*Size:* M.

**Definition of done**
- [ ] Strict epk / pid validation in the four calls; the validate details;
      the ext_request scope and byte limits; the ext_token details;
      `implements:` tags (REQ-AUTH-006, REQ-AUTH-007).
- [ ] ext_sim cites refreshed; `ext_authreq_fixture.h` recaptured from the
      virtual HEM and `test_ext_sim` green on it.
- [ ] Unit cases listed above green (`verifies: REQ-AUTH-006`,
      `REQ-AUTH-007`, and REQ-TEST-006 on the sim tests).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_ext.c`
      (and `src/ejwt.c` if the checker lands here).
- [ ] `./dev test it --virtual`: `test_ext_pair_live`,
      `test_ext_login_live` (incl. the ctx, lifetime and sealed-scope legs)
      and `test_notify_session_live` green; no EHEMTEST pairing left behind;
      no integration test green before this step fails after it.
- [ ] auth.h docs, the API-GUIDE rows and the "Migrating from 1.x" rows
      written.
- [ ] REQ-AUTH-006 / AUTH-007 / TEST-006 criteria this step meets ticked
      with evidence; difference-log rows added; TRACE regenerated.
