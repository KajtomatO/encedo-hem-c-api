---
id: STEP-M14-150
title: "ExtAuth pairing, request and token on 1.3.1 — strict base64 epk/pid, validate 409 / 406 / 400 explained, re-pair dedup = STATE, ext/request scope grammar and ctx/note limits, ctx binding and token lifetime proven with ext_sim"
milestone: M14
implements: ["REQ-AUTH-006", "REQ-AUTH-007", "REQ-TEST-006"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130"]
evidence:
  commits: ["d1c93d9", "a55d889"]   # start; the implementation (ext pairing / request / token on 1.3.1; cherry-picked from m14/150); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), tests/unit/test_ext.c 17/17 (`verifies: REQ-AUTH-006, REQ-AUTH-007`): new test_strict_b64_epk_pid — 12 refused values (43-char unpadded, 45, 46, URL-safe `_` / `-`, the zero key's `...B=` whose canonical form ends `...A=`, `...9=`, a space inside, a trailing LF, a leading space, the 31-byte `...Hg==`, the empty string) through each of ehem_ext_init / _validate (pid) / _mac / _request (epk) → ARG, http 0, the whole detail `<call>: epk|pid must be strict standard base64 of exactly 32 bytes (44 characters ending in one '=', canonical, no whitespace)`, 0 requests (no login either); the canonical zero key (through init) and a `/`-carrying value (through validate as pid, mac and request as epk) sent byte for byte, the whole body asserted on each of the four (`{\"epk\":…}`, `{\"pid\":…,\"reply\":\"h.p.sig\"}`, `{\"epk\":…}`, `{\"epk\":…,\"scope\":\"keymgmt:list\"}`); test_validate_406_and_args — 409 → STATE, 406 → DEVICE, 400 → ARG / 400, 500 → DEVICE with their whole details (already paired / storage / device state; storing failed; reply rejected + the after-store epk note; the key may be stored), one request each; 401 → one re-login + resend of the same body → AUTH_FAILED / 401 with the whole detail `/api/auth/ext/validate: HTTP 401 (reply rejected - its JWT (signature, alg, exp, nbf) or its jti (unknown, spent, older than 24 h; start again with ehem_ext_init); refused again after one re-login and resend)` (4 requests); a 401 on that re-login keeps the login's `/api/auth/token: HTTP 401…` detail and does not resend; a login-challenge 409 on a fresh context keeps the login's detail; test_init_missing_field_and_403 adds init 409 → STATE; test_mac_happy_and_missing adds the device's epk 400 → ARG / 400 and 500 → DEVICE; test_request_arg_bounds — ctx 0 / 65 and note 0 / 129 bytes → ARG with the byte count in the detail, a 65-byte multi-byte UTF-8 ctx refused, the eleven scope lists REQ-AUTH-013 refuses (test_auth test_scope_list_grammar's: nine values, a duplicate, two storage values twice, a leading / trailing / double space, a tab, the invalid members storage:disk2 / KEYMGMT:GEN, \" \") → ARG, http 0, `ext/request: invalid scope…`, 0 requests, a 64-byte ctx + 128-byte note and a 64-byte ctx of 32 x U+00E9 sent byte for byte; test_token_happy_and_failures — the 401 detail naming the ctx mismatch (nonce not consumed), the 406 detail naming the scope rules, 500 → DEVICE `/api/auth/ext/token: HTTP 500 (the device could not issue the token)`, whole details asserted."
    - "2026-11-27, unit, tests/unit/test_confirm.c 9/9 (`verifies: REQ-AUTH-007, REQ-AUTH-009`): new test_begin_ctx_note_bounds_no_leg — ctx 0 / 65 and note 0 / 129 bytes through ehem_ext_confirm_begin → ARG, http 0, the whole detail `confirm: ctx|note must be 1..64|1..128 bytes (<n> given; the device answers 400 otherwise)`, no handle, 0 requests (no broker session, no device request), no push notice; a 64-byte ctx with a 128-byte note fires the three legs and reaches the device body byte for byte."
    - "2026-11-27, unit, tests/unit/test_ext_sim.c 10/10 (`verifies: REQ-TEST-006`): new test_live_authreq_fixture_131 on the EXT_FX131_* capture (virtual HEM, fwv `Encedo nGINE FW v1.3.1-sim`, 2026-11-27, scope array [keymgmt:list, system:config], ctx, note): the identity keypair consistent, the HS256 signature verifies with ECDH(request ephemeral, EID) and fails with a flipped key, ctx / note / iss = EID, exp - iat = 3600, exactly one scope entry keyed by our pid, decrypting to `keymgmt:list system:config`, and ehem_sim_scheme_a_encrypt of that set under the same K reproduces the device's value byte for byte; the 1.2.2 test_live_authreq_fixture still green."
    - "2026-11-27, mutation on a copy of the tree (scratchpad step-m14-150/mut): with the 1.x src/proto_ext.c, test_ext fails test_strict_b64_epk_pid, test_validate_406_and_args, test_request_arg_bounds and test_token_happy_and_failures (13 others green); with only the lenient 43..46-char check restored, test_strict_b64_epk_pid fails at its first value; with the validate / token remap keyed on the status alone (no path check), test_validate_406_and_args fails at the login-409 leg. Review-fix round (scratchpad step-m14-150/fix2/mut, mutate.py + run_mut.sh, on the final sources): with the 1.x proto_ext.c test_ext 13/17 (the same four fail) and test_confirm 8/9 (test_begin_ctx_note_bounds_no_leg); without the validate 401 branch test_ext 16/17 (the 401 detail); with that branch keyed on the status alone 16/17 (the re-login-401 leg); without the confirm-side ctx / note check test_confirm 8/9; with an extra validate body field 16/17 (test_strict_b64_epk_pid, the whole validate body); with ehem_scope_check running the list validator ehem_scope_list_is_valid (what STEP-M14-160 enables) test_ext 17/17 once the two-value value case is taken out — the eleven invalid lists stay refused — and 16/17 with it in (that case alone flips; test_confirm's test_begin_invalid_scope_no_leg flips too, STEP-M14-160's to move)."
    - "2026-11-27, verification matrix on the final tree after the review fixes (scratchpad step-m14-150/fix2/: ci.log, ci_openssl.log, asan.log, matrix.rc): `./dev ci` gcc 40/40, clang 40/40; `./dev ci --openssl` gcc 40/40, clang 40/40; `./dev test asan` 40/40; export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed on every leg; 0 compiler warnings in any log (the first run of this round failed the clang legs on -Wstring-concatenation in the nine-value list of test_request_arg_bounds — now a named array). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean for src/proto_ext.c, tests/unit/test_ext.c (re-run after its last edit), tests/unit/test_confirm.c and include/ehem/auth.h on its own (fix2/mingw.log; cmocka.h from step010/mingw-inc); earlier in the step (final/mingw.log) also src/ejwt.c (unchanged — the checker landed with STEP-M14-080), test_ext_sim.c, tests/support/ext_sim.c, tests/integration/test_ext_pair_live.c, test_ext_login_live.c, test_notify_session_live.c and tests/support/fixtures/ext_authreq_fixture.h, none changed since."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock, single binaries via scratchpad step-m14-150/bin/run_virtual.sh — VIRTUAL_* mapped to EHEM_TEST_*, pace 150 ms; logs in step-m14-150/live/): test_ext_pair_live 1/1 (request JWT verified, code = local HMAC, keymgmt/get descr 38 B EXTAID + pid, label via search, re-pair of the same key under a fresh pid → EHEM_ERR_STATE / 409 with the already-paired detail and the EXTAID records unchanged, mac verified, eid / nonce / code / mac std base64 with padding); test_ext_login_live 1/1 (config GET 200 with hostname + eid, no devid; sub / scope / exp / ctx of the bearer; tampered → 401; ctx other → 401, no ctx → 401, the right authreply → 200, replay → 401; exp iat + 2 days → bearer exp - iat 43200; on a ctx-less request an added ctx → 401, then no exp → 300; sealed `bogus` → AUTH_FAILED / 406; keymgmt:use rewrite 900 s, plain 3600 s); ext/token timings 805-831 ms for the first three 401s and the 200, 1809-1827 ms after the fourth failure (the escalation); test_notify_session_live 1/1. Baseline of the start commit (a git-archive copy, step-m14-150/base): `EHEM_TEST_REPEAT=1 ./dev test it --virtual` 12 pass / 9 fail (320 s), ext_pair failing at :157, ext_login at :270. After: the same command 14 pass / 7 fail (310 s) — both ExtAuth tests pass, the 7 others fail at exactly the baseline lines (keymgmt_get :116, update_import :151/164/193/268, wrap :129/153/246, logger :52, sign :187, ecdh :124/161/195, cipher :105/189/281). No disruptive run (none asked for). Re-run after the review fixes (the validate 401 detail, the confirm-side ctx / note check; binaries of the final src/proto_ext.c, same script and lock, logs in step-m14-150/fix2/live/): test_ext_pair_live 1/1, test_ext_login_live 1/1 (ext/token 807-891 ms for the first four 401s and the first 200, 1806-1835 ms after the fourth failure; bearer exp - iat 43200 s and 300 s; sealed `bogus` → 406), test_notify_session_live 1/1; ext_capture131 probe afterwards — 0 EXTAID records; then `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the lock on the final tree: 14 pass / 7 fail (324 s), the same seven failing at exactly the baseline lines (fix2/live/suite.log), the three ExtAuth tests green; ext_capture131 probe after the suite — 0 EXTAID records."
    - "2026-11-27, captures and probes (scratch tools in step-m14-150/capture/, under the hem.lock): ext_capture131 probe — 0 EXTAID records before any run (no real-phone pairing on the module); ext_capture131 capture — pair EHEMTEST-extsim-fixture, raw ext/request with the scope array + ctx + note, offline verify / decrypt, unpair (EHEM_OK), 0 EXTAID records after; broker_epk_probe — 5 session GETs and 3 session POSTs with the module's eid → every epk 44 chars, padded, canonical (the confirm engine's epk meets the strict check); zero_pairing_probe — on a never-logged-in context ext/request → 200 with the scope claim `{}`, ext/token with a junk reply → 401; ext_capture131 probe after the suite — 0 EXTAID records."
  notes: "Code (src/proto_ext.c): is_b64_of_32 is strict — 44 chars, s[43] '=', s[42] not '=', ehem_b64_std_is_canonical (STEP-M14-080's checker, reused) — with one ARG detail tail B64_32_RULE in init / validate (pid) / mac / request (epk), `implements:` REQ-AUTH-006 at init / validate / mac, REQ-AUTH-007 at request. ehem_ext_validate explains 401 → AUTH_FAILED / 401 naming the reply JWT / jti (after the shared path's one drop-cache + re-login + resend of the same body, REQ-AUTH-003 — the detail says so), 409 → STATE, 406 → DEVICE, 400 → ARG / 400 (the after-store epk case; the SDK deletes nothing, auth study question 13), 500 → DEVICE (the key may be stored); the rc is always the device table's. A new helper device_answered(ctx, path, status) applies a remap only when the last error is the device's own answer to that path (`<path>: HTTP <n>`), so a login 409 or a recovery check-in met on the way keeps its own detail — the 1.x code keyed on http_status alone. ehem_ext_request: the STEP-M14-130 one-value validator stays (tag REQ-AUTH-007 added), ctx 1..64 / note 1..128 BYTES with the byte count in the detail (the helper ctx_note_check, which ehem_ext_confirm_begin also runs right after its scope check — an out-of-range ctx / note opens no broker session, sends no device request and no push), the silently-drops comments gone. ehem_ext_token: the 401 detail names the ctx mismatch (nonce not consumed), the 406 detail the scope rules (the 401 / 406 → AUTH_FAILED remap stays, lead decision L2), 500 → DEVICE with its own detail; the no-token PROTOCOL branch stays as a guard. File header: exact scope match (the PREFIX text is gone). Header (include/ehem/auth.h): the pairing block (exact match, no cap at validate / the first 8 at login, re-pair 409 → STATE, strict base64, the 409 preconditions), init / validate / mac outcomes, ehem_ext_request (bytes, the device 400, the ctx binding, 3600 / 900 s as the AUTHREQ lifetime not enforced at ext/token), ehem_ext_token (exp capped at 12 h, 5 min when absent, <= 0 → 401, one token per authreq, the 401 / 406 / 500 causes, the padding), confirm_begin (ctx bound; an out-of-range ctx / note refused before any leg, like an invalid scope; 15 min = the authreq's). Left for STEP-M14-160 (its header item): the ehem_login_mobile `15-minute bearer` / `broader scopes` lines (auth.h :88-93) and the set form of the scope parameters. ext_sim: no functional change; ext_sim.h / ext_sim.c / test_ext_sim.c cite the 1.3.1 lines (api_auth.c:2134-2183 sealing, 2157, 2166, 2476-2546 opening, 2477, 2514, 2524-2534, 2538-2546) and say the dedup is 409 and the ctx binding needs only the echo. Fixture: the 1.2.2 block kept (its host name dropped from the comment), EXT_FX131_* added with the capture date, fwv, method and the observed header / claim order. Live tests: test_ext_pair_live re-pinned (get descr 38 B; dedup 409 / STATE, no second key via the EXTAID search; eid / nonce std-b64 asserts; a kid from an unexpected 200 is tracked); test_ext_login_live: devid → hostname + eid, the ctx / replay / lifetime / sealed-scope legs on fresh authreqs (each authreq yields one token), ext/token timing printed. test_notify_session_live unchanged. The label of the pairing record is read through search — ehem_key_details has no label before STEP-M14-100, so REQ-AUTH-006's get-label criterion stays open. Docs: API-GUIDE binding-remap rows for ehem_ext_token and ehem_ext_validate, the five ExtAuth module-index rows, five Migrating-from-1.x rows (strict epk / pid; validate outcomes incl. re-pair → STATE; ctx_str / note in bytes; the ctx binding; bearer lifetime + sealed-scope 406 + 500); the STEP-M14-130 row for the ext_request scope grammar already existed. No new public symbol (exports_baseline_2.0.txt untouched). Difference log: six rows (validate re-pair 409 + get descr; the ctx binding; the sealed-scope 406 and the lifetime; the ext/token padding incl. the 1500 ms escalation; the scope-array ext/request and the authreq header key order {alg, typ, ecdh}; the broker for the virtual module's eid) and a run section; every row matches the OAS. KNOWN-ISSUES M8 items 2 and 4 are left for STEP-M14-270's sweep. REQ criteria ticked: REQ-AUTH-006 5 of 6 open (unit status split, strict base64, mac / std-b64, the 409 dedup probe, docs; open: the live get-label part); REQ-AUTH-007 8 of 11 (arg pre-validation — its list half by the eleven REQ-AUTH-013 invalid lists through ehem_ext_request, which stay invalid under STEP-M14-160's list grammar, not by the valid two-value list refused today only by the one-value rule; the 401 / 406 / 500 unit rows, the live round trip, ctx binding, lifetime, sealed scope, rewrite, probes; open for STEP-M14-160: the two-value JSON array shape, the two-value live leg, the set form in the docs); REQ-TEST-006 3 of 3 open (the 1.3.1 capture, the live cycle, no residue). Not done here (the lead's): REQ status changes and the TRACE.md regeneration."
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
- [x] Strict epk / pid validation in the four calls; the validate details;
      the ext_request scope and byte limits; the ext_token details;
      `implements:` tags (REQ-AUTH-006, REQ-AUTH-007). — 2026-11-27:
      `is_b64_of_32` strict (44 chars, one `=`, canonical via
      `ehem_b64_std_is_canonical`); validate 401 / 409 / 406 / 400 / 500
      details through `device_answered`; ext_request one-value scope
      (STEP-M14-130) + ctx / note in bytes (`ctx_note_check`, also run by
      `ehem_ext_confirm_begin` before its broker leg); ext_token 401 / 406 /
      500 details; tags
      REQ-AUTH-006 at init / validate / mac, REQ-AUTH-007 at request /
      token.
- [x] ext_sim cites refreshed; `ext_authreq_fixture.h` recaptured from the
      virtual HEM and `test_ext_sim` green on it. — 2026-11-27: 1.3.1 cites
      in ext_sim.h / .c and test_ext_sim.c; `EXT_FX131_*` captured from
      `v1.3.1-sim` (array scope, ctx, note; the 1.2.2 block kept);
      test_ext_sim 10/10 incl. `test_live_authreq_fixture_131`.
- [x] Unit cases listed above green (`verifies: REQ-AUTH-006`,
      `REQ-AUTH-007`, and REQ-TEST-006 on the sim tests). — 2026-11-27:
      test_ext 17/17 (new `test_strict_b64_epk_pid`; the validate, request
      and token cases extended — incl. the validate 401 detail and the
      eleven REQ-AUTH-013 invalid lists), test_confirm 9/9 (new
      `test_begin_ctx_note_bounds_no_leg`), test_ext_sim 10/10; every new
      behaviour test fails on the mutated tree (evidence.tests).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_ext.c`
      (and `src/ejwt.c` if the checker lands here). — 2026-11-27, on the
      final tree after the review fixes (scratchpad step-m14-150/fix2/):
      40/40 on all five legs, the seven gates Passed, 0 warnings; MinGW
      clean for src/proto_ext.c, src/ejwt.c (the checker came with
      STEP-M14-080), the changed tests (test_ext.c and test_confirm.c
      re-run after their last edits), auth.h and the fixture header.
- [x] `./dev test it --virtual`: `test_ext_pair_live`,
      `test_ext_login_live` (incl. the ctx, lifetime and sealed-scope legs)
      and `test_notify_session_live` green; no EHEMTEST pairing left behind;
      no integration test green before this step fails after it. —
      2026-11-27 (`v1.3.1-sim`, hem.lock): the three alone 1/1 each; the
      suite 14 pass / 7 fail against the start commit's 12 / 9 — the seven
      fail at the baseline lines; 0 EXTAID records after the suite. Re-run
      on the final tree after the review fixes (fix2/live/): the three 1/1
      each, the suite again 14 / 7 at the same lines, 0 EXTAID records.
- [x] auth.h docs, the API-GUIDE rows and the "Migrating from 1.x" rows
      written. — 2026-11-27: auth.h pairing block, init / validate / mac,
      ext_request, ext_token, confirm_begin; API-GUIDE remap rows, module
      index rows, five migration rows (the ext_request scope grammar row
      was STEP-M14-130's).
- [x] REQ-AUTH-006 / AUTH-007 / TEST-006 criteria this step meets ticked
      with evidence; difference-log rows added; TRACE regenerated. — Not
      ticked: the criteria are ticked (REQ-AUTH-006 5 of the 6 open —
      the get-label part of the live criterion waits for STEP-M14-100's
      `ehem_key_details.label`; REQ-AUTH-007 8 of 11 — the array shape,
      the two-value live leg and the set form in the docs are
      STEP-M14-160's; REQ-TEST-006 all 3 open) and six difference-log rows
      plus a run section are added; the TRACE regeneration is the lead's
      (this run was told not to regenerate it).
