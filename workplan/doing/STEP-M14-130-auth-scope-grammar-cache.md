---
id: STEP-M14-130
title: "Scope grammar checked client-side, token payload decode sized from the segment + 300 s fallback for seeded bearers, an uptime-clock challenge is no drift evidence, the authreq iat peek for any size"
milestone: M14
implements: ["REQ-AUTH-013", "REQ-AUTH-002", "REQ-AUTH-004", "REQ-AUTH-009"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** every requested scope is checked against the firmware-1.3.1
grammar before any I/O (`EHEM_ERR_ARG`; D8, REQ-AUTH-013); the token cache
reads bearer payloads of any size up to the device's 2048-char cap and gives
a seeded external bearer whose `exp` cannot be read 300 s, not 3600 s (D10);
a challenge whose `exp` is device uptime is no drift evidence, so a wrong
passphrase on an RTC-unset device costs no check-in; the broker drift
recovery reads the `iat` of an authreq of any size. (The auth RTC-403
rule — 403 on the four RTC endpoints → `EHEM_ERR_DEVICE` "device RTC not
set" — is STEP-M14-030's, L1.)

**Notes:**

*Scope grammar (REQ-AUTH-013)* — internal validators (in
`src/proto_auth.c` or a small `src/scope.c` + header):
`bool ehem_scope_value_is_valid(const char *v)` = the AuthScopeValue pattern
(OAS 9199-9207; firmware `isvalid_scope`, `Firmware/src/api.c:86-130`): the
14 fixed names `auth:ext:pair`, `system:config`, `system:upgrade`,
`system:shutdown`, `logger:get`, `logger:del`, `keymgmt:list`,
`keymgmt:search`, `keymgmt:get`, `keymgmt:del`, `keymgmt:gen`,
`keymgmt:upd`, `keymgmt:imp`, `keymgmt:derive`, plus `keymgmt:use:<32 hex,
either case>` and `storage:disk<0|1>[:ro|:rw]` — disk 2 is DEBUG-only and
refused (D8) — at most 44 chars, exact and case-sensitive (OAS 263-287); and
`bool ehem_scope_list_is_valid(const char *s)` = 1..8 values separated by
single spaces, no duplicates, at most one `storage:*` value (AuthScope, OAS
9209-9226) — used by STEP-M14-160. Called in `ehem_auth_ensure_token`
(:485), `ehem_ext_request` (`src/proto_ext.c:371-`, replacing the
≤ 1023-byte rule at :392-395) and `ehem_ext_confirm_begin` → ARG with no
network I/O (a refused scope otherwise burns a device nonce and counts in
the device-wide failure delay, OAS 734-739, 812-817). x509 scopes are
refused. `ehem_storage_unlock(ctx, 2, …)` now fails ARG through the
validator; the binding's own disk range check is STEP-M14-180's. A residual
auth/token 400 (ARG by the STEP-M14-030 table, `http_status` 400) gets a
detail naming the requested scope ("device refused the requested scope
'<scope>'"); an ext/request 400 names the scope beside the `epk` (the
device can still refuse a non-X25519 or low-order epk, OAS 1374-1376).
`implements: REQ-AUTH-013` at the validators.

*Token cache (REQ-AUTH-002, D10)* — `decode_bearer_exp`
(`src/proto_auth.c:186-217`, today `uint8_t raw[1024]` and a 1024-char
segment cap) decodes a payload sized from the segment, for bearers up to
2048 chars after `Bearer ` (OAS 101; tokens reach about 1.3 KB with array
scopes, ctx, org and actx, OAS 9302-9304); `ehem_auth_cache_seed` (:228-) —
the fallback for an unreadable `exp` 3600 s → 300 s (the firmware default,
OAS 231); a login's fallback stays now + 3600 (the exp it requested). The
SDK keeps requesting exp = now + 3600 (cap 12 h, default 5 min — OAS 231,
9474-9485). The cache is still keyed by one scope string; scope sets are
STEP-M14-160. `implements: REQ-AUTH-002` at the decode / fallback.

*Drift (REQ-AUTH-004)* — `challenge_drift_evident` (:331-339): a challenge
`exp` below 1631050000 (the firmware's epoch floor, `api_auth.c:480`) means
the device clock is still uptime (OAS 741-749, 9387-9390) → no evidence → no
check-in on a 401. `implements: REQ-AUTH-004` there.

*authreq iat peek (REQ-AUTH-009)* — `peek_jwt_iat` (`src/proto_ext.c:558-585`,
the same 1024 cap) sized from the segment (an authreq grows with up to 8
sealed entries, ctx / note and array scopes, OAS 9892-9940). `implements:
REQ-AUTH-009` there.

*Unit tests* — `tests/unit/test_auth.c` (`verifies: REQ-AUTH-013,
REQ-AUTH-002, REQ-AUTH-004`): validator vectors — every fixed name;
keymgmt:use with 31 / 33 / non-hex / upper-case hex, and `keymgmt:use:`
alone; storage:disk0 / disk1 / :ro / :rw accepted, disk2, `storage:disk`
and `:xx` refused; `keymgmt:all`, `KEYMGMT:LIST`; x509 names; a 45-char
value; NULL / `""`; lists — eight distinct values accepted, 9 values, a
duplicate, two storage values, a leading / trailing / double space refused;
`ehem_auth_ensure_token` with an invalid scope → ARG, `http_status` 0, the
value in the detail, zero requests; a device 400 on the token POST → ARG
with `http_status` 400 and the scope in the detail; a bearer with a
~1500-char payload (and one at the 2048-char limit) → the cache honours its
exp; a seeded bearer with an unreadable payload expires after 300 s, a
login bearer with an unreadable payload keeps 3600 s (clock seam
`ehem_auth_test_set_clock`); new `test_drift_uptime_clock_no_recovery`
(challenge exp 101 + POST 401 → AUTH_FAILED, zero check-in legs, one POST;
a challenge exp of exactly 1631050000 still judged by the drift rule). The
fake scopes `"s"` / `"s2"` (test_auth.c:823-835, test_confirm.c:118, 219,
240, 294, 330, 347, 365, 381, test_ext.c:369-377, :455) switch to valid
values. `tests/unit/test_ext.c`:
`test_request_arg_bounds` (:359-371, the 1024-char scope) → an invalid
45-char value. `tests/unit/test_confirm.c`: an invalid scope through
`ehem_ext_confirm_begin` → ARG with no broker leg; an authreq payload over
1024 chars → the drift recovery still fires (`verifies: REQ-AUTH-009`).

*Live tests* — `tests/integration/test_auth_live.c`: the existing
assertions (scope claim, TTL ≥ 3000, cache hit) re-run; two raw logins
built with the internal eJWT builder past the validator — scope
`storage:disk2` and a nine-value array — are each refused by the device
with 400 (two failures stay under the delay escalation, OAS 736-737); a
target that accepts `storage:disk2` is a DEBUG build (OAS 287): recorded in
the difference log, that leg not asserted (`verifies: REQ-AUTH-013`). The
RTC-unset paths need a fresh module (unit-only; the self-hosted playground
of STEP-M14-280 could exercise them).

*Docs* — `include/ehem/auth.h`: the scope rules stated once (exact match,
the value grammar, disk 0..1, lists, ARG before any I/O), the scope
parameters of `ehem_ext_request` / `ehem_ext_confirm_begin` refer to them.
API-GUIDE "Scopes" (:178-187: "plain strcmp" → exact match + grammar).
"Migrating from 1.x": an invalid scope is ARG before any I/O (was DEVICE
"HTTP 400" after a burned challenge); storage disk 2 refused. No new public
symbol.

*Difference log* — whether the virtual HEM enforces the scope grammar (400)
and the reply padding (≥ 500 ms, OAS 734-739).

*Size:* M.

**Definition of done**
- [ ] Value and list validators; the three call sites refuse with ARG before
      any I/O; `implements: REQ-AUTH-013`.
- [ ] Payload decode sized from the segment (bearers and the authreq peek);
      the 300 s seeded fallback; the uptime-clock rule; `implements:`
      REQ-AUTH-002 / 004 / 009.
- [ ] The residual auth/token and ext/request 400 details name the scope.
- [ ] Unit cases listed above green (`verifies:` REQ-AUTH-013 / 002 / 004 /
      009); no unit test sends a placeholder scope.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`
      and `src/proto_ext.c` (and `src/scope.c` if added).
- [ ] `./dev test it --virtual`: `test_auth_live` green including the two
      raw-login refusals; every integration test green before this step
      still green (the validator refuses nothing the suite sends).
- [ ] auth.h docs, the API-GUIDE sections and the "Migrating from 1.x" rows
      written.
- [ ] REQ-AUTH-013 / 002 / 004 / 009 criteria this step meets ticked with
      evidence (REQ-AUTH-002's scope-set part is STEP-M14-160's,
      REQ-AUTH-009's attended phone run STEP-M14-310's); difference-log rows
      added; TRACE regenerated.
