---
id: REQ-AUTH-002
title: Scope-keyed token cache with silent refresh; logout and credential retention
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-160 done): needs-reverify → verified — all seven criteria ticked across STEP-M14-130 and 6463dee (the set-keyed cache with superset lookups). Rev 2: 2026-11-26 (M14): MEANING CHANGE — entries keyed by scope SET (REQ-AUTH-014); a bearer's exp read from a payload segment of any length up to the device's 2048-char cap; a seeded external bearer whose exp cannot be read falls back to 300 s (was 3600 s); verified → needs-reverify until STEP-M14-130 / STEP-M14-160 are done
source: ARCHITECTURE.md §5 (token cache, HEM-AUTH-6/7 upstream); encedo-hem-python-api auth.py (cache semantics); rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D4 (scope sets) and D10 (3600 s kept; seeded fallback 300 s; payload decode sized from the segment), ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 204-214, 228-243, 1455-1458, 9474-9485 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/main.h:147-149 (AUTH_TOKEN_DEFAULT_LIFETIME 5 min, AUTH_TOKEN_MAX_LIFETIME 12 h) and Firmware/src/api_auth.c:2609-2613 at tag 1.3.1; M14 study auth.json item token-cache-payload-buffers
depends_on: ["REQ-AUTH-001", "REQ-API-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Scope-keyed token cache with silent refresh; logout and credential retention

The context SHALL cache bearer tokens keyed by scope set — one or more
scope values, served to every member as REQ-AUTH-014 defines — reusing a
cached token while valid, with expiry taken from the token's own `exp`
claim when its payload is readable (decoded from a payload segment of any
length up to the device's 2048-character bearer cap), else from a
fallback lifetime — the requested 3600 s for a bearer this SDK logged in
for, 300 s for a bearer seeded from outside the passphrase exchange —
minus a 60 s safety skew; on a miss or expiry the SDK silently re-acquires
via the REQ-AUTH-001 flow, which is possible only while credential
material is retained.

The requested lifetime is not capped at the ~60 s challenge deadline
(STEP-M2-045), so the device issues bearers with the full requested
lifetime and this cache holds across many calls (TTL 3600 s ≫ 60 s skew).
Firmware 1.3.1 caps every issued `exp` at 12 h and gives 5 min when the
request carries none (OAS 231, 9474-9485; main.h:147-149); the SDK keeps
requesting `now + 3600` (user decision D10).

- **Seeded bearers:** the mobile confirm engine (REQ-AUTH-009) and
  `ehem_device_init` (REQ-AUTH-011) place bearers they did not obtain by
  the passphrase exchange. An `ext/token` bearer lives as long as the
  authenticator's `authreply` `exp` (capped at 12 h; 5 min when absent —
  OAS 1455-1458; api_auth.c:2609-2613); when its `exp` cannot be read the
  cache assumes the firmware default of 300 s, never longer.
- **Payload size:** 1.3.1 bearers grow to about 1.3 KB (an 8-value array
  scope, `ctx`, `org`, `actx` — OAS 240-243) and the device refuses any
  over 2048 characters (OAS 209); the 1.x decoder rejected payload
  segments over 1024 characters (src/proto_auth.c decode_bearer_exp) and
  then fell back to `now + 3600`, serving a large mobile bearer long after
  its real expiry until a 401 retry.

**Credential retention:** `ehem_login` retains the passphrase inside the
context (zeroized copy) by default so silent refresh works for the
context's lifetime. An `ehem_options` opt-out (`no_credential_retention`)
makes the SDK keep only the current tokens: refresh after expiry then fails
with `EHEM_ERR_AUTH_EXPIRED` and the caller must call `ehem_login` again.

`ehem_logout(ctx)` zeroizes retained credential material and drops the
entire token cache; `ehem_ctx_destroy` implies logout (REQ-API-001
zeroization).

**Rationale:** the cache is what turns a 600 000-round PBKDF2 login into a
once-per-hour cost (REQ-AUTH-001). **Revision 2 (2026-11-26, M14 —
firmware 1.3.1):** (1) 1.3.1 matches scopes exactly and accepts up to 8
values per token (OAS 248-251, 263-268), so an entry is keyed by the set
it was requested for and serves each member (REQ-AUTH-014, user decision
D4) — for a one-value set this is the 1.x behaviour; (2) the payload
decode is sized from the segment, because 1.3.1 tokens can exceed the 1.x
1024-character buffer (OAS 240-243); (3) the seeded-bearer fallback drops
from 3600 s to the firmware's 5-minute default (OAS 1455-1458; user
decision D10, the auth study's design question 14), so an unreadable
mobile bearer is never served past its likely expiry. The logout sentence
no longer carries a second RFC 2119 keyword (one per statement,
REQUIREMENTS-MANAGEMENT §3.3); its meaning is unchanged.

**Acceptance criteria:**
- [x] Two requests needing the same scope perform one token acquisition
      (fake-transport unit test asserting request counts). — 2026-11-27
      (STEP-M14-160, the set-keyed cache): test_auth
      `test_cache_same_scope_reuse` (2 requests, the second ensure a hit
      returning the same token); for a set, `test_prefetch_set_one_login`
      (one GET + one POST serve every member).
- [x] Requests needing different scopes that no cached set covers acquire
      and cache independently (unit test); the set behaviour itself is
      REQ-AUTH-014's criteria. — 2026-11-27 (STEP-M14-160): test_auth
      `test_cache_per_scope_isolation` (`keymgmt:gen` then `keymgmt:list` →
      4 requests, two tokens, the first still a hit) and
      `test_prefetch_set_one_login` (`keymgmt:del`, no member of the
      prefetched set → an entry of its own; the set entry keeps serving).
- [x] A token whose `exp` is within the skew window is re-acquired before
      use; the cache honors a shorter device-issued `exp` over the
      requested lifetime (unit tests with crafted token payloads). —
      2026-11-27 (STEP-M14-160): test_auth `test_cache_skew_window_reacquire`
      (exp now + 30 → re-acquired on the next use),
      `test_cache_device_shortened_exp` (exp now + 120 → re-acquired at
      now + 90), and for a set entry `test_set_skew_window_member_reacquires`
      (a hit at now + 59, the member alone re-acquired at now + 60).
- [x] A crafted bearer whose payload segment is about 1500 base64url
      characters (and one at the 2048-character bearer limit) is cached
      until its own `exp` minus the skew, not the fallback (unit test). —
      2026-11-27 (STEP-M14-130): test_auth `test_cache_large_bearer_payload`
      — login bearers with a 1500-char payload segment and of exactly 2048
      chars (2040-char segment), `exp` now + 120: a hit at now + 59, a
      re-acquisition at now + 60 (the 3600 s fallback would still hit);
      decode `ehem_jwt_payload_int64` sized from the segment, capped at
      the 2048-char bearer limit (src/proto_auth.c `decode_bearer_exp`).
      Mutation check: with the decode capped at 1024 again the test fails.
- [x] A seeded external bearer whose `exp` cannot be read expires 300 s
      after seeding, minus the skew; a passphrase-login bearer with an
      unreadable `exp` keeps the 3600 s fallback (unit tests, pinned
      clock). — 2026-11-27 (STEP-M14-130): test_auth
      `test_seeded_unreadable_exp_300s` (`ehem_auth_cache_seed` with an
      undecodable payload and with a payload without `exp`: a hit at
      +239 s, `EHEM_ERR_AUTH_EXPIRED` with 0 requests at +240 s),
      `test_login_unreadable_exp_keeps_3600s` (a hit at +3539 s, a
      re-acquisition at +3540 s); clock seam `ehem_auth_test_set_clock`.
      Mutation check: with the seeded fallback back at 3600 s the first
      fails.
- [x] With retention disabled, post-expiry requests fail
      `EHEM_ERR_AUTH_EXPIRED` without a network re-login attempt (unit test).
      — 2026-11-27 (STEP-M14-160): test_auth
      `test_retention_off_expired_no_network` (a stale token after the
      first login → AUTH_EXPIRED, still 2 requests) and
      `test_prefetch_arg_and_no_session` (retention off: a covered set →
      OK, an uncovered one → AUTH_EXPIRED, no request).
- [x] `ehem_logout` drops the cache and zeroizes credentials; subsequent
      authenticated calls fail `EHEM_ERR_AUTH_FAILED` (or `AUTH_EXPIRED`)
      without sending Authorization headers (unit test); ASan/LSan clean.
      — 2026-11-27 (STEP-M14-160): test_auth `test_logout_drops_cache`
      (after logout AUTH_EXPIRED with no request — so no Authorization
      header — and `test_prefetch_arg_and_no_session` the same for
      `ehem_auth_prefetch`), test_mobile `test_mode_switching_and_logout`
      (mobile logout → AUTH_EXPIRED, no request); `./dev test asan`
      (gcc ASan/LSan) 40/40 with no sanitizer report — the entries are
      scrubbed by `entry_free` on logout, replacement, expiry pruning and
      the 401 drop.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Requests needing different scopes acquire and cache independently
      (unit test).
