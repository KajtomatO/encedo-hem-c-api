---
id: REQ-TEST-006
title: Simulated authenticator — device-local ExtAuth testing and broker-test gating
status: needs-reverify
priority: must
revision: 3   # 2026-11-26 (M14): criteria revision — on firmware 1.3.1 the dedup probe is 409 (creates no key), `keymgmt/get` returns the pairing record's EXTAID descr, and `ctx` is bound into the authreq `jti` MAC (the simulated authenticator echoes the request's `ctx`; no codec change); scheme-A cites moved to 1.3.1; the live cycle is re-proven on the virtual HEM; verified → needs-reverify until STEP-M14-150 is done
source: user decision 2026-07-22 (M8 decomposition; broker tests gated into the disruptive label — user decision same day); encedo_firmware api_auth.c scheme-A construction (:1511-1545, :1743-1801 — fw 1.2.2, history); REQ-TEST-003 EHEMTEST policy; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): ARCHITECTURE.md §11 M14 phases 1 and 3 (the live suite on the virtual HEM; `ext/request` `ctx` bound into the reply); OAS 1.3.1 413-414, 1158-1162, 1190-1222, 1318-1323, 1337-1344, 1432-1438, 9975-10004 (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_auth.c:2134-2183 (sealing) and :2476-2546 (opening) at tag 1.3.1; M14 study auth.json items ext-sim-authenticator, ext-token-ctx-binding, ext-validate-status-remap, ext-paired-key-record; M14 baseline 2026-11-26 (test_ext_pair_live / test_ext_login_live fail only on their 1.2.2 pins)
depends_on: ["REQ-TEST-002", "REQ-TEST-003", "REQ-AUTH-006", "REQ-AUTH-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Simulated authenticator — device-local ExtAuth testing and broker-test gating

Integration tests SHALL exercise the complete ExtAuth pairing and login
cycle against the real device through a test-support simulated
authenticator — no cloud broker, no phone — while every live test that
contacts the notification broker's registration or event endpoints
carries the `disruptive` CTest label.

- **The simulated authenticator** (tests/support, linking the static lib
  for shim primitives, the test_auth_live precedent) implements the
  mobile app's crypto: per-run-unique X25519 identity + confirmation
  keypairs (time-seeded — fixed material trips the repo dedup, which is a
  409 on 1.3.1, the M7-072 lesson), reply/authreply JWT build
  (base64url-nopad segments + HS256 over `ECDH(sim_priv, eid)`, echoing
  the device's `jti` and the request's `ctx`), request/authreq parse +
  signature verification, and the scheme-`A` codec (unchanged in 1.3.1 —
  OAS 1337-1344, 9975-9988; api_auth.c:2134-2183, 2476-2546):
  `K = HMAC-SHA256(key=ECDH_secret, msg=jti_raw)`; AES-128-CBC with
  key = K[0..15], IV = K[16..31] over the PKCS#7-style padded scope
  (pad byte = pad count, always ≥1 block); trailer =
  `HMAC-SHA256(key=K, msg=unpadded scope)`; value = `"A" +
  base64(ciphertext ‖ trailer)` keyed by base64(32-byte descriptor
  suffix). The sealed plaintext is the requested values joined by single
  spaces (a set, REQ-AUTH-014), plus the `#` key info of REQ-AUTH-007.
  AES-128-CBC comes from new crypto-shim helpers (wolfCrypt
  `wc_AesCbc*`, internal, not exported).
- **`ctx` binding (1.3.0, DEV-514):** the device binds the `ext/request`
  `ctx` into the authreq `jti` MAC and recomputes it with the authreply's
  `ctx` (OAS 413-414, 1318-1323, 1432-1438), so the simulated
  authenticator only echoes the request's `ctx` claim verbatim — the
  binding needs no codec or API change in tests/support/ext_sim.
- **Hygiene:** simulated pairings use an `EHEMTEST`-prefixed label
  (REQ-TEST-003 applies — the label is what `keys rm --all` and the
  sweep see; 1.3.1 accepts 1..64 printable ASCII, OAS 1193-1194) and
  delete their EXTAID key in cleanup, pass or fail.
- **Broker gating (user decision 2026-07-22):** live tests touching
  `register/init|check|finalise` or `event/new|check` are
  `disruptive`-labeled (`EHEM_TEST_URL` + `EHEM_ALLOW_DISRUPTIVE=1`,
  REQ-TEST-002 machinery) — once a real phone is paired, an unattended
  `event/new` would ring it; registrations create dangling broker state.
  The read-only `notify/session` probe is allowed under the plain
  `integration` label. Real-phone approve/reject/timeout runs are
  attended-manual (STEP-M8-080), the REQ-SYS-008 precedent.
- Unit tests cover the codec and JWT builders offline with fixture
  vectors (round-trip + a capture from the live device).

**Rationale:** the ExtAuth handlers validate pure crypto, not phone-ness
— anything holding the paired private key IS an authenticator. A
simulated one turns the whole M8 surface except the push itself into
ordinary unattended `-L integration` coverage on every run, exactly like
the rest of the suite, and keeps the user's phone out of CI.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** the scheme-A
construction and the JWT shapes are unchanged, so the simulated
authenticator needs no functional change; its comments cite the 1.2.2
line numbers (tests/support/ext_sim.h) and move to the 1.3.1 ones above.
What changed around it: a duplicate pairing is 409 instead of 406
(`REPO_ImportKey_status`, OAS 1220-1222 — REQ-AUTH-006 rev 3), the pairing
record read through `keymgmt/get` now carries its descr (OAS 1158-1162 —
the rev 2 quirk is history), and the `ctx` echo became load-bearing
(REQ-AUTH-007 rev 3). The M14 baseline on the virtual HEM (2026-11-26)
shows the cycle itself works: init, validate, request and token succeed,
and both live tests fail only on their 1.2.2 pins (the get descr length
and a `devid` assertion). The 1.2.2 authreq fixture still verifies and
decrypts offline; a 1.3.1 capture joins it.

**Acceptance criteria:**
- [x] Unit (test_ext_sim, 2026-07-23): scheme-A round-trip + tamper
      cases (flipped ct, wrong scheme, truncation, wrong K) + a
      hand-decrypt against the firmware construction; JWT
      build/open/peek round-trip; AND a REAL captured device authreq
      (fixtures/ext_authreq_fixture.h) verified + decrypted offline.
- [ ] Unit (rev 3): an authreq captured from the virtual HEM (firmware
      1.3.1, with a `ctx`, a `note` and a two-value scope) joins the
      fixtures and is verified + decrypted offline; the decrypted
      plaintext is the space-joined set.
- [ ] Live (`integration` label, virtual HEM): full simulated cycle —
      pair (init→reply→validate, code verified, the pairing record read
      through `ehem_key_get` with descr `"EXTAID"` + pid,
      test_ext_pair_live) → login (request with a `ctx` → decrypt own
      entry → authreply echoing that `ctx` → token → bearer used on
      config, test_ext_login_live) — green unattended, zero broker
      traffic.
- [ ] Live: cleanup via the tracked-keyreg teardown (runs pass or
      fail); both tests leave no EHEMTEST/EXTAID residue (the dedup probe's
      409 creates no key). (re-prove on fw 1.3.1, virtual HEM)
- [x] Grep-check (2026-07-23, with the full M8 broker test population):
      no live test outside the `disruptive` label touches the broker
      register/event paths — test_notify_session_live (integration)
      touches only `/session`; register polling lives in
      tests/disruptive/; event legs were attended-only (M8-080).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] Live (`integration` label, 2026-07-23): full simulated cycle —
      pair (init→reply→validate, code verified, test_ext_pair_live) →
      login (request→decrypt own entry→authreply→token→bearer used on
      config, test_ext_login_live) — green unattended, zero broker
      traffic.
- [x] Live: cleanup via the tracked-keyreg teardown (runs pass or
      fail); both tests leave no EHEMTEST/EXTAID residue (dedup-probe
      406 creates no key).
