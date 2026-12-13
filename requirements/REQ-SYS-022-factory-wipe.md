---
id: REQ-SYS-022
title: Factory wipe mode
status: implemented
priority: should
revision: 6   # 2026-12-13 (record only, STEP-M14-310 closed): the open physical criterion records why it was not run — the user skipped the remaining physical tests. Rev 5: 2026-12-02 (STEP-M14-300, record only): the "Attended-only (REQ-TEST-007)" criterion ticked — the RC-gate grep over tests/integration and tests/disruptive finds no EHEM_WIPE_FACTORY; the attended run (STEP-M14-310) stays open; no meaning change, status kept. Rev 4: 2026-11-30 (STEP-M14-290 done): needs-reverify → implemented — the rev-3 disposable criterion ticked (test_wipe_factory_disposable Passed in both live legs of CI run 46328263578); the RC-gate grep (STEP-M14-300) and the attended run (STEP-M14-310) stay open, so not verified (REQ-TEST-007 rev 3). Rev 3: 2026-11-29 (§6.2 addendum to the STEP-M14-290 decisions, approved by the user 2026-11-29: "Approve both"): MEANING CHANGE of the attended-only bullet — a live CTest of the factory wipe is allowed in the disposable class (REQ-TEST-007 rev 3, REQ-TEST-010) against a module the run itself created; hosted and physical modules stay attended; implemented → needs-reverify until STEP-M14-290 is done. 2026-11-27 (STEP-M14-250 done): approved → implemented — the unit criteria ticked (615189a: EHEM_WIPE_FACTORY sends wipeout:'factory'); the RC-gate grep is carried by STEP-M14-300, the attended factory wipe by STEP-M14-310. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D3 — the factory wipe is in the 2.0.0 scope; decision D17 — `ehem_system_wipeout(ctx, ehem_wipe_mode {EHEM_WIPE_CLASSIC=0, EHEM_WIPE_FACTORY})`, attended-only; decision D28 — the virtual HEM may be wiped and re-initialised in the decomposition session only); ARCHITECTURE.md §11 M14 decomposition decisions ("2.0.0 also binds every 1.3.1 feature of the bound endpoints (… factory wipe …)"); OAS 1.3.1 2232-2236 (Mode 2 access; the disk format of `wipeout:"factory"` is PPA-only, ignored on EPA), 2318-2329 (`wipeout`: `"factory"` = the classic wipe plus, on PPA, a format of the internal disk — the web UI must be uploaded again; for a change of owner with an own domain; `/tmp` and `/webroot` go with it), 2455-2456 (400 for a string other than `"factory"`), 10547-10558 (`wipeout`: boolean or string) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:1612-1643 (DEV-438: `"factory"` — "service wipe to the factory default, the internal disk is formatted as well (UI, TLS files, uploads, certificates, logs) - for a device in a bad state"; `format_internal_disk()` under USB_MSC_AVAILABLE before `restart_bootloader`) at tag 1.3.1; the M14 system study 2026-11-26 (item config-wipeout; design question 5 — bind it, attended-only like the classic wipe); REQ-TEST-007 (attended-only class: no live CTest for the device wipe); user decision 2026-11-29 (STEP-M14-290 questions, decision 3: REQ-TEST-007 option (b)) and the §6.2 addendum for this REQ, approved by the user 2026-11-29 ("Approve both (Recommended)" — the STEP-M14-290 detail and this revision)
depends_on: ["REQ-SYS-014", "REQ-TEST-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Factory wipe mode

`ehem_system_wipeout(ctx, EHEM_WIPE_FACTORY)` SHALL send
`POST /api/system/config` with the body exactly `{"wipeout":"factory"}`
and otherwise follow the classic wipe of REQ-SYS-014 — the same scope,
role, statuses and post-200 session drop.

- **Public surface:** the `EHEM_WIPE_FACTORY` value (1) of
  `ehem_wipe_mode` and the two-argument `ehem_system_wipeout` are defined
  by REQ-SYS-014; this requirement fixes what the factory value sends and
  documents.
- **Device effect** (OAS 2318-2329; api_system.c:1612-1643): everything
  the classic wipe erases (configuration with its RESERVED copy, key
  flash, `/x509`, `/app`), and on a PPA the whole internal disk is
  formatted too — the web UI (`/webroot`), the `/tmp` TLS files, uploads,
  certificates and logs are gone, and the Encedo Manager UI must be
  uploaded again. On EPA `"factory"` acts as `true` (OAS 2232-2236).
  Afterwards a PPA has no TLS material at all, so it serves plain HTTP
  only until it is initialised and recovered with `ehem_tls_recover`
  (REQ-SYS-013); it reboots uninitialised as after a classic wipe.
- **When to use it** (header text): a change of owner whose own domain
  must not inherit the previous TLS files, or a device in a bad state
  (the firmware comment's "service wipe to the factory default"). The
  classic wipe stays the normal reset.
- **Access, statuses, session:** as REQ-SYS-014 — exact `system:config`,
  role `U` or `M` (a mobile or authenticator session → 403 →
  `EHEM_ERR_SCOPE_DENIED`), works in an FLS state and over `http://`, 409
  busy → `EHEM_ERR_STATE`, 400 → `EHEM_ERR_ARG`, 200 (empty body,
  connection closed) → `EHEM_OK` with the token cache and retained
  credential dropped.
- **Live tests** (REQ-TEST-007 rev 3): the factory wipe is a device wipe,
  so no live CTest calls it except a test of the disposable class
  (`tests/disposable/`, REQ-TEST-010) against a module the run itself
  created — never under `integration` or `disruptive`; against a hosted or
  physical module its live evidence is an attended run recorded below.

**Rationale:** 1.3.x distinguishes the classic wipe, which keeps the
PPA's `/tmp` TLS files so that HTTPS comes back after it, from a factory
wipe that also formats the internal disk (DEV-438; OAS 2318-2329). A new
owner with an own domain needs the latter, and so does a device whose
internal disk is in a bad state. The user brought it into 2.0.0 as a mode
of the existing call, attended-only like the classic wipe (D3, D17, the
system study's design question 5). The firmware accepts exactly the
string `"factory"` (any other string is 400, api_system.c:1642), so the
body is fixed.

**Acceptance criteria:**
- [x] Unit (fake transport, tests/unit/test_config.c, STEP-M14-250):
      `ehem_system_wipeout(ctx, EHEM_WIPE_FACTORY)` sends exactly
      `{"wipeout":"factory"}` to `/api/system/config` with scope
      `system:config` and a bearer; 200 (empty body) → `EHEM_OK` with the
      token cache and retained credential dropped; 400 / 403 / 409 →
      `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_STATE` with the
      session intact. — 2026-11-27 (STEP-M14-250): tests/unit/test_config.c
      (37/37) `test_wipeout_factory_body` (one POST to the config route,
      body exactly `{"wipeout":"factory"}` — length asserted — with an
      Authorization header, 200 → OK and AUTH_EXPIRED with no request
      afterwards; 400 / 403 / 409 → ARG / SCOPE_DENIED / STATE with the
      status and the cached token reused; the 403 names "declared scope
      'system:config'"), `test_wipeout_over_http` (sent on an `http://`
      context), `test_wipeout_bad_mode` (no third value reaches the
      wire), `test_wipeout_other_2xx` (an empty 204 to the factory wipe
      → PROTOCOL / 204, the session intact: only the 200 drops it).
- [x] include/ehem/system.h documents the factory mode — what it erases
      beyond the classic wipe (the PPA internal disk: web UI, `/tmp` TLS
      files, logs), that the Manager UI must be uploaded again, that EPA
      treats it as classic, and when to use it; docs/API-GUIDE.md lists it.
      — 2026-11-27: `EHEM_WIPE_FACTORY` in `ehem_wipe_mode` and the
      `ehem_system_wipeout` comment (the whole internal disk formatted:
      Manager web UI, `/tmp` TLS files, uploads, certificates, logs; the
      UI uploaded again; EPA as classic; a change of owner or a device in
      a bad state; plain HTTP only until init + `ehem_tls_recover`); the
      API-GUIDE index row (`ehem_system_wipeout`, `ehem_wipe_mode`) and
      the "Migrating from 1.x" signature row.
- [x] Attended-only (REQ-TEST-007): no file under `tests/integration/` or
      `tests/disruptive/` passes `EHEM_WIPE_FACTORY` (grep at the RC gate
      STEP-M14-300). — 2026-12-02 (STEP-M14-300): `git grep -n
      'ehem_system_wipeout\|EHEM_WIPE_FACTORY\|ehem_device_init'
      tests/integration tests/disruptive` on development 2492a97 (no
      working-tree change under either directory) → no output, exit 1; a
      plain `grep -rn` of the same pattern over both directories (untracked
      files included) and a `git grep` over tests/support (shared by the
      live suites) → no output. `EHEM_WIPE_FACTORY` is passed only in
      tests/disposable/ (test_wipe_factory_disposable.c:39
      `wipe_main(EHEM_WIPE_FACTORY, …)` → disposable_wipe.h:214, behind the
      REQ-TEST-010 guard; CTest label `disposable` — `ctest -N -L
      '^integration$'` and `-L '^disruptive$'` list no wipe test) and the
      unit tests.
- [x] Disposable (rev 3; STEP-M14-290): `test_wipe_factory_disposable`
      — factory wipe → back uninitialised → check-in → init → verify — green
      on a fresh local hem-playground module for policy 0x0 and 0x7 and in
      both `live` legs of the dispatched CI run (run id); the guard
      (REQ-TEST-010) refuses it against any other target. *(2026-11-29,
      STEP-M14-290 — local half: green on fresh local modules, policy 0x0
      and 0x7 (the replay, 10:06-10:33Z, and its re-run after the review
      fixes, 11:05-11:32Z) and 0x7 under ASan (10:04Z):
      `{"wipeout":"factory"}` → 200 → `EHEM_OK`, back uninitialised with the
      RTC unset, `https` false over `http://`, check-in, re-init, the policy
      read back, `https` true; the guard refuses it on 127.0.0.2, a
      userinfo URL, a proxy and a missing opt-in (exit 77, no request), and
      its -sim read a non-sim firmware (exit 77). Open until the dispatched
      CI run.)* — 2026-11-30 (STEP-M14-290): the user's dispatch, CI run
      46328263578 (7676cc6): `test_wipe_factory_disposable` Passed on both
      `live` legs — policy 0x0 (job 141551949801) and 0x7 (job
      141551950086), each on the job's own fresh module (fwv
      `Encedo nGINE FW v1.3.1-sim`): after the factory wipe `https` false
      and not initialised over `http://`, back uninitialised with the RTC
      unset, the RTC 403, check-in, re-init with the leg's policy, the
      second init 409, `https` true again. The "Attended run" criterion
      below stays open (REQ-TEST-007 rev 3), so this REQ stays
      `implemented`.
- [ ] Attended run (REQ-TEST-007; on the virtual HEM in a session where
      the user grants the wipe, as decision D28 did for the decomposition
      session, or on a physical device only when the user decides — it
      removes the web UI): a factory wipe is recorded here — date, device, observed
      sequence (200 → device down → back uninitialised: `GET
      /api/auth/init` returns a challenge; on a PPA no HTTPS until
      re-initialisation and `ehem_tls_recover`). If no attended factory
      wipe is run before the release gate, that is recorded here and the
      criterion stays open. *(2026-11-27, STEP-M14-250: open — attended
      run by the lead (session grant) or STEP-M14-310. No agent run of
      this step had the user's wipe grant (lead decision L14); the step's
      scratch script attended_wipe.sh runs the factory variant with
      `--factory`, only when the user grants a factory wipe and
      hem-playground supports the disk format.)*
      — 2026-12-13 (STEP-M14-310): no attended factory wipe of the
      hosted virtual HEM or of a physical unit was run. Factory wipes
      did run on disposable local hem-playground modules — through the
      attended driver under the user's grant of 2026-11-27
      (STEP-M14-280; docs/FW-1.3.1-DIFFERENCES.md) and in the CI live
      job's `disposable` label (REQ-TEST-010) — but none was entered
      here as this criterion's attended record. The user skipped the
      remaining physical tests on 2026-12-13 ("Skip remaning tests"),
      and STEP-M14-310 closed without them. Open, as this criterion
      provides.
