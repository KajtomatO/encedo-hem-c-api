---
id: STEP-M14-140
title: "ehem_device_init on 1.3.1 — policy bitmask (cc_mode not sent), a 409 explained by one status probe, 406 retryable, 500 possibly initialised, 200 without token = success, client-side cfg length / enum checks, the post-init disk format documented"
milestone: M14
implements: ["REQ-AUTH-011"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130", "STEP-M14-080"]
evidence:
  commits: ["8c7b47f", "1350e8d", "828e297"]   # start; the implementation (ehem_device_init on 1.3.1; cherry-picked from m14/140); the lead's attended wipe and re-init of the virtual HEM; the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit, device init on firmware 1.3.1 (`verifies: REQ-AUTH-011`): tests/unit/test_init.c 8/8 — test_init_full (the csr fixture is now the OAS 1.3.1 example, OAS 1000: base64 of a 384-byte DER SEQUENCE, returned byte-exact; the cfg has no `policy` and no `cc_mode`), test_init_defaults_and_optional (+ no `policy` / `cc_mode`), test_init_device_errors (challenge 403 → DEVICE / 403 'device RTC not set - run a check-in first'; challenge 500 → DEVICE 'the challenge could not be built - retry'; a 1.2.2-style challenge 406 → DEVICE with the table's detail, no 'already initialised', no 'wipe'; the challenge's dispatcher 400 → ARG / 400 and 401 → AUTH_FAILED / 401 with the table's detail ('HTTP 400 (rejected input)', 'HTTP 401 (authentication)'; not the commit's 'cfg rejected' / 'init JWT' texts; no re-login); commit 406 → DEVICE 'writing the configuration failed; the device stays uninitialised - retry with a new challenge'; commit 500 → DEVICE 'the device may already be initialised - check ehem_system_status before retrying'; commit 400 → ARG / 400; commit 403 → DEVICE; commit 401 → AUTH_FAILED; no probe on any of them, 18 requests; a 200 with token + csr but no instanceid → PROTOCOL 'init reply lacks instanceid'; no session left), new test_init_409_status_probe (challenge and commit leg × 7 status replies — no `inited` with `format:status3` → 'device already initialised; its disks are still being formatted - poll ehem_system_status until format is done' (no 'busy formatting'), no `inited` with `format:done` or no `format` → the plain 'device already initialised', `inited:false` + `format:status3` → 'busy formatting the disks' (the REQ's fixture, not produced by firmware 1.3.1), `inited:false` + `fls_state:4` → 'self-test failure state (fls_state 0x04)', `inited:false` + `format:done` + `fls_state:0` and a probe 500 → the three-way text — plus a probe transport failure: STATE / 409, device_payload NULL, the request after the 409 the only GET /api/system/status of the call, no body, no Authorization header, nothing sent after it), test_init_arg_validation (+ user / email 64, hostname 56, origin 128, storage_mode 0 / -1 / 1 / 82 / 84 / 96 / 162 / 164 / 255, storage_disk0size 0 / -1, policy 0x8 / 0x9 / 0xF / 0x10 / 0x80000000 → ARG / 0 with the field named; zero requests), new test_init_accepted_bounds (63 / 63 / 55 / 127 bytes and storage_mode 80 / 81 / 83 / 160 / 161 / 163 accepted and sent as given), new test_init_policy (0x7 → the three names in bit order, 0x2 → [pubkey_in_search] as an array and the printed cfg contains `\"policy\":[\"pubkey_in_search\"]`, 0x1, 0x5 → [raw_ecdh_enabled, pubkey_in_list], 0 → no member; `cc_mode` never in cfg; a caller whose abi_size is offsetof(ehem_init_params, policy) with 0x7 or 0x8 beyond it → OK, 2 requests, no `policy` member), new test_init_reply_without_token ({instanceid:u} and an empty token → EHEM_OK, instanceid u, 0 acquisitions; the next ensure_token(system:config) sends GET + POST /api/auth/token, 1 acquisition). test_secret_wire 21/21 unchanged (test_wire_init's device-409 variant now also sends the status probe; same rc, no secret in a released block) and test_arg_refusal 8/8."
    - "2026-11-27, mutation check (scratchpad step-m14-140/mut.py, logs/mut.log; a scratch copy of the tree, test_init rebuilt per mutant; re-run after the review fixes): 25 mutants of src/proto_auth.c, each reverting one behaviour — no status probe, `format` checked before `inited`, the running format not named for an initialised device, the format named also when `done`, the fls_state branch dropped, the probe sent with a scope, the 1.x 406 text, an unexplained commit 500, a generic commit 403, the token required again, an empty token seeded, the policy never sent, the policy order reversed, one policy name as a JSON string, `cc_mode` 0 sent, unknown policy bits accepted, the hostname / user / origin limits 56 / 62 / 128, email unchecked, storage_mode 82 accepted, 161 refused, abi_size ignored (the whole struct read — the reviewer's surviving mutant), the commit's texts on the challenge's 400 / 401 / 406, the commit's 500 text on the challenge: 25 of 25 killed (each by the case the REQ criterion names); the restored source passes 8/8."
    - "2026-11-27, verification matrix (scratchpad step-m14-140/logs/; re-run after the review fixes, same results): `./dev ci` — gcc 47/47, clang 47/47 (ci.log); `./dev ci --openssl` (system OpenSSL 3.0.13) — gcc 47/47, clang 47/47 (ci_openssl.log); `./dev test asan` 47/47, no AddressSanitizer / LeakSanitizer report (asan.log); export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed on every leg; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` (-Iinclude -Isrc -Itests/support; cmocka.h from scratchpad step-m14-050/mingw-hdr) clean for src/proto_auth.c, src/json.c, tests/unit/test_init.c, tests/unit/test_arg_refusal.c, include/ehem/auth.h and src/json.h alone (logs/mingw.log, mingw.sh); test_secret_wire.c is Linux-only (glibc malloc_usable_size) and unchanged, not cross-checked. The new details use %lu / %lx / %x / %d with casts (no `%zu` / `%lld` in an SDK printf-style call); every struct passed by const pointer is written first."
    - "2026-11-27, live: none. The DoD asks for no CTest, and the attended init (REQ-TEST-007) was not run: no user grant to wipe or initialise the virtual HEM in this run (lead decision L14) — it is the lead's attended run (scratchpad step-m14-250/attended_wipe.sh, with the user's consent) or STEP-M14-310's. This step sent no request to the virtual HEM or to the physical device."
  notes: "Public API (D9): include/ehem/auth.h `ehem_init_params` gains `unsigned policy` after `ctx_id` (abi_size stamping and the memcpy of the caller's abi_size unchanged — a caller whose abi_size predates it reads 0, test_init_policy's old-ABI case), with the shared EHEM_POLICY_* bits of include/ehem/system.h (STEP-M14-080; not redefined — auth.h now includes <ehem/system.h>); no cc_mode field. No new exported symbol (export baseline untouched). Header: ehem_init_params (the byte limits, the storage_mode enum with its nibble meaning, storage_disk0size in SECTORS, the policy set once and what each bit does, the ARG refusals, cc_mode deliberately not sent), ehem_init_info (reboot_required per OAS 9675-9679, csr base64 DER PKCS#10, the bearer 'usually' returned), ehem_device_init (the full eJWT header, the reply members, a 200 without token = EHEM_OK with nothing cached, the PPA disk format and the poll of ehem_system_status until format is done with no wait inside the call, the no-login promise qualified, 403 / 409 + probe / 406 / 500 / 401 / 400). Code (src/proto_auth.c, the device-init section only): init_storage_mode_ok, init_check_len (user / email 63, hostname 55, origin 127 when set), the unknown-policy-bit refusal — all EHEM_ERR_ARG with http_status 0 before ehem_global_init and any I/O, in the STEP-M14-190 refusal pattern (bare ARG only for a NULL ctx; the error cleared first); init_add_policy / init_add_cfg (cfg.policy as an array of the set names in the fixed order raw_ecdh_enabled, pubkey_in_search, pubkey_in_list, after gen_csr; nothing for 0; cc_mode never); init_409_cause (one unauthenticated GET /api/system/status through ehem_proto_request_json with a NULL scope, checked in REQ-AUTH-011's order, its own outcome discarded) and init_explain keyed on the leg's own reply status from ehem_proto_request_json_status (was ehem_last_error()->http_status); the reply needs only instanceid (an empty token counts as absent); ehem_login always, ehem_auth_cache_seed only with a token. The init JWT body stays on the secret path (build_init_body, EHEM_PROTO_SECRET on the commit — STEP-M14-190, unchanged). `implements: REQ-AUTH-011` at ehem_device_init (rev 4 list) and at init_explain. Beyond the Notes: (1) a new internal JSON builder ehem_json_add_string_array (src/json.c / json.h): ehem_json_add_word_list emits one value as a JSON string, which the device refuses for policy (OAS 9658-9664: not an array → 400); (2) the challenge leg keeps the table's rc and detail for 400 / 401 (the GET answers them only from its dispatcher, OAS 877-881, 897-902 — asserted since the review) and 406 (not a 1.3.1 GET status), and explains a challenge 500 as 'the challenge could not be built - retry' (OAS 914-916) — the 'may already be initialised' text is the commit's only (see 'Open for the lead' (a)); (3) the 406 text joins the REQ's and the lead note's wording ('writing the configuration failed; the device stays uninitialised - retry with a new challenge'), and the header adds 'before any reboot' (OAS 1037: the RESERVED copy can restore the refused configuration at the next boot); (4) the busy-format detail adds ' - poll ehem_system_status until format is done'; (5) review fix: a status without `inited` whose `format` is present and not `done` reads 'device already initialised; its disks are still being formatted - poll ehem_system_status until format is done' — firmware 1.3.1 formats only an initialised device (Firmware/src/api_auth.c:1190 after the init reply, api_system.c:2460 on a token-authenticated storage change; the wipe paths are busy-checked and reboot, api_system.c:1376 / :530), so the REQ's `inited:false` + format cause cannot occur there; that branch stays for the REQ's order and auth.h / the API-GUIDE remap row say it is not produced by 1.3.1 (see 'Open for the lead' (b)). Docs: docs/API-GUIDE.md — the ehem_device_init remap row (Error model), five Migrating-from-1.x rows (ehem_init_params layout and the device policy with the abi_size discipline; the outcomes 406 / 409 / 500 / 400 / 200 without token vs 1.2.1's; the local refusals; storage_disk0size / csr; the calls right after the init on a PPA) and the module-index row. Difference log: the busy-window row's disposition names the STEP-M14-140 docs; a 'Run 2026-11-27 (STEP-M14-140)' section — none: attended init deferred (no live run). Not done here: the attended init (DoD box 5 — the lead's attended run or STEP-M14-310, L14), TRACE regeneration and the REQ status (the lead's), commits; cross-repo encedo-hem-tool `init-device` (poll `format`, expose `policy`) belongs to the tool repo and is NOT done there yet — today c/src/init_cmd.c:238-266 calls ehem_system_reboot() right after the init when reboot_required is confirmed, which 1.3.1 refuses with 409 while the format runs (Firmware/src/api_system.c:3406), and never reads `format`; the API-GUIDE row no longer claims the tool polls. workplan/doing/STEP-M14-200-*.md not touched; proto_auth.c edits confined to the device-init section (from `#define AUTH_INIT_PATH` on). Open for the lead (review 2026-11-27): (a) accept the per-leg reading of the REQ-AUTH-011 rev 4 unit criterion '… on the challenge and the commit leg where the device can answer them' — the 'may already be initialised' 500 and the 400 / 401 / 406 texts on the commit only, a challenge 500 'could not be built', the challenge's 400 / 401 with the table's detail (the Preconditions paragraph's 'the POST adds 400 … 500' supports it; a literal reading would call a not-initialised device possibly initialised) — by a lead decision or a §6.2 clarification of the wording; the criterion stays ticked with this reading stated in its evidence; (b) align REQ-AUTH-011's 409 wording and its STATUS_FORMATTING fixture with (5) (§6.2: the reachable post-init form is 'initialised + formatting'); (c) pre-existing, not this step's: ehem_init_params_init() (src/proto_auth.c) and ehem_options_init() (src/context.c) are exported library functions that memset and stamp the LIBRARY's sizeof, so a binary built against 2.0 headers running on a 2.x minor that appends a member gets a memset past its own struct — the include/ehem/ehem.h 'both directions' ABI promise breaks the first time either struct grows in a minor; an architecture decision while the 2.0 ABI is open (header-inline / macro init stamping the caller's sizeof, or an init that takes the caller's size)."
reopened: []
cancelled: null
---

**Goal:** `ehem_device_init` speaks firmware-1.3.1 personalisation (D9): it
can set the device policy (`raw_ecdh_enabled`, `pubkey_in_search`,
`pubkey_in_list`) once at init, never sends `cfg.cc_mode`, explains a 409 by
naming its cause (already initialised / busy formatting / self-test
failure) from one unauthenticated status read, tells a retryable 406 and a
possibly-initialised 500 apart, treats a 200 without `token` as success, and
refuses the cfg values the device would silently cut. Today a flash-write
406 is reported as "device already initialised - wipe it first" (destructive
advice) and a successful init without a token as PROTOCOL.

**Notes:**

*Device facts* — `AuthInitCfg` (OAS 9565-9669): required user, email,
masterkey, userkey, hostname, origin, trusted_ts, trusted_backend,
allow_keysearch; PPA-only ip, storage_mode (80 / 81 / 83 / 160 / 161 / 163),
storage_disk0size (SECTORS, OAS 9637-9639), dnsd; strings cut silently at
user / email 63, hostname 55, origin 127; optional `policy` array set once
(OAS 380-384, 9658-9664) and `cc_mode` 0..15. Preconditions: 403 RTC not set
→ 409 already initialised / busy / FLS (OAS 863-864, 909-911, 1038-1040;
was 406 on 1.2.2); 406 = writing the configuration failed, the device stays
uninitialised, retry with a new challenge (OAS 1035-1037); 500 after the
config was stored = the device IS initialised (OAS 1045-1054); a 200 may
lack `token` (OAS 578-579, 9686-9692); `csr` is base64 DER PKCS#10 (OAS
9693-9697). After a PPA init the disks are formatted in the background and
every endpoint except status / version answers 409 until status `format` is
`done` (OAS 157-166, 966-969; status `format` `status1..4` | `done`, `inited`
present — always false — only when not initialised). The OAS-internal
conflict (966-967 vs 157-166) is in the difference log since STEP-M14-010.

*Public API (D9)* — `include/ehem/auth.h` `ehem_init_params` (:157-174)
gains `unsigned policy;` (after `ctx_id`; `abi_size` stamping unchanged),
bits `EHEM_POLICY_RAW_ECDH_ENABLED 0x1u`, `EHEM_POLICY_PUBKEY_IN_SEARCH
0x2u`, `EHEM_POLICY_PUBKEY_IN_LIST 0x4u` from STEP-M14-080 (auth.h includes
`<ehem/system.h>`); unknown bits → ARG; 0 sends no `policy` member. No
`cc_mode` field: CC mode (all self-tests) is kept, deliberately (recorded in
the header and REQ-AUTH-011).

*Code* — `src/proto_auth.c`: `init_add_cfg` (:858-880) emits `"policy":
[…]` with the set names in the fixed order raw_ecdh_enabled,
pubkey_in_search, pubkey_in_list; `ehem_device_init` (:898-1080): ARG with
no I/O for storage_mode outside the enum and user / email > 63, hostname >
55, origin > 127 bytes (a silently cut host name is a wrong TLS name); ip /
storage stay required (PPA is the validated build); the reply needs
`instanceid` only — 200 without `token` → EHEM_OK with the passphrase
session recorded and no cache seed (today PROTOCOL at :1038-1043).
`init_explain` (:838-853): 409 (rc STATE from the table) → one
unauthenticated `GET /api/system/status`, checked in REQ-AUTH-011's order:
`inited` absent → "device already initialised" (OAS 10013-10016); `format`
present and not `done` → "busy formatting the disks" (OAS 10063-10069);
`fls_state` ≠ 0 → "self-test failure state (fls_state 0x..)"; otherwise or
on probe failure → the three-way text; the probe never changes the rc; 406
→ "writing the configuration failed; the device stays uninitialised -
retry" (DEVICE); 500 → "the device may already be initialised - check
ehem_system_status before retrying" (DEVICE); 403 → DEVICE "device RTC not
set - run a check-in first" (the row of STEP-M14-030); 401 → AUTH_FAILED
"init JWT rejected (signature or jti)"; 400 → ARG "cfg rejected - a field
is missing or failed validation". A reply without `instanceid` stays
PROTOCOL.
`implements: REQ-AUTH-011` at `ehem_device_init`.

*Header* — auth.h :130-223: `storage_disk0size` in sectors (says "bytes" at
:145), `ehem_init_info.csr` base64 DER (says "PEM TLS CSR" at :185), the
policy field and constants, cc_mode deliberately unsent, the 409 / 406 / 500
meanings, the post-init busy disk format — poll `ehem_system_status()` until
`format` is `done`; no wait inside the call (D9); the promise that "a
following config write needs no login round-trip" (:201-204) qualified (it
409s until the format ends; on a 200 without token it needs a login).

*Unit tests* — `tests/unit/test_init.c` (`verifies: REQ-AUTH-011`):
`test_init_device_errors` (:312-370) → 409 + exactly one status probe with
no Authorization header, and its variants (`inited` absent → already
initialised; `inited:false` + `format:"status3"` → busy formatting;
`inited:false` + `fls_state:4` → self-test text; probe 500 → three-way
text), the 406 retry text, the 500 text, 403 → DEVICE, 401 → AUTH_FAILED,
400 → ARG with `http_status` 400 — on each leg that can answer them;
`test_init_arg_validation` (:372-423) + the enum and length cases (user /
email 63 / 64, hostname 55 / 56, origin 127 / 128 bytes; `storage_mode` 82
refused, each of the six values accepted); policy 0 → no member, 0x7 → the
three names in order, 0x2 → `["pubkey_in_search"]`, 0x8 → ARG with zero
requests, `cc_mode` never in the posted cfg; a reply `{"instanceid":"u"}` →
OK and the next `ehem_auth_ensure_token("system:config")` runs a login
exchange; a reply without `instanceid` → PROTOCOL; the csr fixture (:120)
→ base64 DER returned byte-exact.

*Live (attended, REQ-TEST-007)* — no CTest. With the user's grant for the
implementing session (D28 granted wiping and re-initialising the virtual HEM
with the same passphrase to the decomposition session): wipe
(`ehem_system_wipeout`) and re-init the virtual HEM with policy
raw_ecdh_enabled | pubkey_in_search | pubkey_in_list, record (date, `fwv`,
the policy sent, `instanceid`, `reboot_required`, whether a `token` came
back), poll `format` until `done`, log in with the passphrase (`sub="U"`),
read the policy back through `ehem_system_config`, run a second
`ehem_device_init` → STATE "device already initialised", re-run the live
suite. Without the
grant the attended init proof is STEP-M14-310's (physical, after the 1.3.1
upgrade). Record which in the evidence. A re-initialised module's policy
changes what the STEP-M14-170 / 240 live tests see — log it in the
difference log.

*Docs* — API-GUIDE auth row for `ehem_device_init`; "Migrating from 1.x":
`ehem_init_params.policy`, 409 → STATE, csr encoding, disk0size unit, the
new ARG cases. Cross-repo: encedo-hem-tool `init-device` (polls `format`).

*Size:* M.

**Definition of done**
- [x] `ehem_init_params.policy` with the shared `EHEM_POLICY_*` bits; the
      `policy` member sent in the fixed order, none for 0, unknown bits →
      ARG; cc_mode not sent; `implements: REQ-AUTH-011`. *(auth.h member +
      include of `<ehem/system.h>`; proto_auth.c init_add_policy /
      init_add_cfg and the unknown-bit refusal; `implements: REQ-AUTH-011`
      at ehem_device_init and init_explain; test_init_policy /
      _arg_validation.)*
- [x] The 409 status probe and the 406 / 500 / 403 / 401 / 400 details; 200
      without token → OK with no cache seed; the cfg length / enum checks.
      *(proto_auth.c init_409_cause / init_explain / init_check_len /
      init_storage_mode_ok and the reply handling; test_init_device_errors,
      _409_status_probe, _reply_without_token, _arg_validation,
      _accepted_bounds.)*
- [x] Unit cases listed above green (`verifies: REQ-AUTH-011`). *(test_init
      8/8 on every leg; mutation 25/25 killed — evidence.tests; the
      challenge-leg 400 / 401 and the old-ABI `policy` cases added after the
      review.)*
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`.
      *(47/47 on gcc, clang, gcc-openssl, clang-openssl and ASan; the seven
      gates Passed on every leg; MinGW clean for proto_auth.c, json.c,
      test_init.c, test_arg_refusal.c, auth.h and json.h — evidence.tests.)*
- [x] Attended proof recorded: an init of the virtual HEM under the user's
      grant (the record above, `format` reached `done`, login and policy
      read back, the second init → STATE, live suite green afterwards) or a
      deferral note naming STEP-M14-310 (L14). *(Open 2026-11-27: no live
      init in this run — no user grant to wipe / initialise the virtual HEM
      (L14), unit tests only. Per the lead the attended run is the lead's —
      scratchpad step-m14-250/attended_wipe.sh after this step, with the
      user's consent — otherwise STEP-M14-310 carries it; the REQ-AUTH-011
      attended criterion records the same.)* *(Done 2026-11-27 by the lead,
      attended under the user's grant: classic wipe 17:19:35Z → check-in →
      `ehem_device_init` 17:19:43Z with policy 0x7 → OK, `format` `done` ~4 s
      later, login + `system/config` policy 0x7 read back, a second init →
      STATE "device already initialised" — the REQ-AUTH-011 record and the
      difference-log section "Run 2026-11-27 (lead, attended classic wipe and
      re-initialisation)". The full `./dev test it --virtual` afterwards:
      23 / 26 binaries pass; the three failures are the open steps' known
      baseline — test_wrap_live:129/153/246 (STEP-M14-070),
      test_logger_live:52 (STEP-M14-180), test_ecdh_live:171/207 (STEP-M14-170:
      the 1.2.2 truncation / 406 expectations; its third baseline failure,
      test_x25519_local_crosscheck, now passes under the raw_ecdh_enabled
      policy) — no binary that passed before fails.)*
- [x] auth.h docs, the API-GUIDE row and the "Migrating from 1.x" rows
      written. *(include/ehem/auth.h ehem_init_params / ehem_init_info /
      ehem_device_init; docs/API-GUIDE.md remap row, five Migrating rows,
      module-index row; docs_coverage Passed.)*
- [x] REQ-AUTH-011 criteria this step meets ticked with evidence;
      difference-log rows added (or "none: attended init deferred");
      TRACE regenerated. *(Criteria: the five rev 4 unit criteria and the
      rev 4 docs criterion ticked 2026-11-27; the two attended criteria
      open. Difference log: "Run 2026-11-27 (STEP-M14-140)" — none:
      attended init deferred — and the busy-window row's disposition.
      TRACE not regenerated: the lead's, at the trace regeneration.)*
