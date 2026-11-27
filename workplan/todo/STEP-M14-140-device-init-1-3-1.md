---
id: STEP-M14-140
title: "ehem_device_init on 1.3.1 — policy bitmask (cc_mode not sent), a 409 explained by one status probe, 406 retryable, 500 possibly initialised, 200 without token = success, client-side cfg length / enum checks, the post-init disk format documented"
milestone: M14
implements: ["REQ-AUTH-011"]
traces:
  architecture: ["ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-130", "STEP-M14-080"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] `ehem_init_params.policy` with the shared `EHEM_POLICY_*` bits; the
      `policy` member sent in the fixed order, none for 0, unknown bits →
      ARG; cc_mode not sent; `implements: REQ-AUTH-011`.
- [ ] The 409 status probe and the 406 / 500 / 403 / 401 / 400 details; 200
      without token → OK with no cache seed; the cfg length / enum checks.
- [ ] Unit cases listed above green (`verifies: REQ-AUTH-011`).
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW cross
      `x86_64-w64-mingw32-gcc -fsyntax-only` clean for `src/proto_auth.c`.
- [ ] Attended proof recorded: an init of the virtual HEM under the user's
      grant (the record above, `format` reached `done`, login and policy
      read back, the second init → STATE, live suite green afterwards) or a
      deferral note naming STEP-M14-310 (L14).
- [ ] auth.h docs, the API-GUIDE row and the "Migrating from 1.x" rows
      written.
- [ ] REQ-AUTH-011 criteria this step meets ticked with evidence;
      difference-log rows added (or "none: attended init deferred");
      TRACE regenerated.
