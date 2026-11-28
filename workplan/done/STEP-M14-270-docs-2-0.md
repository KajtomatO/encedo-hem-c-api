---
id: STEP-M14-270
title: "Docs for 2.0.0 — COVERAGE.md rebuilt against the OAS 1.3.1 (89 paths / 94 operations), KNOWN-ISSUES swept (current vs fw 1.2.2 history), API-GUIDE 2.0 with complete migration notes, README, BACKLOG, the MFW re-sweep, ARCHITECTURE sections, RELEASING; REQ-API-007 re-proven"
milestone: M14
implements: ["REQ-API-007", "REQ-API-012", "REQ-API-013", "REQ-OPS-007", "REQ-OPS-008", "REQ-OPS-014", "REQ-OPS-015", "REQ-OPS-016"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#12-risks--open-questions"]
depends_on: ["STEP-M14-040", "STEP-M14-050", "STEP-M14-060", "STEP-M14-070", "STEP-M14-080", "STEP-M14-090", "STEP-M14-100", "STEP-M14-110", "STEP-M14-120", "STEP-M14-130", "STEP-M14-140", "STEP-M14-150", "STEP-M14-160", "STEP-M14-170", "STEP-M14-180", "STEP-M14-190", "STEP-M14-200", "STEP-M14-210", "STEP-M14-220", "STEP-M14-230", "STEP-M14-240", "STEP-M14-250", "STEP-M14-260"]
evidence:
  commits: ["28c70bd", "f771f21"]   # start; the docs sweep (COVERAGE, KNOWN-ISSUES, API-GUIDE 2.0, README, BACKLOG, RELEASING, ARCHITECTURE, tests/README, examples/sign.c, comment fixes in system.h / ehem.h / proto_keymgmt.c); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-28, OAS path check (one-off, no gate — scratchpad step-m14-270/oas_paths_check.py, output oas_paths_check.out): every `paths:` key and method of requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml (OAS 626-8948) is a row of docs/COVERAGE.md with the same OAS line — 89 / 89 paths, 94 / 94 operations, 0 problems; dispositions per path: BOUND 56, UNBOUND-DELIBERATE 4, DEFERRED-BACKLOG 29 (per operation: BOUND 61, UNBOUND-DELIBERATE 4, DEFERRED-BACKLOG 29); every BOUND row names an ehem_ symbol and a REQ, every BACKLOG row its item, every UNBOUND row a reason; no row outside the OAS paths (the MFW `DELETE /api/logger/{file}` row carries no OAS line). Cross-check sdk_paths.py: every `/api/` path literal of src/*.c maps to a BOUND row and every BOUND row to a literal (attestation/{nonce} is built from its prefix literal)."
    - "2026-11-28, header diff v1.2.1 → tree (scratchpad step-m14-270/header_diff.py, output header_diff.out; tag v1.2.1 present locally, bed5ad2): 110 → 133 functions, 38 → 51 structs, 5 → 9 enums, 58 → 129 macros; must-name items 83 (17 changed prototypes, 6 removed + 2 resized + 41 added members of 1.2.1 structs, 7 layout moves, 1 member reorder, 3 appended enum values, 5 removed macros, 1 changed macro value; no function removed, no enum value removed or renumbered) — before the sweep 4 missing (EHEM_CIPHER_ALG_AES192_ECB / _AES256_ECB, ehem_key_create_params.return_pubkey, the ehem_version_info reorder), after it 83 / 83 named in 'Migrating from 1.x' (exit 0); behaviour_rows.out: the 13 changed-outcome / platform rows present (90 rows in the section); new_in_index.out: the 116 added names all in 'Module index'."
    - "2026-11-28, removed-names grep (scratchpad step-m14-270/removed_names.py, output removed_names.out): devid, sig_der, has_iv, has_tag, sig_max_len, csr_pem, EHEM_CIPHER_IV_LEN, EHEM_CIPHER_HKDF_CTX_MAX, EHEM_CIPHER_ALG_AES128_ECB / AES192_ECB / AES256_ECB, map_406_not_found — 0 lines outside 'Migrating from 1.x' (before the sweep: 1, the ehem_system_config index row naming devid, reworded)."
    - "2026-11-28, REQ-API-013 header half (scratchpad step-m14-270/header_status_notes.py, output header_status_notes.out): one 1.x mapping left in include/ehem/*.h — system.h ehem_system_shutdown '409 (install in progress) → EHEM_ERR_DEVICE' — rewritten (comment only) to 409 → EHEM_ERR_STATE, 403 → EHEM_ERR_SCOPE_DENIED; the re-run lists 3 candidate lines, none a 1.x device mapping (a 500, the wrap 406, the check-in cloud leg's generic table)."
    - "2026-11-28, the guide's worked examples (scratchpad step-m14-270/guide_examples.c, extracted from the two ```c blocks of docs/API-GUIDE.md): gcc and clang `-std=c99 -Wall -Wextra -Wpedantic -Werror -c` clean, MinGW x86_64-w64-mingw32-gcc `-fsyntax-only` clean."
    - "2026-11-28, verification matrix after the last code / comment change — re-run after the review fixes, whose only C-file edit is the ehem.h ABI-promise comment (scratchpad step-m14-270/fix_ci_gcc_clang.log, fix_ci_openssl.log, fix_asan.log; the first run's ci_gcc_clang.log, ci_openssl.log, asan.log): `./dev ci` — gcc 51/51, clang 51/51 (consumer_interface, subdir_consumer, public_headers_dep_free, tests_backend_free, export_symbols, docs_coverage, ascii_strings Passed; ehem-example-status / ehem-example-sign built); `./dev ci --openssl` — gcc 51/51, clang 51/51 (both examples built); `./dev test asan` 51/51. MinGW `-fsyntax-only -std=c99 -Wall -Wextra -Wpedantic -Werror`: examples/sign.c, examples/status.c, src/proto_keymgmt.c and a TU including every public header (ehem.h included) — clean. The scratch scripts re-run after the fixes (fix_*.out): oas_paths_check, removed_names, header_diff, header_status_notes and sdk_paths give the same output as above."
    - "2026-11-28, live on the HOSTED virtual HEM (`Encedo nGINE FW v1.3.1-sim`, read unauthenticated; VIRTUAL_* of hem.env mapped in a subshell with the physical device's EHEM_* unset, the URL redacted in the log, under the session hem.lock, 01:44:21-01:44:36Z; scratchpad step-m14-270/live_examples.sh / live_examples.log): build/examples/status <url> under system trust exit 0 (fls_state 0, uptime, temp, storage); read-only list: 0 EHEMTEST keys; a temporary EHEMTEST-270-sign ED25519 key created (scratch public-API helper ehemtest_key.c); build/examples/sign EHEMTEST-270-sign exit 0 — type ATT,PKEY,ExDSA,ED25519, alg Ed25519, 64-byte signature (the 2.x firmware check passed first); sign with an unknown label exit 1 'no key labelled …'; the key deleted; read-only list: 0 EHEMTEST keys. No wipe, no init, no disruptive test, no live suite run (docs step)."
  notes: "Docs sweep for 2.0.0 (development 28c70bd, every M14 code step done). COVERAGE: docs/COVERAGE.md rebuilt against the OAS 1.3.1 — one table per OAS tag (auth 7/9, system 23/26, keymgmt 11/11, crypto 21/21, storage 4/4, logger 6/6, diag 17/17), a row per path and method with the OAS line, the build, the disposition, the symbols and the REQ; per-tag notes of what 1.3.1 changed on the bound routes; the MFW re-sweep; the 1.2.2-era record (doc-repo pages, the discrepancies registry, the README cross-check, the concepts page) folded into a History section (the full text stays in git, `git show v1.2.1:docs/COVERAGE.md`). Count correction for the lead: 56 paths BOUND, not the planned 57 — the plan counted the bare `GET /api/crypto/random` (OAS 6873), which no SDK call sends (ehem_random always sends /<n>, so every reply length is checked); it is UNBOUND-DELIBERATE like the bare logger/list, so the 14 new paths are 13 + the POST attestation operation. The old notes carried over: the wrap HKDF `encedo-kek` note → history and the crypto notes' 1.3.1 labels; the 32-byte raw ECDH → the full-length rule with its policy / ECDH_RAW condition; the logger list's explicit offset → the bare logger/list UNBOUND row; the storage /ro /rw variants → their UNBOUND rows; the deliberate non-use notes (login-eJWT ctx, lbl, ext/init system:config, the anonymous search, config spk / nonce) kept; the 66 vs 67-byte peer cap, status tts, token.md cfg and update.md notes → history (the doc repo is history since M14). Precedence written as REQUIREMENTS-MANAGEMENT §8 states it (device > firmware source > the OAS > the HEM API reference) — the step Notes' 'OAS > firmware source > reference' differs from §8; COVERAGE follows §8 (the OAS is the contract the record is built against, the source wins where they disagree). §8 already carried the OAS row and the M14 precedence (added at the decomposition) — no edit there. KNOWN-ISSUES: split into 'Firmware 1.3.x (current)' and 'History: firmware 1.2.2 / SDK ≤ 1.2.1'. New current entries: the upgrade from 1.2.2 (keys and TLS unreadable, wipe and init mandatory, OAS 452-463), the append-only key store (OAS 528-530, 3946-4120; the virtual HEM's 2141 deleted records), every reboot invalidates every token (OAS 216-221), the ML-DSA 30 s lock vs the 30 s default timeout (OAS 502, 7780-7786), the clock drift (open, physical: the 1.2.2 measurement, the 1.3.1 rules — login sets the RTC with trusted_ts off, the 12 h cap, RTC_SET as the drift signal, OAS 231, 716-718, 741-768, 1951-1962; re-measure at STEP-M14-310), the M8 cloud / app findings that still hold (items 1, 3, 5, 6), a TLS 1.3-only note (OAS 46) and the pointer to the difference log. History: the stall entry with its 1.3.1 status (RSWDT 16 s, Firmware/src/main.c:331-338 fed at :1820; stack-overflow hook resets :2611-2622; malloc-failed sets FLS 0x10 without reset :2624-2636; assert spins :2809 on; FAULT_RESET audit OAS 517; servers after the self-test OAS 47; re-test STEP-M14-310; mitigations relabelled); the PQC bugs FIXED in fw 1.3.1 (entries 1 and 2 closed); the six M7 divergences resolved with their 1.3.1 outcomes; M8 items 2 (delay, api_auth.c:90-139, OAS 1440-1444) and 4 (get record) fixed; the wipe-TLS entry resolved (PPA classic wipe keeps /tmp TLS, factory removes it; OAS 46, 540-543); the four firmware-independent SDK entries kept. API-GUIDE: title (2.0); the intro (firmware 1.3.x; COVERAGE against the OAS, KNOWN-ISSUES current / history, the difference log); 'Supported firmware' opens 'Firmware compatibility'; the RTC text; TLS 1.3 only in 'TLS trust'; the config index row no longer names devid; migration rows completed (the three ECB macros by full name, ehem_key_create_params.return_pubkey as a size change, the ehem_version_info member reorder); the sign example's text for its new firmware check. The rest of the listed sections and every module-index row re-read against the headers — written by the code steps and current; the getting-started example and the sign / verify snippet were already on the 2.0 signatures (STEP-M14-050 / -080) and compile. README: Status, Supported firmware, the migration pointer, the Documentation list, the test labels and hem.env (placeholders only), examples, find_package 2, Layout. BACKLOG: items 1 (11 upgrade paths OAS 3082-3857, the prefix route OAS 66, the 1.3.x changes), 3 (OAS 2968-3080), 4 (17 diag paths OAS 8342-8948), 11 (crypto/random replaced the harvest), 13 re-checked (nothing of it shipped in 2.0.0), the candidates' userkey* text; the tls_expired candidate untouched. RELEASING: the version rule (REQ-API-012, SONAME per major, .so.2 for 2.x, the major's baseline and migration section; no REQ-API-008 / .so.1 left), the v2.0.0 examples, the final checklist (supported firmware, COVERAGE against the OAS, the migration notes, the difference log, the physical validation, the live CI job if STEP-M14-290 adds one), the tool's major pin bump. tests/README: the disruptive table with the 1.3.x reasons (USB exposure, the dangling registration, capacity / length and the physical re-run, the reclaim reboot) — the virtual HEM how-to, the gate, EHEM_TEST_HOSTNAME and the one-suite-per-module rule were already there (STEP-M14-010). examples/sign.c:19 already said 400 / ARG (STEP-M14-050); the example gains ehem_system_check_firmware before the login (the guide's 'once per session, at connect' advice). ARCHITECTURE: TLDR, §1, §2 (89 paths / 94 ops in seven tags, label / descr limits, the 24 types incl. SHA1, the modes, the §8 precedence), §4 (threading 1.x and 2.x, the wire-buffer rule, the error list with BACKEND_MISMATCH / STATE / VERIFY_FAILED, the 2.x ABI promise — no REQ-API-008 / .so.1 left), §5 (the eJWT 1.3.x facts, the scope-set cache, the mobile flow), §6 (the module list incl. proto_ext / proto_notify / proto_hpke — STEP-M14-230's note; tolerant output vs strict input; the contract; the check-in harvest premise as 1.2.2 history), §7 (TLS 1.3 only, the certificate model; 'No retries (1.x and 2.x)'), §9 (the virtual HEM target, the firmware gate, serialisation, harness sharing with encedo-hem-tool, the 1.3.x disruptive set), §11 MFW re-swept at 1.3.1 (logger DELETE api.c:2629-2633, POST keymgmt/list absent OAS 4122, system/health api.h:126-127, stream/* and x509/* still commented out — Firmware/src/api.c:1858-1862, 2240-2266, 2474-2482, 2502-2509, 2620-2624 — misc/rnd closed), §10's stale file names (session.c → proto_auth.c, jwt.c → ejwt.c; not in the DoD list, a factual fix), §12 risks 3 / 4 / 6 / 7 extended and new risks 8-12 (the virtual HEM is not the contract, the unreadable 1.2.2 key storage, the append-only store, cross-repo harness coupling, the RTC / iat semantics). Nothing in §11 M14 (phase 6 / STEP-M14-290, the DRAFT block) was edited; no decision changed. The DoD grep (git grep of 'v1.2.2' or 'fw 1.2.2' over include, src, docs, README.md, ARCHITECTURE.md) lists 12 lines: ARCHITECTURE 635 / 655 / 691 / 700 / 859 / 864 inside the §11 records of closed milestones (M5 … M12), 1573 the MFW heading's dated 1.2.2 re-checks, 1652 risk 3's 1.2.2 probe (marked history in the paragraph); API-GUIDE 633 and system.h 227 the firmware-check refusal example (a 1.2.2 fwv the call refuses — current behaviour, not a 1.2.2 statement); src/proto_keymgmt.c 967 / 1178 now read 'fw 1.2.2 answered 406, history'. Header / source comments: the study's list E was re-checked — the code steps had already rewritten crypto.h, system.h, auth.h, keymgmt.h, logger.h, storage.h, keytype.c, proto_crypto.c, proto_storage.c, transport_curl.c; left: the shutdown 409 note (system.h, fixed) and the two keymgmt.c 1.2.2 contrasts (marked). No behaviour change in src/ or include/. Hand-offs (git grep 'M14-270' over workplan/done, docs, requirements, STEP-M14-300) and outcomes: STEP-M14-020 — the title (1.2), RELEASING's version rule, README and ARCHITECTURE §4: done; its note that the abi_size structs `ehem_hpke_params` / `ehem_attest_params` are named in the ABI promise 'by their steps when they land': STEP-M14-260 named ehem_attest_params, STEP-M14-230 had not named ehem_hpke_params — added here (review fix) to ehem.h's promise comment (comment only) and to both lists in the guide's 'Options and the ABI'. STEP-M14-040 — KNOWN-ISSUES PQC item 2: closed. STEP-M14-070 — KNOWN-ISSUES M7 item 4 (encedo-kek): history with its 1.3.1 outcome. STEP-M14-100 — COVERAGE's 1.x limits, search 404 and import 406 notes: rebuilt. STEP-M14-110 — COVERAGE update-descr note and KNOWN-ISSUES M7 item 1: done. STEP-M14-120 — KNOWN-ISSUES derive and COVERAGE derive notes: done. STEP-M14-150 — KNOWN-ISSUES M8 items 2 and 4: closed. STEP-M14-180 — COVERAGE logger list / storage caution and KNOWN-ISSUES M7 items 5 and 6: done. STEP-M14-200 — the MFW misc/rnd item and the COVERAGE rows: closed / written (ARCHITECTURE §11 MFW, COVERAGE's MFW section and — review fix — the Goal list of the placeholder workplan/todo/STEP-MFW-000, which now marks it closed at 1.3.1). STEP-M14-210 — COVERAGE kdf / otp rows: written. STEP-M14-220 — KNOWN-ISSUES PQC and the COVERAGE ML-KEM / ML-DSA / X-Wing rows: done. STEP-M14-230 — the COVERAGE HPKE rows and §6's module list: done. STEP-M14-240 — COVERAGE keymgmt list/pubkey and search filters: written. STEP-M14-250 — KNOWN-ISSUES TLS-after-wipe and COVERAGE's 1.1.0 wipeout note: resolved / rewritten. FW-1.3.1-DIFFERENCES.md row (ext/token padding) — M8 item 2 closed. REQ-API-007 / -012 / -013 / OPS-007 / -008 / -014 / -015 / -016 docs criteria: ticked (REQ files). STEP-M14-300's re-checks (the header diff and COVERAGE on the candidate): the scripts are in the scratchpad for it. Difference log: no new probe; its rows were re-read — the documents now say what a reader needs (the upgrade, the reclaim, the token / reboot rule, the ML-DSA lock, the clock) and point at the log from README, COVERAGE, KNOWN-ISSUES and the API guide; no row added. Review fixes (2026-11-28, docs and one header comment): COVERAGE's auth note — the RTC 403 recovery is one check-in + retry on the challenge GET, ext/request and ext/token only, the token POST and auth/init report it at once (as the guide's status table and src/proto_auth.c say); COVERAGE's ext/token delay — only the replies after the JSON parse (401 / 406 / 500 / 200) are padded, 400 / 403 / 409 neither delayed nor counted (OAS 1440-1444, as KNOWN-ISSUES says); COVERAGE's crypto scope sentence — X-Wing and an HPKE kid + ext_kid recipient send the two-value set; ARCHITECTURE §4's growth rule names ehem_logger_key_info's exception beside ehem_key_entry (ehem.h's promise); ehem_hpke_params added to the abi_size lists (above); the STEP-MFW-000 Goal (above). Open / not done here: the every-ci.yml-leg build of the examples (REQ-API-007, with the CI run of the push, at the latest STEP-M14-300); TRACE regeneration and REQ statuses (the lead's); REQ-API-012's re-check on the RC candidate (STEP-M14-300)."
reopened: []
cancelled: null
---

**Goal:** every user-facing document describes the 2.0.0 SDK and firmware
1.3.x (ARCHITECTURE §11 M14 phase 5): `docs/COVERAGE.md` maps every path and
method of the vendored OAS 1.3.1 to a disposition and its symbols;
`KNOWN-ISSUES.md` separates what holds on 1.3.1 from the 1.2.2 history;
`docs/API-GUIDE.md` is the 2.0 guide whose "Migrating from 1.x" section lists
every removal, rename and signature or meaning change since 1.2.1 (D1);
README, BACKLOG, RELEASING, tests/README and the ARCHITECTURE sections the M14
changes touched are current; the MFW list is re-swept at 1.3.1. REQ-API-007
(the reference is complete at each release) is re-proven. The code steps
each wrote their own header texts and API-GUIDE rows; this step sweeps,
completes and cross-checks them.

**Notes:**

*COVERAGE.md (rebuilt)* — today it reconciles the 1.2.2-era doc-repo pages
(:1-350; dispositions :16-24). New layout (docs study): one table per OAS tag
(auth, system, keymgmt, crypto, storage, logger, diag), a row per path and
method with the OAS line, the build (PPA / EPA / All / DIAG), the disposition
(BOUND, UNBOUND-DELIBERATE, DEFERRED-BACKLOG, DEFERRED-MFW, ABSENT-IN-FW), the
SDK symbols and the REQ; counted from the `paths:` block (OAS 626-8948): auth
7 paths / 9 operations, system 23 / 26, keymgmt 11 / 11, crypto 21 / 21,
storage 4 / 4, logger 6 / 6, diag 17 / 17. Expected result: 57 bound paths
(the 43 of 1.2.1 plus the 14 new ones — crypto/random, random/{n}, kdf,
hmac/otp, xwing ×2, hpke ×2, defrag ×2, attestation/{nonce}, keymgmt
list/…/pubkey, logger key/{nonce}, logger list/{o}/{l}) and the POST operation
on the already bound attestation path; the 11
`system/upgrade/*` paths and provisioning → BACKLOG items 1 / 3; the 17
`diag/*` → BACKLOG item 4; storage unlock/rw, unlock/ro and bare logger/list
→ UNBOUND-DELIBERATE with the reason (the SDK carries the mode in the scope;
`ehem_logger_list` always sends an offset). Precedence becomes OAS >
firmware source > HEM_API_reference_1.3.x, with a pointer to
`docs/FW-1.3.1-DIFFERENCES.md`; per tag a field-level note of what 1.3.1
changed for bound endpoints (verified bodies, hkdf_ctx / hkdf_salt, raw r‖s,
GCM IV 12, devid gone, the status table, get record, limits 64 / 128, update
per field, ECDH_RAW and the policy, EXTAID, the derive redesign, the AES key
size rule, the logger label and format v2, token lifetimes, the ext ctx
binding). The old doc-repo sections (discrepancies registry :299-326, README
cross-check :289-297, concepts :277-287) become a short history note. No new
gate (an OAS-path gate was not decided): a one-off script lists every OAS
`paths:` key and checks that each appears in COVERAGE.md — its output goes in
the evidence.

*KNOWN-ISSUES.md (swept)* — split into "Firmware 1.3.x (current)" and
"History: firmware 1.2.2 / SDK ≤ 1.2.1"; each entry re-checked (docs study):
the stall entry (:3-118) → history, the 1.3.1 watchdog (RSWDT 16 s, firmware
`main.c:331-338`) and fault hooks noted, re-test at STEP-M14-310, the client
mitigations (repeat, pace 150 ms, REQ-TEST-005) relabelled; the RTC drift
(:120-165) stays open, physical, re-measured at STEP-M14-310 (the 12 h cap
and the RTC_SET audit line as the drift signal, OAS 231, 1951-1962); the PQC
bugs (:167-195) → fixed in 1.3.1; the M7 divergences (:197-273) — all six to
history with their 1.3.1 outcome; the M8 findings (:275-324) — (2) and (4)
fixed, the rest kept; the wipe TLS entry (:326-342) → resolved (PPA classic
wipe keeps `/tmp` TLS; factory removes it). New entries: the upgrade from
1.2.2 leaves keys and TLS unreadable — wipe and init are mandatory (OAS
452-463); the key store is append-only until `defrag/start` (OAS 3946-4060;
the virtual HEM's deleted counter); every reboot invalidates every token (OAS
216-221); the ML-DSA 30 s lock versus the 30 s default timeout; a pointer to
the difference log.

*docs/API-GUIDE.md* — title "(1.2)" → "(2.0)"; the getting-started example
(:71-78: wrong `ehem_sign` argument order, a non-existent `sig->len`) fixed
against crypto.h; "Error model" (the 2.0 table rows from STEP-M14-030
re-read, with the "HTTP mapping" table of REQ-API-013 and the request
pre-checks of REQ-NET-007); "Memory and ownership" (the secret-buffer rule
of REQ-API-014, STEP-M14-190's text re-read); "Options and the ABI"
(:135-149) for the 2.x promise (REQ-API-012); "Scopes" (:178-187: exact
match, scope sets, `ehem_auth_prefetch`, the any-token endpoints); "TLS
trust" and "Automatic recoveries" as 1.3.1 behaves (newcrt-aware tls
recovery, REQ-NET-005); the RTC text (:233-235); every module-index row
re-read against the headers (e.g. :296 update, :298 derive, :301 modes, :308
ECDSA, :310 ECDH, :320 random, :323-324 cipher selectors and limits, :334
config, :338 wipeout, :340 attestation, :343-349 logger). "Migrating from
1.x" completeness: a scripted diff of `include/ehem/*.h` between the `v1.2.1`
tag and HEAD (removed / added / renamed functions, struct members, macros and
enum values, changed prototypes) — every removal, rename and signature change
appears in the section, plus the behaviour rows (device 400 → ARG, 409 / 503
→ STATE, VERIFY_FAILED, raw r‖s, full-length raw ECDH). A "Supported
firmware" paragraph: 1.3.x only; 1.2.2 devices stay on 1.2.1.

*README.md* — Status block (:8-40): 2.0.0 for firmware 1.3.x (in development
until STEP-M14-300 / 320 set the rc / release line), the ABI break and SONAME
2, the new APIs, "virtual HEM during development, physical validation before
the release"; a "Supported firmware" section and a "Migrating from 1.x"
pointer; COVERAGE "against the OAS 1.3.1"; the test labels and hem.env
(virtual / physical selection, `./dev test it --virtual`); the Documentation
list gains `docs/FW-1.3.1-DIFFERENCES.md`; the Layout.

*BACKLOG.md* — items 1 / 3 / 4 refreshed with OAS lines (11 upgrade paths,
OAS 3082-3857; provisioning OAS 2968; 17 diag paths OAS 8342-8948), item 11's
note (crypto/random replaced the harvest), item 13 re-checked against what
2.0.0 shipped, the candidates' `userkey*` text.

*ARCHITECTURE.md* — TLDR (:13-15, :32-35, :47-51, :69-71, :92), §1
(:157-161), §2 (:175-189, the precedence :208-210), §5 (:290, :309-324), §6
(:328-347), §7 (if STEP-M14-190 has not already fixed :354-363), §9 (:403-422:
the virtual HEM, the firmware gate, serialisation, harness sharing with
encedo-hem-tool), §11 MFW re-swept at 1.3.1 — `DELETE /api/logger/{id}` still
not routed (firmware `api.c:2629-2633`), POST keymgmt/list still absent,
`system/health` never routed, `stream/*` and `x509/*` still commented out,
`misc/rnd` closed (superseded by `GET /api/crypto/random`; the heading's
"firmware still v1.2.2" updated); §12 risks 3 / 4 / 6 / 7 rewritten and the new
risks (the virtual HEM is not the contract; the 1.2.2 key storage is
unreadable on 1.3.1; the append-only key store; cross-repo harness coupling;
the RTC / iat semantics). The text follows the 2026-11-26 decisions; no
decision changes (else §6.2 first).

*docs/RELEASING.md* — the version rule (:79-87: an ABI break is a major and a
SONAME bump; REQ-API-012 instead of REQ-API-008; 2.x stays
`libencedo-hem.so.2`); the examples' `v1.2.1` (:103-116, :137-139, :168-181)
→ `v2.0.0`; the final checklist (:142-161) gains the supported-firmware
statement, the migration notes, COVERAGE against the OAS, the physical
validation before the final tag, and the live CI job if STEP-M14-290 adds
one; the tool pin bump note (a major for encedo-hem-tool too).

*Others* — `tests/README.md` (:112-168: the virtual HEM how-to, the firmware
gate and its override, `EHEM_TEST_HOSTNAME`, serialisation, the disruptive
list with its current reasons — capacity, USB exposure, reboots — instead of
the 1.2.2 stall and UB); `examples/sign.c:19` ("a NIST key without the ExDSA
mode is its 406") → 400 / ARG; REQUIREMENTS-MANAGEMENT.md §8's source table
and precedence (an OAS row) if the decomposition commit did not already add
them; a sweep of `include/ehem/*.h` and `src/*.c` comments for leftover 1.2.2
statements (docs study list E: crypto.h, system.h, auth.h, keymgmt.h,
logger.h, `proto_system.c:127`, `keytype.c:9`, `proto_crypto.c:1274,1689`,
`proto_keymgmt.c:565`) — each removed or marked "(fw 1.2.2, history)".

*REQ-API-007* — the revised statement (complete at each release, the 2.0
surface): the docs_coverage gate green with every M14 symbol indexed and no
removed 1.x name left in the index (grep of the names REQ-API-012 lists);
the Conventions rewrite above; README to the 2.0 surface;
`examples/status.c` and `examples/sign.c` built against the 2.0 API
(`EHEM_BUILD_EXAMPLES`) and run on the virtual HEM (`status` under system
trust, `sign` with a temporary `EHEMTEST` key deleted afterwards), the
guide's "Examples and hem-tool" matching them — the every-ci.yml-leg proof
comes with the CI evidence (D27: when the user pushes, at the latest
STEP-M14-300); the migration notes complete (the header-diff script above).
`verifies:
REQ-API-007` stays on `tests/unit/check_docs_coverage.cmake` (CMake label
unit, `tests/unit/CMakeLists.txt:136-143`).

*Difference log* — no new probe; the log is linked from README, COVERAGE and
KNOWN-ISSUES, and its rows are re-read for anything a document should say.

*Size:* L.

**Definition of done**
- [x] COVERAGE.md rebuilt in the per-tag layout; the path-check script reports
      every OAS path present (89 / 89; output in the evidence); 57 paths
      BOUND with symbols and REQs, every other path with a disposition and a
      reason.
      — 2026-11-28: 89 / 89 paths, 94 / 94 operations, 0 problems; **56**
      paths BOUND (61 operations) with symbols and REQs, 4 UNBOUND-DELIBERATE,
      29 DEFERRED-BACKLOG, each with its reason / item. Count correction
      (reported to the lead): the planned 57 counted the bare
      `GET /api/crypto/random`, which no SDK call sends — dispositioned
      UNBOUND-DELIBERATE like the bare `logger/list` (evidence.notes).
- [x] KNOWN-ISSUES.md split and every entry re-checked as listed; the new
      1.3.1 entries written. — 2026-11-28 (evidence.notes).
- [x] API-GUIDE "(2.0)": the example fixed and compiled once in a scratch
      file; the sections listed rewritten; the header-diff script's output
      (v1.2.1 → HEAD) fully covered by "Migrating from 1.x" (evidence lists
      the script and its count).
      — 2026-11-28: both examples compile (gcc, clang, MinGW); header diff 83
      / 83 named (4 completed here); evidence.tests 2, 5.
- [x] README Status / Supported firmware / migration pointer / Documentation
      list / Layout updated; BACKLOG items refreshed; RELEASING version rule,
      examples and checklist updated; tests/README.md and examples/sign.c
      corrected. — 2026-11-28 (examples/sign.c:19 already read 400 / ARG; the
      example gains the firmware check).
- [x] ARCHITECTURE TLDR, §1, §2, §5, §6, §7, §9, §11 MFW and §12 updated;
      `git grep -n 'v1\.2\.2\|fw 1\.2\.2' include src docs README.md
      ARCHITECTURE.md` shows only lines marked as history.
      — 2026-11-28: §4 too; the grep lists 12 lines, each a dated history
      record, a marked history comment or the firmware-check refusal example
      (evidence.notes).
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green (docs_coverage,
      ascii_strings, the examples built); no code change beyond comments and
      the example; no removed 1.x symbol left in API-GUIDE (grep of the
      REQ-API-012 list, output in the evidence).
      — 2026-11-28: 51 / 51 on each of the four legs and ASan (re-run after
      the review fixes); code changes: examples/sign.c, comments in
      include/ehem/system.h, include/ehem/ehem.h and src/proto_keymgmt.c;
      removed names 0 outside the migration section.
- [x] `examples/status.c` and `examples/sign.c` run on the virtual HEM
      (`status` under system trust; `sign` with a temporary `EHEMTEST` key,
      deleted afterwards). — 2026-11-28, 01:44Z, `v1.3.1-sim` (evidence.tests 7).
- [x] REQ-API-007 criteria ticked with evidence (the every-ci.yml-leg part
      of the examples criterion with the CI run, at the latest at
      STEP-M14-300); the docs criteria other M14 REQs assign to this step
      ticked with evidence too — REQ-API-012 migration notes (re-checked at
      STEP-M14-300), REQ-OPS-007 / REQ-OPS-008 KNOWN-ISSUES "PQC endpoint
      response bugs" entries 1 / 2 closed, REQ-OPS-014 / REQ-OPS-015 /
      REQ-OPS-016 COVERAGE rows bound; TRACE regenerated.
      — Not ticked (2026-11-28): REQ-API-007 3 of its 4 2.0.0 criteria ticked
      (open: the every-ci.yml-leg build of the examples — with the CI run of
      the push, at the latest STEP-M14-300; the virtual-HEM run of that
      criterion is done); REQ-API-012 migration notes, REQ-API-013 header
      half, REQ-OPS-007 / -008 KNOWN-ISSUES and REQ-OPS-014 / -015 / -016
      COVERAGE criteria ticked; TRACE regeneration and REQ statuses are the
      lead's (not run here).
- [x] REQ-API-012 (carried from STEP-M14-020): the 'Migrating from 1.x' notes list every removal / rename / changed outcome of M14 (criterion 5), checked by the scripted header diff v1.2.1 vs the tree; ARCHITECTURE §4 and docs/RELEASING.md's version rule state the 2.x promise (no 'REQ-API-008' / '.so.1' left).
      — 2026-11-28: criterion 5 ticked in the REQ; ARCHITECTURE §4 and the RELEASING version rule rewritten — neither names REQ-API-008 or `.so.1` (RELEASING has no hit at all; ARCHITECTURE's hits are §11 milestone records).
- [x] REQ-API-013 (carried from STEP-M14-030): criterion 6's header half — no public header note names a 1.x status mapping (keymgmt.h, crypto.h, storage.h, system.h, auth.h; the list recorded in the REQ at STEP-M14-030) — swept once every binding step is done.
      — 2026-11-28: one leftover fixed (system.h shutdown 409); criterion ticked in the REQ (evidence.tests 4).
- [x] REQ-OPS-007 / 008 / 014 (carried from STEP-M14-220): KNOWN-ISSUES 'PQC endpoint response bugs' entries 1 and 2 closed as fixed in fw 1.3.1, and the docs/COVERAGE.md ML-KEM / ML-DSA / X-Wing rows. — 2026-11-28, criteria ticked in the three REQs.
- [x] REQ-OPS-015 / REQ-OPS-016 (carried from STEP-M14-230): docs/COVERAGE.md lists POST /api/crypto/hpke/seal and POST /api/crypto/hpke/open as bound (ehem_hpke_seal / ehem_hpke_open). — 2026-11-28, criteria ticked in both REQs.
