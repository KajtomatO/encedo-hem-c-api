---
id: STEP-M14-270
title: "Docs for 2.0.0 — COVERAGE.md rebuilt against the OAS 1.3.1 (89 paths / 94 operations), KNOWN-ISSUES swept (current vs fw 1.2.2 history), API-GUIDE 2.0 with complete migration notes, README, BACKLOG, the MFW re-sweep, ARCHITECTURE sections, RELEASING; REQ-API-007 re-proven"
milestone: M14
implements: ["REQ-API-007", "REQ-API-012", "REQ-API-013", "REQ-OPS-007", "REQ-OPS-008", "REQ-OPS-014", "REQ-OPS-015", "REQ-OPS-016"]
traces:
  architecture: ["ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#12-risks--open-questions"]
depends_on: ["STEP-M14-040", "STEP-M14-050", "STEP-M14-060", "STEP-M14-070", "STEP-M14-080", "STEP-M14-090", "STEP-M14-100", "STEP-M14-110", "STEP-M14-120", "STEP-M14-130", "STEP-M14-140", "STEP-M14-150", "STEP-M14-160", "STEP-M14-170", "STEP-M14-180", "STEP-M14-190", "STEP-M14-200", "STEP-M14-210", "STEP-M14-220", "STEP-M14-230", "STEP-M14-240", "STEP-M14-250", "STEP-M14-260"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] COVERAGE.md rebuilt in the per-tag layout; the path-check script reports
      every OAS path present (89 / 89; output in the evidence); 57 paths
      BOUND with symbols and REQs, every other path with a disposition and a
      reason.
- [ ] KNOWN-ISSUES.md split and every entry re-checked as listed; the new
      1.3.1 entries written.
- [ ] API-GUIDE "(2.0)": the example fixed and compiled once in a scratch
      file; the sections listed rewritten; the header-diff script's output
      (v1.2.1 → HEAD) fully covered by "Migrating from 1.x" (evidence lists
      the script and its count).
- [ ] README Status / Supported firmware / migration pointer / Documentation
      list / Layout updated; BACKLOG items refreshed; RELEASING version rule,
      examples and checklist updated; tests/README.md and examples/sign.c
      corrected.
- [ ] ARCHITECTURE TLDR, §1, §2, §5, §6, §7, §9, §11 MFW and §12 updated;
      `git grep -n 'v1\.2\.2\|fw 1\.2\.2' include src docs README.md
      ARCHITECTURE.md` shows only lines marked as history.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green (docs_coverage,
      ascii_strings, the examples built); no code change beyond comments and
      the example; no removed 1.x symbol left in API-GUIDE (grep of the
      REQ-API-012 list, output in the evidence).
- [ ] `examples/status.c` and `examples/sign.c` run on the virtual HEM
      (`status` under system trust; `sign` with a temporary `EHEMTEST` key,
      deleted afterwards).
- [ ] REQ-API-007 criteria ticked with evidence (the every-ci.yml-leg part
      of the examples criterion with the CI run, at the latest at
      STEP-M14-300); the docs criteria other M14 REQs assign to this step
      ticked with evidence too — REQ-API-012 migration notes (re-checked at
      STEP-M14-300), REQ-OPS-007 / REQ-OPS-008 KNOWN-ISSUES "PQC endpoint
      response bugs" entries 1 / 2 closed, REQ-OPS-014 / REQ-OPS-015 /
      REQ-OPS-016 COVERAGE rows bound; TRACE regenerated.
- [ ] REQ-API-012 (carried from STEP-M14-020): the 'Migrating from 1.x' notes list every removal / rename / changed outcome of M14 (criterion 5), checked by the scripted header diff v1.2.1 vs the tree; ARCHITECTURE §4 and docs/RELEASING.md's version rule state the 2.x promise (no 'REQ-API-008' / '.so.1' left).
- [ ] REQ-API-013 (carried from STEP-M14-030): criterion 6's header half — no public header note names a 1.x status mapping (keymgmt.h, crypto.h, storage.h, system.h, auth.h; the list recorded in the REQ at STEP-M14-030) — swept once every binding step is done.
- [ ] REQ-OPS-007 / 008 / 014 (carried from STEP-M14-220): KNOWN-ISSUES 'PQC endpoint response bugs' entries 1 and 2 closed as fixed in fw 1.3.1, and the docs/COVERAGE.md ML-KEM / ML-DSA / X-Wing rows.
- [ ] REQ-OPS-015 / REQ-OPS-016 (carried from STEP-M14-230): docs/COVERAGE.md lists POST /api/crypto/hpke/seal and POST /api/crypto/hpke/open as bound (ehem_hpke_seal / ehem_hpke_open).
