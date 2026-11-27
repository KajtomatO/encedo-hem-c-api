---
id: STEP-M14-210
title: "crypto/kdf and hmac/otp bindings — ehem_kdf (HKDF / SP 800-108 from a stored HMAC SHA2 key into a caller buffer) and ehem_otp_generate / ehem_otp_verify (HOTP / TOTP on a SHA1 key; match OK, mismatch VERIFY_FAILED), cross-checked live against locally known derived keys"
milestone: M14
implements: ["REQ-OPS-011", "REQ-OPS-012", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-120"]
evidence:
  commits: ["fec2cb9", "da026d8"]   # start; the implementation (crypto/kdf and hmac/otp bindings; cherry-picked from m14/210); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit (fake transport), KDF (`verifies: REQ-OPS-011`): new tests/unit/test_kdf.c 7/7 — test_kdf_hkdf_salt_info_body (`{\"kid\":…,\"alg\":\"HKDF\",\"len\":32,\"salt\":\"AQID\",\"info\":\"CgsM\"}` byte-exact on /api/crypto/kdf, the decoded 32 B in the 0xA5-prefilled buffer), test_kdf_sp800_and_omitted_fields (`{…,\"alg\":\"SP800-108\",\"len\":16,\"info\":\"CgsM\"}` — a non-NULL salt of length 0 sends no member; HKDF with neither → `{…,\"alg\":\"HKDF\",\"len\":128}`; the 6-byte info `encedo` sent beside a 128-byte salt; one acquisition for three calls), test_kdf_okm_shares_salt_info (fixer pass: an okm buffer holding the info or the salt sends them intact — `\"info\":\"QUJDREVGR0hJSktMTU5PUA==\"` — and receives the derived bytes; on a device 409 the shared info went out intact and the buffer is zero), test_kdf_arg_guards (NULL ctx / kid / alg / okm, 4- / 31- / 33-char kid, alg \"hkdf\" / \"SP800-56C\" / \"\" / \"HKDF \" / \"sp800-108\", okm_len 0 / 15 / 129, salt_len / info_len 129, NULL salt / info with a length, a salt with SP800-108, info \"encedo-x\" and \"encedo-\" (both algs), an http:// context → ARG / 0, zero requests, details asserted; the buffer all zero after every refusal — all okm_len bytes, the refused 15 / 129 included —, the NULL ctx included), test_kdf_okm_length_protocol (31 / 33 B for 32, 16 for 128, 33 for 16, missing / empty / non-base64 / numeric okm → PROTOCOL / 200; malformed and non-object → PROTOCOL / 0 naming the path; device_payload NULL, buffer all zero), test_kdf_device_statuses (400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE with http_status; an error body holding an okm not copied into device_payload; buffer all zero), test_kdf_after_get_no_second_token (get + kdf on one acquisition, 4 requests, the same Authorization value)."
    - "2026-11-27, unit (fake transport), OTP (`verifies: REQ-OPS-012`): new tests/unit/test_otp.c 9/9 — test_otp_generate_bodies (TOTP defaults → exactly `{\"kid\":…,\"mode\":\"TOTP\"}`; use_time + digits 8 + period 60 → `…,\"digits\":8,\"period\":60,\"time\":1111111109}`; time 0 sent; time 2^53 − 1 → `\"time\":9007199254740991`; HOTP `{…,\"mode\":\"HOTP\",\"counter\":0}` and `{…,\"digits\":8,\"counter\":42}`; reply `{code:\"04193056\", step:42}` → \"04193056\" / 42; a time without use_time not sent — TOTP exactly `{\"kid\":…,\"mode\":\"TOTP\"}`, HOTP `{…,\"counter\":1}`, neither refused; one acquisition for eight calls), test_otp_generate_bad_replies (wrong-length / non-digit / numeric / missing code; missing / −1 / 1.5 / \"5\" / null / 1e17 step; a step other than the request's — HOTP 5 → 4 / 6, counter 2^31 → 2147483647 / −2147483648, TOTP time 59 → 0 / 2, period 60 → 1; malformed / non-object → PROTOCOL, code[] all zero, *step 0, device_payload NULL), test_otp_verify_bodies_and_token_share (`…,\"code\":\"94287082\",\"window\":0}`, HOTP `…,\"counter\":5,\"code\":\"123456\",\"window\":1}`, window 10 + period 15 on the device clock; generate + 3 verifies on one token), test_otp_verify_results (true + step → OK / step; false (± step) → VERIFY_FAILED / 200 \"/api/crypto/hmac/otp: OTP code does not match within the window\"; {} / \"true\" / 1 / null / compute-shaped → PROTOCOL \"… no boolean 'verified'\"; true without, with a bad or with two steps → PROTOCOL \"… a match without exactly one integer 'step' >= 0\"; duplicated verified, trailing data, non-object, empty 200 → PROTOCOL; *step_out 0 on failure), test_otp_verify_step_window (a true outside the requested window → PROTOCOL / 200 \"… a match at a 'step' outside the requested window\", payload kept: HOTP 7 w1 6 / 9, w0 8, counter 2^31 → 2147483647, TOTP T ± 2 at w1, period 60, time 59 w2 → 4; inside → OK: 7, 8, 2^53 − 1, T ± 1, 0 / 3 (the lower edge clamped at 0); device clock unchecked), test_otp_arg_guards (the REQ's list, each guard on generate AND verify — window and code shape verify only — plus digits 1 / 9, counter UINT64_MAX and a 2^53 time without use_time on both, window 1000, \"\", \"-12345\", malformed kid, NULLs, http:// → ARG / 0, zero requests; generate's code[] zeroed), test_otp_device_statuses (400 / 403 / 404 / 406 / 500 on both calls, *step reset to 9 before each call; a 409 on HOTP and on TOTP with time → STATE with the table's detail, the verify body kept as payload), test_otp_device_clock_409 (a route 409 on a device-clock TOTP → STATE / 409 with the clock detail on both calls; a login-challenge 409 on the same TOTP keeps the auth layer's detail), test_json_status_route_status (`verifies: REQ-API-013`: the internal ehem_proto_request_json_status reports 200 for an empty and for a malformed 2xx (PROTOCOL), 409, 200, and 0 for a login-challenge 409). tests/unit/test_json.c 10/10 — new test_add_uint53_exact (0, 42, 2^31, 10^15, 4503599627370497, 2^53 − 2, 2^53 − 1 printed exactly by both prints and read back equal; 2^53, UINT64_MAX, NULLs refused)."
    - "2026-11-27, unit, the reference helpers (`supports: REQ-OPS-011, REQ-OPS-012`): new tests/unit/test_otp_ref.c 4/4 on wolfSSL 5.6.6, OpenSSL 3.0.13 (gcc and clang) and under ASan — ref_hmac on RFC 2202 / 4231 test case 1 (HMAC-SHA-1 / 256 / 384 / 512) and the RFC 4226 Appendix D HMAC of count 0; ref_hotp on RFC 4226 Appendix D (755224 … 520489); ref_totp on all 18 RFC 6238 Appendix B rows (SHA-1 / 256 / 512, T = 59 → 94287082, steps asserted); ref_sp800_108_counter on fixed vectors computed with Python's hashlib / hmac (SHA-256 40 B, SHA-384 16 B without info, SHA-512 128 B), the first block equal to one ref_hmac over [1]32 ‖ info ‖ [256]32, and on OpenSSL equal to the library's KBKDF (counter mode, label ‖ 0x00 ‖ context) at 16 / 32 / 33 / 64 / 128 B for SHA-256 / 384 / 512 (wolfSSL: the CRYPTO_REF_UNSUPPORTED skip printed). tests_backend_free green (kdf_ref.c includes no backend header)."
    - "2026-11-27, unit, REQ-API-014 / REQ-API-004: tests/unit/test_secret_wire.c 21/21 — new test_wire_kdf (the okm marker as reply: success, malformed, refused base64, device 409 with the secret in the body; the caller buffer the marker on success, all zero otherwise), test_wire_otp_generate (an 8-digit code marker from the reply bytes; code[] all zero on failure), test_wire_otp_verify (the code sent as request marker, plain reply with the payload kept): no released or realloc-moved block holds a marker or the bearer's signature segment. tests/unit/test_arg_refusal.c 8/8 — test_crypto_refusals gains ehem_kdf (NULL kid, alg \"hkdf\"), ehem_otp_generate (NULL params), ehem_otp_verify (NULL code, window 11): ARG / 0, no payload, the call's own detail, nothing sent."
    - "2026-11-27, mutation check (scratch copy rsynced from the worktree, scratchpad step-m14-210/mut/mutation.log + mutation2.log; test_kdf / test_otp / test_otp_ref / test_secret_wire / test_json rebuilt per mutant): 23 mutants, 23 killed — kdf: no zeroize at entry, no wipe after a short / long decode, reply without EHEM_PROTO_SECRET, tree freed unwiped, no reserved-prefix check, salt allowed with SP800-108; otp: window 0 omitted, time through add_int64, true accepted without step, tolerant (non-strict) parse, duplicated verified accepted, clock detail keyed on ehem_last_error()->http_status (the login-409 leg kills it), generate tree / body tree freed unwiped, generate reply without the flag, code[] not zeroed at entry, no time-without-use_time check, a fractional step accepted; kdf_ref: L in bytes, no 0x7f mask; uint53: last digit dropped. The restored source passes all five. Fixer pass (scratchpad step-m14-210/fix/mutation3.log; test_kdf / test_otp / test_secret_wire / test_arg_refusal / test_defrag per mutant): 14 mutants, 14 killed — otp: generate reply step unchecked, verify window unchecked, its upper / its lower bound unchecked, the TOTP lower edge not clamped at 0, the default period 60, the period ignored, a device-clock TOTP checked as time 0, a time-without-use_time refusal back, a time sent without use_time; kdf: okm zeroed at entry again (the aliasing case), no wipe on failure, no wipe on an argument failure; proto_common: the empty-2xx status not reported. Two first-pass mutants targeted code the fixer removed or moved (\"no time-without-use_time check\", \"no zeroize at entry\"); their successors are in this list."
    - "2026-11-27, verification matrix (scratchpad step-m14-210/ci.log, ci_openssl.log, asan.log): `./dev ci` — gcc 47/47, clang 47/47; `./dev ci --openssl` (system OpenSSL 3.0.13) — gcc 47/47, clang 47/47; `./dev test asan` 47/47, no AddressSanitizer / LeakSanitizer / UBSan report (re-run green after the fixer pass, 2026-11-27 18:02 local: scratchpad step-m14-210/fix/ci.log, ci_openssl.log, asan.log — the same counts, every gate Passed, 0 warning lines); on every leg export_symbols (baseline + ehem_kdf, ehem_otp_generate, ehem_otp_verify), public_headers_dep_free, docs_coverage (all 266 public symbols indexed), ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed; 0 warning lines. MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` clean (scratchpad step-m14-210/mingw.log, 16/16; after the fixer pass step-m14-210/fix/mingw.log 16/16 plus src/proto_common.h alone): src/proto_crypto.c, proto_common.c, json.c; include/ehem/crypto.h, src/json.h and tests/support/kdf_ref.h alone; tests/support/kdf_ref.c, crypto_ref_wolfssl.c, crypto_ref_openssl.c (the step-m14-050 MinGW header copies); tests/unit/test_kdf.c, test_otp.c, test_otp_ref.c, test_arg_refusal.c, test_json.c, tests/integration/test_kdf_live.c, test_otp_live.c (cmocka.h from step-m14-050/mingw-hdr). test_secret_wire.c is Linux-only (--wrap, malloc.h) and not cross-checked. No GCC 16 / clang 21 on the host: reviewed by hand for the known gotchas (no %zu / %lld in a printf-style SDK call — the uint53 digits are built by hand; every struct passed by const pointer zeroed or fully assigned first; no char[N] initialised with N chars)."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, every run under the hem.lock; scratchpad step-m14-210/live/): test_kdf_live 4/4 alone on the gcc / wolfSSL build (14:54-14:55Z) and the OpenSSL 3.0.13 build (15:25-15:26Z) — test_sp800_108_equals_device_hmac (len 32 EQUALS ehem_hmac([1]32 ‖ info ‖ [256]32) on a created SHA2-256 key; len 64 = K(1) ‖ K(2) with L = 512), test_derived_sha2_256_byteexact / _512_byteexact (keys derived with a fresh random hkdf_salt from a device CURVE25519 key and a local X25519 key, KID = SHA-1 of the local secret; HKDF salt+info len 42, no salt len 128, neither len 32, SP800-108 len 16 / 32 / 128 and no-info len 48 — 15 EQUALS lines, no DIFFERS, on each backend), test_kdf_refusals (SHA3-256 → ARG / 400, SHA1 → ARG / 400, a deleted kid → NOT_FOUND / 404, okm all zero); test_otp_live 3/3 alone on both builds (14:55-14:56Z, 15:26-15:27Z) — test_otp_generate_byteexact (HOTP 0..3 × 6 / 8 digits, TOTP 59 / 1111111109 × 6 / 8 digits × period 30 / 60: 16 code + step matches against RFC 4226 / 6238 over the locally known seed), test_otp_verify_windows (generated → OK twice with the same step — no replay state; wrong → VERIFY_FAILED / 200; T + 1 → VERIFY_FAILED at window 0, OK / T + 1 at window 1; T − 1 at window 1 → OK / T − 1; HOTP counter + 1 at window 1 → OK / 11; counter + 2 → VERIFY_FAILED; 8-digit TOTP → OK / 0), test_otp_refusals (HMAC SHA2-256 key → ARG / 400 on both calls; deleted kid → NOT_FOUND / 404). Device-clock probe (scratch program, public API, 14:57Z): TOTP without time → step = floor(local now / 30), verify on the clock OK — the clock is set on this module. Full suite `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (wolfSSL, 15:03-15:14Z, live/it_wolfssl.log) and `… --virtual --openssl` (15:14-15:24Z, live/it_openssl.log), 25 binaries each: 21 pass / 4 fail on both — test_kdf_live and test_otp_live pass; the four failing binaries fail at exactly the lines of the STEP-M14-120 / -190 / -250 runs (update_import:165/178/207, wrap:129/153/246, logger:52, ecdh:124/161/195 — STEP-M14-110 / -070 / -180 / -170); no binary that passed before fails. Residue: a read-only list (15:27Z) — total 2, no EHEMTEST key. No disruptive test (the DoD asks for none); no wipe / init (L14). Fixer pass (scratchpad step-m14-210/live/fix_*.log, every run under the hem.lock): a scratch probe through the SDK before the step check (15:53Z, step_probe_pre.log) — HOTP at counters 2^31 − 1, 2^31, 2^32 + 5, 2^52 + 1, 2^53 − 2, 2^53 − 1 and TOTP at T = 2^31 − 1 / 2^31: the sim returns every step exactly, codes equal the local ones; test_otp_live 4/4 alone on wolfSSL (16:03-16:04Z) and OpenSSL (16:05-16:06Z) with the new test_otp_large_steps (22 `==` lines, no `!=`, the 12 large-step calls EHEM_OK with the exact step); test_kdf_live 4/4 alone on both (16:04-16:05Z, 16:06-16:07Z; 15 EQUALS, no DIFFERS each); full `EHEM_TEST_REPEAT=1 ./dev test it --virtual` (wolfSSL, 16:07-16:18Z, fix_it_wolfssl.log): 20 pass / 5 fail — test_kdf_live and test_otp_live green; four failures at the known lines (update_import:165/178/207, wrap:129/153/246, logger:52, ecdh:124/161/195), plus test_ext_login_live:331 (the tampered-signature leg answered 200): not this step's — the same test built from HEAD (git archive, scratch) passed at 16:21Z and the worktree build passed twice alone at 16:21-16:22Z; the leg flips the HS256 signature's last base64url char 'A' → 'B', which changes only padding bits (a no-op on a lenient decoder) whenever that char is 'A' (p = 1/16 per run) — reported to the lead (STEP-M14-150's test). No OpenSSL full leg in the fixer pass (the change set is backend-free; both live binaries ran alone on OpenSSL). Residue: read-only list 16:22Z — total 2, no EHEMTEST key (`deleted` 1066)."
  notes: "Code (src/proto_crypto.c — a new section at the end, not a new src/proto_kdf.c: ARCHITECTURE §6 keeps one module per API group, and the section reuses add_b64_field / HKDF_RESERVED_PREFIX; file header `implements:` + REQ-OPS-011 / 012 and the REQ-API-014 list gains kdf / otp): ehem_kdf — a static kdf_run does the work and never clears okm; ehem_kdf wipes all okm_len bytes once on the way out of every failure (an argument error and a NULL ctx included), so okm is first written after salt / info went into the body — a buffer shared with either is safe (the first pass zeroed at entry, which sent all-zero info for an aliased buffer); bare ARG only for a NULL ctx, then ehem_ctx_clear_error and the D8 guards (two literals, 16..128, salt / info ≤ 128 with no NULL behind a length, no salt with SP800-108, the reserved info prefix), body {kid, alg, len[, salt][, info]} printed plainly (salt / info are not secret), reply through EHEM_PROTO_SECRET, `okm` decoded straight into the caller buffer capped at okm_len and accepted only at exactly okm_len (else wiped + PROTOCOL / 200), tree freed secret. ehem_otp_generate / ehem_otp_verify — shared otp_check (mode, digits 0/6/8, TOTP period 0 or 15..300 and no counter, HOTP no period / use_time, time ≤ 2^53 − 1, counter ≤ 2^53 − 1 — a time without use_time is not refused: not sent, as REQ-OPS-012 states) and otp_body ({kid, mode[, digits][, period][, time][, counter]} + {code, window}; built / printed / freed through the secret helpers); generate: code[] zeroed and *step 0 at entry, EHEM_PROTO_SECRET reply via the new internal ehem_proto_request_json_status, code exactly the effective digits, step an integer 0..2^53 − 1 and the one the request names — the HOTP counter, the TOTP T = time / period with use_time (otp_step_range; else PROTOCOL / 200); verify: the code checked locally (exactly the effective digits), window ≤ 10 always sent, reply via ehem_proto_request_any_2xx (route status + plain reply, payload kept as ehem_hmac_verify), strict one-object parse, one boolean `verified`, `true` needs exactly one integer `step` (fail closed) inside the requested window when the request names the step (HOTP counter .. counter + window, TOTP with time T − window (not below 0) .. T + window; else PROTOCOL / 200, payload kept), false → VERIFY_FAILED / 200 with the REQ's detail; otp_state_detail adds the clock detail to a route 409 of a device-clock TOTP only (keyed on the route's reply status, so a login-challenge 409 keeps its own detail; a verify payload is copied before ehem_ctx_fail frees it). Internal additions beyond the Notes: (1) src/json.c / json.h ehem_json_add_uint53 + EHEM_JSON_UINT53_MAX — the Notes' premise that ehem_json_add_int64 is exact below 2^53 (json.h:102) is false: cJSON keeps 15 significant digits whenever they read back within its relative tolerance, so 2^53 − 1 went out as 9.00719925474099e+15 (= 2^53 − 2) — found by test_otp_generate_bodies; the OTP time / counter use the raw-digit builder (the secret print sizes cJSON_Raw already), the json.h comment on add_int64 now states its real range (exact below 10^15; the SDK's other callers send timestamps / sizes / counts far below); (2) src/proto_common.c / .h ehem_proto_request_json_status (ehem_proto_request_json_flags now calls it) — the route-status key for the clock detail that proto_common.h asks bindings to use; request_raw now reports the status of an empty 2xx too (it did only for empty_2xx_ok), so the proto_common.h contract (\"its 2xx, also when the body is empty or fails to parse\") holds. Header (include/ehem/crypto.h): a new banner section after wrap / unwrap (`implements: REQ-OPS-011, REQ-OPS-012`; the file header list too): EHEM_KDF_ALG_HKDF / _SP800_108 (both formulas, the key-type hash), EHEM_KDF_LEN_MIN / _MAX, ehem_kdf (keys, salt / info rules, the okm contract, scope, the status table, the ARG list), ehem_otp_mode, ehem_otp_params (member rules, no abi_size — zero it), EHEM_OTP_CODE_SIZE, EHEM_OTP_WINDOW_MAX, ehem_otp_generate (body, reply checks, zeroing, statuses incl. the clock detail, the ARG list) and ehem_otp_verify (window semantics, the fail-closed result, REPLAY PROTECTION IS THE HOST'S — store the step, refuse a step not larger, resync HOTP from step_out). Fixer pass (2026-11-27, review findings): (F1) the first pass refused a nonzero `time` without `use_time` (not in REQ-OPS-012's pre-validation list; the statement says the time is then omitted and the device clock used) — removed, the approved REQ followed (a TOTP with use_time 0 sends no time, a HOTP ignores it; the 2^53 range check stays in either mode as the REQ lists it); the header member doc and the tests changed to match; (F2) so the evidence note about the deviation is gone; (F3) the period-14 and HOTP-use_time guards (and digits 1 / 9, counter UINT64_MAX) now run on verify too; (F4) an okm_len larger than the caller's buffer overflows it, because REQ-OPS-011 makes every failure zero okm[0 .. okm_len) — kept as the approved REQ states it, the header and API-GUIDE now say so plainly (okm must hold okm_len bytes whatever the length, a refused one included; never pass a length larger than the buffer); leaving an out-of-range buffer untouched would change the REQ's meaning (§6.1) — for the lead / user; (F5) okm aliasing fixed (above), documented, unit-tested; (F6) the reply step: the reviewer's %1.15g premise does not hold for the firmware as built — its cJSON.h defines PRINT_ONLY_INTEGERS_NO_FLOAT_OR_DOUBLE, so any step above INT_MAX is printed as `(int)d` (worse: from 2^31, not 2^52); the sim prints every step exactly (probe and test_otp_large_steps); the SDK now checks the reply step against the request (generate: equal; verify: in the window) and fails closed — the difference log has the row; (F7) expect_status resets *step before each call; (F8) the misleading \"time is sent only with use_time\" detail is gone with F1 (the reviewer's extra HOTP time refusal is not in the REQ's list — not added); (F9) request_raw reports an empty 2xx's status (above), test_json_status_route_status pins it. One header comment first contained an unbalanced '[' (\"okm[0 .. okm_len)\"); CMake's file(STRINGS) list then merges every following line into one element, so check_docs_coverage.cmake silently stopped checking the rest of crypto.h (236 instead of 266 symbols, the OTP ones unseen) — reworded; the gate itself is unchanged (an observation for the lead: a gate hardening would read the header with file(READ) and neutralise brackets first). Test support: crypto_ref.h — REF_SHA1 appended to ref_hash, ref_hash_len (defined in kdf_ref.c), ref_hmac (wolfSSL wc_Hmac* via a shared wc_type_of that ref_hkdf uses too; OpenSSL EVP_MAC \"HMAC\"), ref_kbkdf_counter_hmac (OpenSSL EVP_KDF \"KBKDF\" counter mode; wolfSSL → CRYPTO_REF_UNSUPPORTED — it has no SP 800-108); new backend-free tests/support/kdf_ref.h / kdf_ref.c (ref_sp800_108_counter, ref_hotp, ref_totp) built into ehem_test_support with crypto_ref. Tests: new tests/unit/test_kdf.c, test_otp.c, test_otp_ref.c (registered in tests/unit/CMakeLists.txt); test_secret_wire.c + 3 cases (digit-string markers, SECRET_REQ_DIGITS / SECRET_RSP_DIGITS); test_arg_refusal.c + 5 refusals; test_json.c + test_add_uint53_exact; new tests/integration/test_kdf_live.c and test_otp_live.c (internal-linking like test_derive_live, registered in tests/integration/CMakeLists.txt). Docs: docs/API-GUIDE.md — two module rows (ehem_kdf + its four macros; the OTP calls, struct, enum values and two macros, with the replay duty), the verify-calls paragraph gains ehem_otp_verify, the detail paragraph the OTP clock 409, Memory and ownership the kdf / otp replies (and the verify code); exports_baseline_2.0.txt + ehem_kdf, ehem_otp_generate, ehem_otp_verify (sorted). Difference log: four rows (kdf served and byte-exact, kdf key rules / 404, otp served and byte-exact with the window edges, the device-clock probe) and the run section; the sim follows the OAS everywhere checked — no SP 800-108 deviation. Cross-repo (record only): encedo-pkcs11 can map CKM_SP800_108_COUNTER_KDF (counter mode, HMAC PRF; the caller builds Label ‖ 0x00 ‖ Context and the device appends [L]32) and HOTP / TOTP mechanisms on these bindings later. Lead notes honoured: workplan/doing/STEP-M14-110-*.md not touched; secret path of STEP-M14-190 used from the first commit; EHEM_HKDF_SALT_MAX / EHEM_HKDF_CTX_MAX reused (no EHEM_KDF_SALT_MAX / _INFO_MAX); EHEM_KDF_LEN_* kept apart from REQ-OPS-013's; ehem_key_derive (STEP-M14-120) gives the locally known keys. Left for the lead: TRACE regeneration (not run; a summary-only run of scripts/trace/trace_gen.py was refused by this session's permission classifier, so the tag summary is unchecked), REQ statuses, commits; the physical criteria (STEP-M14-310: the SP 800-108 / HKDF and HOTP / TOTP cross-checks on hardware, the device-clock step after a check-in); the device-clock 409 itself (not provokable without a wipe — L14); docs/COVERAGE.md rows (STEP-M14-270). No disruptive test, no wipe / init."
reopened: []
cancelled: null
---

**Goal:** two new bindings (D24, D25). `ehem_kdf` derives `okm_len`
(16..128) bytes from a stored HMAC SHA2-256 / 384 / 512 key with HKDF or the
SP 800-108 counter-mode KDF and writes them into the caller's buffer
(zeroized on failure). `ehem_otp_generate` returns a HOTP / TOTP code and its
step from a stored SHA1 key; `ehem_otp_verify` checks a code inside an
explicit window and returns EHEM_OK for a match (with the matching step) and
EHEM_ERR_VERIFY_FAILED otherwise. Both are proven byte for byte on the
virtual HEM against keys whose secrets the test knows, because they were
derived through `keymgmt/derive` (STEP-M14-120) from an ECDH with a local
peer.

**Notes:**

*Device facts* —
- `POST /api/crypto/kdf` (OAS 6739-6870; CryptoKdfRequest / Reply
  12364-12417; firmware `api_crypto.c:3079-3298`, `crypto.c:1667-1745`):
  `kid` = an HMAC SHA2-256 / 384 / 512 key (the PRF hash is the key type's;
  SHA3, SHA1 and other keys → 400 after the lookup); `alg` `HKDF` | `SP800-108`
  (NIST SP 800-108r1 counter mode, K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32), L =
  len × 8, big-endian); `len` 16..128; `salt` 1..128 B, HKDF only (with
  SP800-108 → 400); `info` 1..128 B, the reserved `encedo-` prefix → 400 (OAS
  385-387). Reply `{okm}`. 404 not found; 406 KDF failure (output zeroed); 409
  FLS / not initialised / busy / repository (OAS 6822-6860). Scope
  `keymgmt:use:<kid>` exact, role M refused, HTTPS only (OAS 6752-6758).
- `POST /api/crypto/hmac/otp` (OAS 5572-5733; CryptoHmacOtpRequest / Reply
  11808-11886; `api_crypto.c:3299-3580`): a stored `SHA1` key (20-byte seed,
  created or derived); `mode` `TOTP` | `HOTP`; `digits` 6 | 8 (default 6);
  `period` 15..300, TOTP only (default 30); `time` 0..2^53−1, TOTP only
  (absent = the device clock, 409 when it is not set); `counter` HOTP only and
  required; `code` = verify mode, exactly `digits` decimal digits; `window`
  0..10, verify only (default 1; TOTP T ± w, HOTP look-ahead). Reply: compute
  `{code, step}`; verify `{verified[, step]}` (step only when true). The
  device keeps no replay state — the host stores the step and refuses one not
  larger than the last accepted (OAS 5578-5583).

*Public API (D24, D25)* — `include/ehem/crypto.h`:
- KDF: `#define EHEM_KDF_ALG_HKDF "HKDF"`, `EHEM_KDF_ALG_SP800_108
  "SP800-108"`, `EHEM_KDF_LEN_MIN 16`, `EHEM_KDF_LEN_MAX 128`; the salt /
  info caps are STEP-M14-060's shared `EHEM_HKDF_SALT_MAX` /
  `EHEM_HKDF_CTX_MAX` (128 each, REQ-OPS-006);
  `EHEM_API ehem_rc ehem_kdf(ehem_ctx *ctx, const char *kid, const char *alg,
  const uint8_t *salt, size_t salt_len, const uint8_t *info, size_t info_len,
  uint8_t *okm, size_t okm_len);`
- OTP: `typedef enum ehem_otp_mode { EHEM_OTP_TOTP = 0, EHEM_OTP_HOTP = 1 }
  ehem_otp_mode;` `typedef struct ehem_otp_params { ehem_otp_mode mode;
  unsigned digits; /* 0 = device default 6; else 6 or 8 */ unsigned period;
  /* TOTP: 0 = device default 30; else 15..300 */ int use_time; /* TOTP:
  nonzero = send `time`, 0 = the device clock */ uint64_t time; uint64_t
  counter; /* HOTP */ } ehem_otp_params;` (no abi_size, like
  `ehem_key_create_params`; frozen with the 2.0 baseline);
  `#define EHEM_OTP_CODE_SIZE 9`, `#define EHEM_OTP_WINDOW_MAX 10`;
  `EHEM_API ehem_rc ehem_otp_generate(ehem_ctx *ctx, const char *kid, const
  ehem_otp_params *p, char code[EHEM_OTP_CODE_SIZE], uint64_t *step);`
  `EHEM_API ehem_rc ehem_otp_verify(ehem_ctx *ctx, const char *kid, const
  ehem_otp_params *p, const char *code, unsigned window, uint64_t
  *step_out /* the matching step, may be NULL */);` — `window` is always
  sent, 0 = the exact step (the device default of 1 is not relied on).

*Code* — `src/proto_crypto.c` (new section, or a new `src/proto_kdf.c`
added to the library sources):
- `ehem_kdf`: ARG with no I/O for NULL ctx / kid / alg / okm, a malformed
  kid, an alg other than the two literals, okm_len outside 16..128, a salt
  with SP800-108, a NULL salt / info with a length, salt or info over 128 B,
  an info whose first 7 bytes are `encedo-` (the STEP-M14-060 check). Body
  `{kid, alg, len, salt?, info?}` (a zero length omits the member). `okm` must
  decode to exactly okm_len bytes (else PROTOCOL); `okm` is zeroized on every
  failure path. `implements: REQ-OPS-011`.
- `ehem_otp_generate` / `_verify`: ARG with no I/O for a mode outside the
  enum, digits not 0 / 6 / 8, period not 0 and outside 15..300, a period or
  use_time with HOTP, a nonzero counter with TOTP, time or counter over
  2^53−1, window over 10, a code that is not exactly `digits` (0 → 6) decimal
  digits, NULL arguments. Body `{kid, mode, digits?, period?, time?,
  counter?}` plus `{code, window}` for verify; numbers through
  `ehem_json_add_int64` (exact below 2^53, `src/json.h:102`). Generate: `code`
  (exactly `digits` digits) and `step` (≥ 0) required, else PROTOCOL; the code
  buffer zeroized on failure. Verify: `verified` true → EHEM_OK and
  `*step_out` (step required then); false → EHEM_ERR_VERIFY_FAILED, http_status
  200, detail "OTP code does not match within the window"; missing or
  non-boolean → PROTOCOL (fail closed, like STEP-M14-040). 409 → STATE, on a
  device-clock TOTP with the detail "… or the device clock is not set: run
  ehem_system_checkin or pass a time". `implements: REQ-OPS-012`.
- Both bindings: scope `keymgmt:use:<kid>` as sent; okm and OTP codes are
  secret responses under REQ-API-014 (STEP-M14-190's path and its
  `test_secret_wire` cases if done, else its retrofit list); crypto.h header
  `implements:` list gains REQ-OPS-011 / 012.

*Test support (crypto_ref)* — `tests/support/crypto_ref.h`,
`crypto_ref_wolfssl.c`, `crypto_ref_openssl.c`: `ref_hash` gains `REF_SHA1`
and `int ref_hmac(ref_hash h, const uint8_t *key, size_t key_len, const
uint8_t *msg, size_t msg_len, uint8_t *out)` (SHA1 / 256 / 384 / 512;
wolfSSL `wc_HmacSetKey(WC_SHA, …)`, OpenSSL `EVP_MAC` "HMAC") unless
STEP-M14-120 already added it; `CRYPTO_REF_UNSUPPORTED` where a backend lacks
HMAC-SHA1. Backend-free test helpers (no crypto header, e.g.
`tests/support/kdf_ref.h`): SP 800-108 counter mode and RFC 4226 dynamic
truncation on `ref_hmac`. Self-check `tests/unit/test_otp_ref.c` (a
`supports:`-tagged helper test, not a `verifies:` one): RFC 4226 Appendix D
(seed `12345678901234567890`, counters 0..9 → 755224, 287082, …) and RFC 6238
Appendix B SHA1 rows (T = 59 → 94287082, 8 digits) — the helper is proven
offline before it judges the device. The tests_backend_free gate keeps crypto
headers inside `crypto_ref_*.c`.

*Unit tests* — new `tests/unit/test_kdf.c` (`verifies: REQ-OPS-011`):
byte-exact bodies for HKDF with salt + info and for SP800-108 with info only;
every guard above (also `alg` "hkdf" / "SP800-56C" / "") with
`fake_transport_request_count() == 0` (`encedo` 6 B info sent); okm one byte
short, one byte long or missing → PROTOCOL; 400 → ARG, 403 → SCOPE_DENIED,
404 → NOT_FOUND, 406 → DEVICE, 409 → STATE with http_status — the
0xA5-prefilled `okm` all zero in every failure case; after `ehem_key_get` on
the same kid no second token acquisition (request count). New
`tests/unit/test_otp.c` (`verifies: REQ-OPS-012`): TOTP / HOTP compute and
verify bodies byte-exact (TOTP defaults → exactly `{kid, mode}`; `use_time`
+ digits 8 + period 60 add those fields; HOTP → `{kid, mode, counter}`),
`window: 0` sent; every guard with zero transport calls; reply decode
(`{code:"04193056", step:42}` keeps the leading zero); a code of the wrong
length or with a non-digit, or a missing `step` → PROTOCOL with `code[]` all
zero; verify true → OK + step, false → VERIFY_FAILED (http_status 200),
`{}` / `"true"` string / number / true without `step` → PROTOCOL; 409 on a
device-clock TOTP → STATE with the clock detail; 400 / 403 / 404 / 406 →
ARG / SCOPE_DENIED / NOT_FOUND / DEVICE.

*Live tests (virtual HEM, EHEMTEST keys; registered like `test_ecdh_live`,
internal link for crypto_ref)* —
- new `tests/integration/test_kdf_live.c` (`verifies: REQ-OPS-011`):
  (a) on a created SHA2-256 key, the first 32-byte SP800-108 block equals
  `ehem_hmac(kid, [1]32 ‖ info ‖ [256]32)` on the same key — a device-internal
  cross-check needing no key knowledge; (b) a SHA2-256 and a SHA2-512 key,
  each derived with `ehem_key_derive` from a CURVE25519 parent and a local
  X25519 peer (secret = `ref_hkdf(REF_SHA512, Z, salt,
  "encedo-derive:v1:sha2-256", 32)` / `…:sha2-512", 64)`, OAS 5155-5162):
  HKDF outputs with and without salt and SP800-108 outputs at len 16, 32
  and the multi-block 128 equal the local computations; (c) a SHA3-256 key →
  ARG with http_status 400; an unknown kid → NOT_FOUND, http_status 404.
- new `tests/integration/test_otp_live.c` (`verifies: REQ-OPS-012`): a SHA1
  key derived the same way (seed = `ref_hkdf(REF_SHA512, Z, salt,
  "encedo-derive:v1:sha1", 20)`); HOTP at counters 0..3 and TOTP at fixed times
  (59, 1111111109) with 6 and 8 digits and periods 30 / 60 equal the local RFC
  4226 / 6238 values; verify: a generated code → OK with the same step; a
  wrong code → VERIFY_FAILED; a TOTP code one step off with window 0 →
  VERIFY_FAILED, with window 1 → OK; a HOTP code for counter + 1 with
  window 1 → OK and step counter + 1, the code of counter + 2 with window 1
  → VERIFY_FAILED; an HMAC SHA2-256 key → ARG, http_status 400. TOTP on the
  device clock stays out of the virtual-HEM suite (its clock depends on a
  check-in; REQ-OPS-012) — it is a STEP-M14-310 criterion.
- Both derive with a fresh random `hkdf_salt` per run (local RNG), so a key
  left by an aborted run cannot answer 409 (deriving the same key twice → 409,
  OAS 5170-5171); keys tracked and swept per REQ-TEST-003.

*Docs* — API-GUIDE `<ehem/crypto.h>` rows: `ehem_kdf`, `EHEM_KDF_ALG_HKDF`,
`EHEM_KDF_ALG_SP800_108`, `EHEM_KDF_LEN_MIN`, `EHEM_KDF_LEN_MAX`,
`ehem_otp_generate`,
`ehem_otp_verify`, `ehem_otp_params`, `ehem_otp_mode` (`EHEM_OTP_TOTP` /
`EHEM_OTP_HOTP`), `EHEM_OTP_CODE_SIZE`, `EHEM_OTP_WINDOW_MAX` (the
docs_coverage gate demands each). The OTP doc states the host's replay duty.

*Exports* — append `ehem_kdf`, `ehem_otp_generate`, `ehem_otp_verify` to
`exports_baseline_2.0.txt`.

*Difference log* — kdf and otp served by `v1.3.1-sim`; the sim's TOTP on the
device clock (RTC set or 409 — one manual probe, not a suite assertion); any
deviation of the SP 800-108 output.

*Cross-repo* — encedo-pkcs11 can map `CKM_SP800_108_COUNTER_KDF` and
HOTP/TOTP-based mechanisms later; record only.

*Size:* M.

**Definition of done**
- [x] `ehem_kdf` with its macros; `test_kdf.c` green — bodies, guards with
      zero transport calls, okm-length PROTOCOL with the buffer zeroed, status
      mapping (`verifies: REQ-OPS-011`).
      — 2026-11-27: test_kdf 7/7 on every leg after the fixer pass
      (evidence.tests 1).
- [x] `ehem_otp_generate` / `ehem_otp_verify` with `ehem_otp_params`,
      `ehem_otp_mode` and the macros; `test_otp.c` green — bodies, guards,
      verified true / false / malformed (`verifies: REQ-OPS-012`).
      — 2026-11-27: test_otp 9/9 on every leg after the fixer pass; the
      exact 2^53 − 1 body needed the new ehem_json_add_uint53 (test_json
      10/10).
- [x] crypto_ref `ref_hmac` (SHA1 … SHA512) on both backends; the SP 800-108
      and HOTP helpers; `test_otp_ref.c` green on the RFC 4226 Appendix D and
      RFC 6238 Appendix B vectors; tests_backend_free gate green.
      — 2026-11-27: test_otp_ref 4/4 on wolfSSL and OpenSSL (plus fixed
      SP 800-108 vectors and OpenSSL's KBKDF); tests_backend_free Passed.
- [x] `implements: REQ-OPS-011 / REQ-OPS-012` tags; crypto.h docs incl. the
      replay duty; `exports_baseline_2.0.txt` gains the three names.
      — 2026-11-27: crypto.h file header + section banner, proto_crypto.c
      header + per-binding tags; "REPLAY PROTECTION IS THE HOST'S" at
      ehem_otp_verify; export_symbols Passed with the three names.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for the
      changed `src/` files.
      — 2026-11-27: 47/47 on gcc, clang, OpenSSL gcc / clang and ASan, the
      seven gates Passed, 0 warnings; MinGW 16/16 clean (evidence.tests 6);
      all of it again after the fixer pass (MinGW plus proto_common.h).
- [x] `./dev test it --virtual` (serialised), both backends:
      `test_kdf_live` and `test_otp_live` green — byte-exact against the
      locally known derived keys (SHA2-256, SHA2-512, SHA1), the SP800-108 /
      `ehem_hmac` cross-check, the SHA3 / SHA2 400s, the unknown-kid 404, the
      verify window edges.
      — 2026-11-27: both binaries green alone and in both full legs (21 / 4
      of 25 each, the four failures the known pre-existing ones);
      evidence.tests 7. Fixer pass: both green again alone on both
      backends (test_otp_live 4/4 with test_otp_large_steps) and in a
      full wolfSSL leg (the extra test_ext_login_live failure there is a
      1-in-16 tamper flake of that test, passing alone — evidence.tests 7).
- [x] API-GUIDE rows for every new symbol.
      — 2026-11-27: two rows; docs_coverage — all 266 public symbols
      indexed.
- [x] REQ-OPS-011 / REQ-OPS-012 criteria ticked with evidence (their
      "Physical validation (STEP-M14-310)" criteria stay open for
      STEP-M14-310); difference-log rows added; TRACE regenerated.
      — Not ticked: everything but the last clause is done (2026-11-27) —
      REQ-OPS-011 7 of 8 ticked, REQ-OPS-012 8 of 9 (open: the physical
      criteria, STEP-M14-310); four difference-log rows and a run section;
      TRACE regeneration is the lead's (not run here).
- [x] Tracing (lead decision 2026-11-27): REQ-API-014 — every new binding of this step that carries secret material uses the wiping request/response path of STEP-M14-190 (or is on 190's retrofit list if 190 is not done yet) and adds its case to `tests/unit/test_secret_wire.c`; REQ-API-014 reaches implemented only when this step is done too.
      — 2026-11-27: ehem_kdf and ehem_otp_generate use EHEM_PROTO_SECRET
      (trees freed secret, the caller buffers zeroed on failure),
      ehem_otp_verify wipes the code it sends; test_secret_wire 21/21 with
      test_wire_kdf / _otp_generate / _otp_verify; both REQ-API-014
      per-binding criteria carry the 210 evidence.
