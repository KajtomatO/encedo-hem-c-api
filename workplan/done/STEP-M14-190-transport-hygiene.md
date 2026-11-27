---
id: STEP-M14-190
title: "Transport and secret hygiene — HTTP/1.1 pinned, one connection per request recorded (FORBID_REUSE, no keep-alive sent), and secret-bearing request / response buffers and parsed JSON trees wiped before release through one internal path"
milestone: M14
implements: ["REQ-NET-002", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: ["0a74671", "2615fbb"]   # start; the implementation (HTTP/1.1 pin, one connection per request, the secret-wiping request path, the argument-refusal sweep; cherry-picked from m14/190 — the run was resumed once after a usage-limit stop; request_raw merged with STEP-M14-250's empty-2xx / reply-status variant at the cherry-pick); the done commit (statuses + TRACE) follows
  tests:
    - "2026-11-27, unit, secret wire buffers (`verifies: REQ-API-014`): new tests/unit/test_secret_wire.c 18/18 — Linux only, its own binary linked with `-Wl,--wrap=free -Wl,--wrap=realloc` (tests/unit/CMakeLists.txt), fake transport: the wrappers copy every block released (malloc_usable_size bytes) or moved by realloc while a window is open; one case per secret-bearing binding in the tree — test_wire_encrypt, _decrypt, _wrap, _unwrap, _ecdh, _hmac, _hmac_verify, _mlkem_encaps, _mlkem_decaps, _xwing_encaps, _xwing_decaps (the retrofit list), _random, _login (auth/token through ehem_auth_prefetch), _init (ehem_device_init, auth/init), _ext_token — each on success, a malformed reply (PROTOCOL), a well-formed reply the binding refuses (PROTOCOL; a value whose decode fails after the secret bytes) and a device 409 whose body carries the secret: no logged block holds the request / reply marker raw or as base64 (fresh markers per run), nor the signed login / init JWT signature, nor the prefetched bearer's signature segment (the Authorization copy), nor the output's secret after its ehem_*_free; a secret reply's failure leaves device_payload NULL, a plain reply (wrap, hmac_verify) keeps it. test_payload_secret_vs_normal (ehem_ecdh on a malformed body → PROTOCOL / 0, device_payload NULL, `/api/crypto/ecdh: malformed JSON response`; a non-object reply → `response is not a JSON object`, NULL; ehem_sign on the same malformed body → PROTOCOL with the body in device_payload). test_harness_detects_leaks (a plain free, a realloc of a secret block, an ehem_json_free'd tree and an ehem_json_print that grows by realloc are all seen; the secret helpers are not). test_wire_escaped_nul (review fix, 2026-11-27): an ehem_decrypt and an ehem_ecdh reply whose value starts with the escape `\\u0000` → PROTOCOL / 0, `<path>: malformed JSON response`, device_payload NULL, no output, the secret in no released block; against the scanner before the fix (logs/nul_prefix.log, logs/nul_prefix_ecdh.log) the decrypt returned EHEM_OK with an empty plaintext and the ecdh failed as `response missing 'ecdh'` / 200 with the secret's base64 in a released block."
    - "2026-11-27, unit, JSON helpers and the transport (`verifies: REQ-API-014`): tests/unit/test_json.c 9/9 — new test_json_wipe_nested (top level, nested object, array, an object in an array, a 4096-B and an empty string all zero after ehem_json_wipe; numbers, bools and the array size intact; NULL-safe), test_json_print_secret_matches (ehem_json_print_secret byte-equal to ehem_json_print and *len its strlen for 13 parsed documents — escapes, control bytes, UTF-8 and surrogates, the number forms, literals, nested and empty containers, duplicate keys — a built tree with a word list and a 9000-B string of quotes / backslashes), test_json_well_formed_check (18 RFC 8259 bodies pass and cJSON parses each — `\\u0001` among them; 36 truncated / malformed bodies — three with a `\\u0000` escape in a value or a key, refused since the review fix —, a NUL before the value, 65 nested arrays and a 64-character number are refused and ehem_json_parse_secret returns NULL; trailing bytes tolerated). tests/unit/test_transport_curl.c 4/4 — new test_write_cb_growth_wipes (through the transport_curl.h seam: 7000 B in 700-B chunks outgrow 1024 → 2048 → 4096 → 8192, three released blocks all zero, the body intact and NUL-terminated; size × nmemb counted; ehem_curl_body_free wipes the last block and is idempotent; an overflowing size × nmemb → 0 with oom set). tests/unit/test_auth.c test_login_post_401_auth_failed: the token POST 401 now has device_payload NULL (a secret-bearing request), `HTTP 401` in the message."
    - "2026-11-27, unit, error-detail hygiene (`verifies: REQ-API-004`): new tests/unit/test_arg_refusal.c 8/8, one case per module — test_auth_refusals (ehem_login NULL passphrase, ehem_auth_prefetch NULL, ehem_mnemonic_generate NULL words_out, ehem_master_secret_from_mnemonic NULL words / NULL secret, ehem_device_init NULL params), test_crypto_refusals (19 refusals: sign ×2, verify, ecdh ×2, hmac, hmac_verify, encrypt, decrypt, wrap, unwrap, mlkem encaps / decaps, xwing encaps / decaps, mldsa sign / verify, random ×2), test_ext_refusals (ext init / validate / mac / request / token, confirm begin / poll / wait), test_notify_refusals (the six broker calls), test_keymgmt_refusals (list, list_all, create, delete, search, search_all, get ×2, import — ehem_key_update / ehem_key_derive excluded, STEP-M14-110 / STEP-M14-120), test_logger_refusals (key, list, get ×2), test_storage_refusals (unlock disk 2, lock disk -1), test_system_refusals (status, version, checkin, cert_inspect, config, config_install_cert, selftest, attestation): before each refusal a system/version 500 leaves http_status 500 and a device_payload on the context; the refusal reads EHEM_ERR_ARG, http_status 0, device_payload NULL, a message naming the call, and sends nothing. The same file against the pre-step sources (a scratch `git archive HEAD` copy): 7 of 8 cases fail at their first refusal (`stale detail kept (http_status 500, payload set)`); storage already cleared first and passes (kept as a regression guard)."
    - "2026-11-27 14:06Z, mutation check after the review fixes (scratch copy rsynced from the worktree, scratchpad step-m14-190/mut/mut3.log; unmutated baseline test_secret_wire 18/18, test_transport_curl 4/4, test_json 9/9; the affected binary rebuilt per mutant): 22 mutants, each reverting one wipe or check — the ehem_response_free wipe, proto_common free_body, the parse pre-check, ehem_json_free_secret's wipe, print_secret replaced by print, string_free_secret's wipe, device_payload kept on a secret PROTOCOL and on a secret non-2xx, b64_free_secret as a plain free, the ehem_random IV wipe, decode_reply_exact's stack wipe, ehem_mac_free's wipe, unwrap's partial-decode wipe, the login and init bodies printed plainly, ehem_ext_token_free's wipe, the write callback's old-block wipe, ehem_curl_body_free's wipe, ehem_json_wipe skipping children, the validator accepting a control byte, free_bearer as a plain free, the scanner accepting `\\u0000` (run against test_secret_wire and test_json — 23 rows): 21 killed (22 rows; free_body's mutant, a BUILD-FAIL in the earlier mut2.log for an unused parameter, is killed by 13 test_secret_wire cases); decode_reply_exact's stack buffer survives (no heap wrapper sees a stack buffer — kept as defence in depth). The restored sources pass."
    - "2026-11-27, verification matrix (scratchpad step-m14-190/logs/): `./dev ci` — gcc 43/43, clang 43/43 (ci.log); `./dev ci --openssl` (system OpenSSL 3.0.13) — gcc 43/43, clang 43/43 (ci_openssl.log); `./dev test asan` 43/43, no AddressSanitizer / LeakSanitizer report (asan.log; test_secret_wire's wrappers work under ASan — its window sanity and harness checks pass); on every leg export_symbols, public_headers_dep_free, docs_coverage, ascii_strings, tests_backend_free, consumer_interface and subdir_consumer Passed; 0 warning lines. The first clang leg caught -Wstring-concatenation in test_json.c's split number literal (parenthesised). MinGW `x86_64-w64-mingw32-gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsyntax-only` (-Iinclude -Isrc -Itests/support -Itests; cmocka.h from step010/mingw-inc, the host's curl headers) clean for src/transport_curl.c, transport.c, json.c, proto_common.c, proto_crypto.c, proto_auth.c, proto_ext.c, proto_keymgmt.c, proto_logger.c, proto_notify.c, proto_system.c, include/ehem/auth.h and crypto.h alone, tests/unit/test_arg_refusal.c, test_json.c, test_transport_curl.c, test_auth.c (mingw.log); test_secret_wire.c is Linux-only (glibc malloc_usable_size, GNU ld --wrap) and not cross-checked. No `%zu` / `%lld` in an SDK printf-style call; every struct passed by const pointer is written first. Re-run after the review fixes (14:14Z; logs/ci_fix.log, ci_openssl_fix.log, asan_fix.log, mingw_fix.log): `./dev ci` gcc 43/43, clang 43/43; `./dev ci --openssl` gcc 43/43, clang 43/43; `./dev test asan` 43/43, no sanitizer report; the seven gates Passed on every leg; 0 warning lines; MinGW `-fsyntax-only` clean for src/json.c, transport_curl.c, proto_common.c, proto_crypto.c, transport.c, tests/unit/test_json.c and src/json.h / proto_common.h alone."
    - "2026-11-27, live on the virtual HEM (`v1.3.1-sim`, under the hem.lock; scratchpad step-m14-190/live/): the wire logger (tools/wirelog2.so, LD_PRELOAD over curl_easy_setopt / curl_easy_perform, metadata only) over test_system_live 2/2 and test_keymgmt_live 1/1 on the gcc / wolfSSL build (13:25Z, wire_post.log): 34 of 34 transfers `set HTTP_VERSION=1.1 FORBID_REUSE=1 | info HTTP_VERSION=1.1 NUM_CONNECTS=1 | reqline HTTP/1.1 | Connection hdr out: no | resp 'HTTP/1.1 200 OK' Connection: keep-alive`, each followed by `ALPN: curl offers http/1.1` / `ALPN: server accepted http/1.1` / `Closing connection` — e.g. `[test_system_live] GET /api/system/version -> 200 (curl 0) | set HTTP_VERSION=1.1 FORBID_REUSE=1 | info HTTP_VERSION=1.1 NUM_CONNECTS=1 | reqline HTTP/1.1 | Connection hdr out: no`, then `GET /api/system/status` and two more `GET /api/system/version` on the same context, each NUM_CONNECTS=1; test_keymgmt_live's challenge GET, token POST, list pages, 9 creates and 9 deletes the same. Before the pin (a pre-change build, 12:34Z, wire_pre.log): test_system_live's 5 transfers `set HTTP_VERSION=unset FORBID_REUSE=1`, `ALPN: curl offers h2,http/1.1`, `server accepted http/1.1`, NUM_CONNECTS=1. Raw `curl -v` (8.5.0, nghttp2) GET /api/system/version with --http2 and --http1.1 (12:34Z and 13:26Z, alpn_probe_*.txt): `server accepted http/1.1` both times, `HTTP/1.1 200`, `Connection: keep-alive`. Full suite: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` under the lock (gcc / wolfSSL 5.6.6, pace 150 ms; 13:29-13:38Z, 518 s; live/full_it.log): 18 pass / 4 fail of 22 — the four fail at exactly the lines of the STEP-M14-100 run (test_update_import_live:165/178/207, test_wrap_live:129/153/246, test_logger_live:52, test_ecdh_live:124/161/195 — STEP-M14-110 / -070 / -180 / -170); test_keymgmt_get_live, test_pqc_live and test_xwing_live pass, as every binary green in the STEP-M14-100 and STEP-M14-220 runs (the 220 run's update_import lines 151/164/193 are the same assertions before STEP-M14-100's +14-line shift). No integration test that passed before fails. Residue: test_keymgmt_live alone right after (13:39Z, residue_check.txt) found total=2 before its own keys — the module's two system records only. No disruptive test ran (the DoD asks for none); no wipe / init. After the review fix to the secret-reply pre-check (the `\\u0000` refusal), the secret-path binaries again on the virtual HEM under the lock (gcc / wolfSSL build, 14:08-14:10Z, live/fix_secret_path.txt): test_pqc_live 6/6, test_xwing_live 3/3, test_cipher_live 3/3, test_hmac_live 5/5, test_auth_live 4/4 — ML-KEM / X-Wing `ss`, decrypt plaintext, the MAC and the login bearer all parse through the changed scanner."
  notes: "Transport (REQ-NET-002 rev 2): src/transport_curl.c ehem_transport_default_new sets CURLOPT_HTTP_VERSION = CURL_HTTP_VERSION_1_1 (new, with the OAS 50 / ALPN reason) and keeps CURLOPT_FORBID_REUSE 1 with the comment rewritten (the 1.3.x keep-alive rule, OAS 298-319 / 425, Firmware/src/api.c:1634-1646 / 345-356; the SDK does not ask; BACKLOG item 13; the 2 s idle clash); the file header, the curl_state handle comment and the FRESH_CONNECT comment no longer speak of reuse or pooled connections; build_headers documents the SDK's two header lists (do_send in proto_common.c: Accept, Content-Type, Authorization; notify_send in proto_notify.c: Accept, Content-Type — never Connection). `implements: REQ-NET-002` kept; the header now also names REQ-API-014. Secret hygiene (REQ-API-014): src/json.c / json.h ehem_json_wipe, ehem_json_free_secret, ehem_json_print_secret (one buffer from an exact length walk of the tree + 8, cJSON_PrintPreallocated, so no realloc copy; a retry with a doubled zeroed buffer is unreachable with the exact bound), ehem_json_string_free_secret, plus ehem_json_is_well_formed / ehem_json_parse_secret — beyond the Notes: cJSON frees a half-built tree unwiped when a reply is cut short after its secret member, so a secret reply is checked by an allocation-free RFC 8259 scan (stricter than cJSON everywhere they differ, and refusing the RFC-valid escape `\\u0000`, which cJSON decodes to a NUL inside the value that a strlen-bounded wipe stops at) before the parser runs. src/proto_common.c / .h EHEM_PROTO_SECRET and ehem_proto_request_json_flags (ehem_proto_request_json = flags 0; the shared request_raw hands out the body length): a secret reply is parsed with the pre-check, its tree freed by the caller with ehem_json_free_secret, its body zeroized before release on every path (free_body — every reply body the JSON path parsed, flag or not; a body ehem_proto_request_raw hands out is freed plainly by its callers — verify, key delete / update, the check-in legs, reboot / config / shutdown, the TLS recovery, storage, logger — none of them on the REQ-API-014 list), and fail_http_status / the PROTOCOL path record no device_payload for it; free_bearer wipes every Authorization value copy. Transport: ehem_curl_write_cb (exported through transport_curl.h as the seam, with a NULL-in-production `released` hook) grows by malloc + copy + zeroize + free with overflow guards, ehem_curl_body_free wipes a failed transfer's body, ehem_response_free (transport.c) wipes every body it releases, and — beyond the Notes — free_headers wipes the curl header list (the Authorization line is a bearer copy) and build_headers wipes its temporary line. Bindings (the list in the REQ-API-014 evidence, `git grep -n 'EHEM_PROTO_SECRET\\|_secret(' src`): encrypt (request + reply — the IV is ehem_random's output), decrypt (reply), wrap (request), unwrap (reply), ecdh (reply), hmac (request + reply; ehem_mac_free now zeroizes the MAC — mac_len covers the whole block until the decode succeeds), hmac_verify (request), mlkem encaps / decaps and the retrofit-list xwing encaps / decaps (reply, xwing_send), random (through encrypt; the harvested IV zeroized before ehem_ciphertext_free), the auth/token login and auth/init bodies (build_auth_body, build_init_body) and replies, ext/token (the authreply body, the bearer reply through ext_login_post's flag; ehem_ext_token_free now zeroizes); decode scratch (wrap_request, ecdh, decrypt, decode_reply_exact) wiped. Out of scope, as the Notes say: libcurl / TLS / OS buffers, the fake transport's captured copies, the ehem_tls_recover config POST. Not in the tree yet: ehem_ecdh_hkdf (STEP-M14-170), hpke, kdf, otp, the random endpoint (STEP-M14-200 … 230 add their cases). Error-detail hygiene (the DoD line carried from STEP-M14-100): every public function with a ctx now returns a bare EHEM_ERR_ARG only for a NULL ctx; it clears the last error first and fails every other NULL / invalid argument through ehem_ctx_fail (http_status 0, the call's `<what>: … are required` detail) — proto_auth.c (login, mnemonic_generate, master_secret_from_mnemonic), proto_crypto.c (sign, verify, ecdh, hmac, hmac_verify, encrypt, decrypt, wrap, unwrap, random; the PQC / X-Wing ones were already right since STEP-M14-220), proto_ext.c (ext init / validate / mac / request / token, confirm begin / poll / wait — begin, poll and wait did not clear at all), proto_keymgmt.c (list, list_all, delete, get; create, import, search, search_all were already right), proto_logger.c, proto_notify.c, proto_system.c (status, version, checkin, cert_inspect, config, config_install_cert, selftest, attestation); proto_storage.c was already right; ehem_system_check_firmware delegates to ehem_system_version; ehem_tls_recover (register_url and out optional), reboot, wipeout and shutdown have no required argument besides ctx. ehem_key_derive and ehem_key_update are NOT touched (lead decision: STEP-M14-120 carries derive's hygiene — done on development — and STEP-M14-110 update's). Docs: ARCHITECTURE.md §7 — the transport bullet (one connection per request, HTTP/1.1 only) and two new bullets, Connections (D7) and Wire buffers (D19); docs/API-GUIDE.md — Memory and ownership (what is wiped, the reply list, device_payload NULL, out of scope), Error model (the payload exception; every call replaces the previous detail), a Connections paragraph under TLS trust (the API-GUIDE had no reuse claim: `grep -n -i 'reuse\\|keep-alive' docs/API-GUIDE.md` found none before), two Migrating-from-1.x rows (device_payload of the secret-bearing calls; ehem_last_error after an argument refusal); include/ehem/auth.h and crypto.h: the ehem_ext_token_free / ehem_mac_free comments say they zeroize (comment only, no API change). No new public symbol (export baseline untouched). Difference log: the row \"HTTP version (ALPN) and connection lifetime\" (the front end accepts http/1.1 when h2 is offered, answers Connection: keep-alive on its own; the SDK pins 1.1 and closes), the TLS row's pointer updated, the ALPN open probe closed. Lead notes honoured: resumed from the previous implementer's partial tree (its json / transport / proto changes and test_secret_wire.c kept after review; everything re-verified here — the earlier logs not trusted); workplan/doing/STEP-M14-250-*.md not touched. Deviations: (1) the argument-refusal unit cases live in one new file, test_arg_refusal.c (one case per module), not spread over the modules' test files; (2) test_secret_wire adds a fourth variant per binding (a well-formed reply the binding refuses) and the bearer / output-free checks. Left for the lead: TRACE regeneration (not run, per the run's instructions), REQ statuses, commits; the physical rows of the difference log (STEP-M14-310). No disruptive test was run (the DoD asks for none); no wipe / init. Review fixes (2026-11-27, four findings, all confirmed and fixed): (1) the mutation evidence now cites mut3.log, a full re-run in which free_body's mutant builds and is killed (mut2.log had it as BUILD-FAIL); (2) the REQ-NET-002 rev 2 evidence and the two transport_curl.c comments name both header lists (do_send and notify_send); (3) ARCHITECTURE §7 Wire buffers, the transport_curl.c file header, proto_common.h and API-GUIDE Memory and ownership no longer say every response body is wiped — the transport wipes what it releases, the JSON path every body it parsed, the raw path's non-secret replies are freed plainly, and wrap / hmac_verify (request-secret only) take a plain reply path; (4) src/json.c scan_string refuses `\\u0000` (json.c / json.h comments say why), with test_json BAD entries (value start, value end, key), a `\\u0001` GOOD entry and test_secret_wire test_wire_escaped_nul."
reopened: []
cancelled: null
---

**Goal:** the default transport pins HTTP/1.1 (`CURLOPT_HTTP_VERSION =
CURL_HTTP_VERSION_1_1`) and keeps one TLS connection per request
(`CURLOPT_FORBID_REUSE`, no `Connection: keep-alive` sent), with the 1.3.1
reason in the code and REQ-NET-002 (D7); and every request body, response
body and parsed JSON tree that carries secret material (plaintext, shared
secrets, private outputs, bearer tokens) is zeroized before it is released,
through one internal path that every secret-bearing binding uses (D19,
REQ-API-014). No public API change.

**Notes:**

*Device facts (transport)* — the request line must be `HTTP/1.<digit>`,
anything else is dropped without a reply; replies are always HTTP/1.1 (OAS
50). A connection stays open only when the request carried `Connection:
keep-alive`, the body was read whole, and the status is 2xx or 400 / 404 /
406 / 409 / 418; 401 / 403 / 405 / 411-414 and 5xx always close (OAS
298-319, 425; firmware `api.c:1634-1646, 345-356`); 2 s idle between
requests, dosprot 2 s by factory default (OAS 52, 424). The device's wolfSSL
has no ALPN (inferred from `user_settings.h`), so hardware always ends on
HTTP/1.1 — but the dev host's libcurl 8.5.0 and MSYS2's libcurl carry nghttp2
and offer h2 by ALPN, the release libcurl is built with `USE_NGHTTP2=OFF`
(`scripts/release/build-deps.sh:245`), and the virtual HEM sits behind a
front end that may accept h2 (the open probe STEP-M14-010 left for this
step). libcurl sends no `Connection` header by default, so a 1.3.1 device
closes after each reply — consistent with FORBID_REUSE.

*Transport code (REQ-NET-002)* — `src/transport_curl.c`
`ehem_transport_default_new` (:434-502): add `curl_easy_setopt(h,
CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1)`; rewrite the FORBID_REUSE
comment (:490-497 — "the HEM device closes the TCP connection after every
response" → 1.3.x keeps a connection only when asked; the SDK does not ask:
one connection per request, D7; keep-alive opt-in is BACKLOG item 13), the
file header (:6 "connection reuse") and the `curl_state` comment (:25). No
header added. ARCHITECTURE §7 (:354-355 "connection reuse") corrected in the
same commit (the code has forbidden reuse since STEP-M3-020 — no decision
changes). `implements: REQ-NET-002` at the file header (already there).

*Secret hygiene today (REQ-API-014)* — request bodies are printed by
`ehem_json_print` (`cJSON_PrintUnformatted`, `src/json.c:35-38`), whose
print buffer grows by realloc, and freed with `ehem_json_string_free`
(cJSON_free, :40-43) unwiped; the binding's base64 copy of the plaintext
(`b64_dup`, `src/proto_crypto.c:29-44`) is freed unwiped; the curl write
callback grows the response body by `realloc` (`src/transport_curl.c:122-145`),
leaving old copies; `ehem_response_free` (`src/transport.c:55-70`) and
`proto_common.c` (:290, :294) free bodies unwiped; cJSON trees are deleted
unwiped (`ehem_json_free`, json.c:30-33); and a PROTOCOL failure on a parsed
body copies that body into `ehem_last_error()->device_payload`
(`proto_common.c:285-286`). The study's DQ12: a gap since before 1.3.x
(ARCHITECTURE §4 promises secret zeroization on free, :257-258).

*Mechanism (internal)* —
- `src/json.c` / `json.h`: `ehem_json_wipe(ehem_json *root)` (zeroize every
  string value of the tree, nested arrays / objects included) and
  `ehem_json_free_secret(ehem_json *root)` (wipe, then free);
  `ehem_json_print_secret(const ehem_json *node, size_t *len)` printing into
  one preallocated buffer (`cJSON_PrintPreallocated`, cJSON 1.7.18 — sized from
  a first unformatted print length estimate, so no realloc leaves a copy) and
  `ehem_json_string_free_secret(char *s)` (zeroize strlen, then free).
- Transport: the write callback grows with malloc + copy + zeroize(old) +
  free instead of realloc, and `ehem_response_free` zeroizes the body before
  freeing it — for every response (a few KB at most; the transport cannot
  tell which responses are secret).
- `src/proto_common.c`: a secret flag on the internal request (e.g. an
  `unsigned flags` argument with `EHEM_PROTO_SECRET`, or
  `ehem_proto_request_json_secret`): the response body and the parsed tree
  are wiped before release, and a failure on a secret request records no
  `device_payload` (the detail names the path and the reason only).
- Bindings (the list REQ-API-014 names; those in the tree at this step):
  requests carrying plaintext, key material or a single-use credential —
  `ehem_encrypt` (msg), `ehem_wrap` (msg), the auth/token body (the signed
  eJWT; the login already wipes it, `src/proto_auth.c:436-446`, now through
  the shared path) and the auth/init body (not wiped yet); responses
  carrying secrets — `ehem_ecdh` (and `ehem_ecdh_hkdf` when STEP-M14-170 is
  done), `ehem_decrypt`, `ehem_unwrap`, `ehem_mlkem_encaps`,
  `ehem_mlkem_decaps`, the auth/token, ext/token and auth/init replies
  (bearer tokens; the cache already scrubs its own copy). The
  `ehem_tls_recover` config POST is not on the list (the bundle's `key` is
  encrypted to the device, `src/proto_system.c` comment at the splice).
  The bindings STEP-M14-200 … 230 add (random, kdf, otp, xwing, hpke) use the
  path from their first commit when this step is done first, and each adds
  its cases to the free-wrapper test below; otherwise this step retrofits
  whichever exist. **Retrofit list** (bindings that landed before this step,
  each with its `test_secret_wire` cases — success, PROTOCOL, device error):
  `ehem_xwing_encaps` and `ehem_xwing_decaps` (STEP-M14-220, 2026-11-27;
  responses carrying the X-Wing shared secret `ss` — the reply body and its
  JSON tree, `src/proto_crypto.c` `xwing_send` / the two bindings; the
  decaps request carries only the public ciphertext). Out of scope: libcurl's and the TLS
  library's internal buffers, the fake transport's captured requests (test
  support).
- `implements: REQ-API-014` at the json helpers and the proto_common flag.

*Unit tests* — `tests/unit/test_json.c` (`verifies: REQ-API-014`):
`ehem_json_wipe` leaves every string value zero (nested object, array,
long and empty strings); `ehem_json_print_secret` output byte-equal to
`ehem_json_print` for the same tree. New `tests/unit/test_secret_wire.c`
(`verifies: REQ-API-014`; Linux only, its own binary linked with
`-Wl,--wrap=free -Wl,--wrap=realloc`, fake transport): the wrappers scan
every block released during a call for the test's marker bytes, raw and as
base64 — for one request of each listed binding in the tree, on success, on
a malformed reply (PROTOCOL) and on a device error, no released block holds
the marker; a secret request whose reply is malformed → PROTOCOL with
`device_payload == NULL`; the same reply on a normal request keeps the
payload. ASan run catches any wipe-after-free. The write callback's
wipe-on-growth: exposed through the internal seam `transport_curl.h` already
uses for `ehem_curl_map_error` and tested in `tests/unit/test_transport_curl.c`
(an old block is zero when released), or the code review recorded if no
seam reaches it (curl options themselves are not observable through the
fake).

*Live proof (virtual HEM)* — the baseline's LD_PRELOAD wire logger
(scratchpad `baseline/tools/wirelog.c`; rebuild it if the scratchpad is gone)
extended to log `CURLOPT_HTTP_VERSION` and, after each perform,
`CURLINFO_HTTP_VERSION` and `CURLINFO_NUM_CONNECTS`: over `test_system_live`
and `test_keymgmt_live` every request reports HTTP/1.1 and one new connection
(two sequential requests on one context each open their own). The ALPN
outcome of the front end before the pin (`curl -v --http2`, or the wire log
of a pre-change build) and after it is recorded in the difference log. Then
the full `./dev test it --virtual`
suite (no regression from the wipe changes).

*Docs* — no new public symbol. API-GUIDE "Conventions" → "Memory and
ownership" (:128-138): the wire-buffer rule (request / response bodies and
parsed trees carrying secrets are wiped) and what is out of scope (libcurl,
TLS library and OS buffers, the caller's inputs; output structs are wiped
by their `_free`); API-GUIDE has no connection-reuse claim today (checked by
grep, recorded); ARCHITECTURE §7 sentence above.

*Difference log* — the virtual HEM front end's ALPN answer (h2 offered or
not) and that the pinned SDK talks HTTP/1.1 to it; one connection per request
observed.

*Cross-repo* — none (no API change).

*Size:* S.

**Definition of done**
- [x] `CURLOPT_HTTP_VERSION` pinned to 1.1 and `CURLOPT_FORBID_REUSE` 1 in
      `ehem_transport_default_new`; no SDK-built header list carries a
      `Connection:` header (grep recorded); the FORBID_REUSE / header
      comments and ARCHITECTURE §7 describe the 1.3.1 reason;
      `implements: REQ-NET-002` kept.
- [x] Wire-logger run on the virtual HEM: every request of `test_system_live`
      and `test_keymgmt_live` on HTTP/1.1 with one connection each (log
      excerpt in the evidence; no device config bodies copied into the repo).
- [x] `ehem_json_wipe` / `ehem_json_free_secret` / `ehem_json_print_secret` /
      `ehem_json_string_free_secret`, the wiping write callback and
      `ehem_response_free`, the proto_common secret flag; unit tests green
      (`verifies: REQ-API-014`): `test_secret_wire` (no marker in any
      released block, success / PROTOCOL / device error per listed binding),
      `device_payload == NULL` on a secret PROTOCOL failure, the write
      callback's growth wipe (seam test or recorded review).
- [x] Every secret-bearing binding present in the tree uses the secret path —
      the list (binding → request / response) recorded in the REQ-API-014
      evidence, checked with `git grep -n 'EHEM_PROTO_SECRET\|_secret(' src`.
- [x] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/transport_curl.c`, `src/transport.c`, `src/json.c`,
      `src/proto_common.c` and `src/proto_crypto.c`.
- [x] `./dev test it --virtual` (serialised): no integration test that passed
      before this step fails.
- [x] REQ-NET-002 / REQ-API-014 criteria ticked with evidence (the
      REQ-API-014 per-binding criteria cover the bindings in the tree; the
      later bindings' cases land with STEP-M14-200 … 230); API-GUIDE
      "Conventions" / "Memory and ownership" updated; difference-log rows
      (ALPN before / after) added; TRACE regenerated.
      *(2026-11-27: everything in this box is done — both REQs' criteria
      ticked with evidence, API-GUIDE updated, the difference-log row added
      — except the TRACE regeneration, which this run leaves to the lead.)*
- [x] Error-detail hygiene (found at STEP-M14-100): every public function that returns EHEM_ERR_ARG on a NULL / invalid argument clears the context's last error first (ehem_ctx_clear_error) so ehem_last_error() describes the LAST call (REQ-API-004) — ehem_key_list / _all / get / delete / update / derive and the other modules' early returns; a unit case per module.
      *(2026-11-27: update / derive excluded by lead decision — STEP-M14-110
      and STEP-M14-120 carry them; test_arg_refusal.c, one case per
      module.)*
