---
id: STEP-M14-190
title: "Transport and secret hygiene — HTTP/1.1 pinned, one connection per request recorded (FORBID_REUSE, no keep-alive sent), and secret-bearing request / response buffers and parsed JSON trees wiped before release through one internal path"
milestone: M14
implements: ["REQ-NET-002", "REQ-API-014"]
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#11-milestones"]
depends_on: ["STEP-M14-030"]
evidence:
  commits: []
  tests: []
  notes: null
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
- [ ] `CURLOPT_HTTP_VERSION` pinned to 1.1 and `CURLOPT_FORBID_REUSE` 1 in
      `ehem_transport_default_new`; no SDK-built header list carries a
      `Connection:` header (grep recorded); the FORBID_REUSE / header
      comments and ARCHITECTURE §7 describe the 1.3.1 reason;
      `implements: REQ-NET-002` kept.
- [ ] Wire-logger run on the virtual HEM: every request of `test_system_live`
      and `test_keymgmt_live` on HTTP/1.1 with one connection each (log
      excerpt in the evidence; no device config bodies copied into the repo).
- [ ] `ehem_json_wipe` / `ehem_json_free_secret` / `ehem_json_print_secret` /
      `ehem_json_string_free_secret`, the wiping write callback and
      `ehem_response_free`, the proto_common secret flag; unit tests green
      (`verifies: REQ-API-014`): `test_secret_wire` (no marker in any
      released block, success / PROTOCOL / device error per listed binding),
      `device_payload == NULL` on a secret PROTOCOL failure, the write
      callback's growth wipe (seam test or recorded review).
- [ ] Every secret-bearing binding present in the tree uses the secret path —
      the list (binding → request / response) recorded in the REQ-API-014
      evidence, checked with `git grep -n 'EHEM_PROTO_SECRET\|_secret(' src`.
- [ ] `./dev ci` (gcc + clang) and `./dev ci --openssl` green;
      `./dev test asan` green; gates green; MinGW `-fsyntax-only` clean for
      `src/transport_curl.c`, `src/transport.c`, `src/json.c`,
      `src/proto_common.c` and `src/proto_crypto.c`.
- [ ] `./dev test it --virtual` (serialised): no integration test that passed
      before this step fails.
- [ ] REQ-NET-002 / REQ-API-014 criteria ticked with evidence (the
      REQ-API-014 per-binding criteria cover the bindings in the tree; the
      later bindings' cases land with STEP-M14-200 … 230); API-GUIDE
      "Conventions" / "Memory and ownership" updated; difference-log rows
      (ALPN before / after) added; TRACE regenerated.
- [ ] Error-detail hygiene (found at STEP-M14-100): every public function that returns EHEM_ERR_ARG on a NULL / invalid argument clears the context's last error first (ehem_ctx_clear_error) so ehem_last_error() describes the LAST call (REQ-API-004) — ehem_key_list / _all / get / delete / update / derive and the other modules' early returns; a unit case per module.
