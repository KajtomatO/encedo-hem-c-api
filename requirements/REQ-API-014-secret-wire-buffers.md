---
id: REQ-API-014
title: Secret-bearing request and response buffers wiped before release
status: verified
priority: must
revision: 3   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — its unit tests (test_transport_curl, test_json, test_auth, test_secret_wire); ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 2: 2026-11-27 (STEP-M14-230 done): approved → implemented — every criterion ticked: the last per-binding case (hpke open / seal, d47a1f5: three test_secret_wire cases) joins the STEP-M14-190 / 200 / 210 / 170 bindings. Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decision D19 — request / response bodies and parsed JSON trees that carry secret material (plaintext, shared secrets, private outputs) are zeroized before release); ARCHITECTURE.md §4 (Memory: "Secret material … is zeroized on free"); ARCHITECTURE.md §11 M14 (the decomposition's transport-hygiene step STEP-M14-190); the M14 PQC study 2026-11-26 design question DQ12 (request bodies holding plaintext and response bodies / cJSON trees holding shared secrets or plaintext are freed without wiping — src/proto_common.c:294, src/json.c:40-43); SDK src/transport_curl.c:122-133 (the response buffer grows by realloc); OAS 1.3.1 327 (error bodies are empty, with listed exceptions) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml)
depends_on: ["REQ-API-004", "REQ-API-005", "REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#7-transport"]
---

# Secret-bearing request and response buffers wiped before release

The SDK SHALL overwrite with zeros, before it releases the memory, every
request body, response body, intermediate encode / decode buffer and
parsed JSON tree that it creates for a request carrying secret material,
on success and failure paths alike.

- **Secret material** means, in a request: plaintext to encrypt or seal
  (`ehem_encrypt`, `ehem_hpke_seal`), key material to wrap (`ehem_wrap`),
  the single-use signed request JWT of a login or a device
  initialisation (`auth/token`, `auth/init` bodies — the `cfg` keys
  themselves are public X25519 keys; the login already wipes its body,
  src/proto_auth.c:436-446, the initialisation does not yet); in a
  response: decrypted or opened plaintext (`ehem_decrypt`,
  `ehem_hpke_open`), unwrapped key material (`ehem_unwrap`), shared
  secrets (`ehem_ecdh`, `ehem_ecdh_hkdf`, `ehem_mlkem_encaps` /
  `_decaps`, `ehem_xwing_encaps` / `_decaps`), derived output
  (`ehem_kdf`), one-time passwords (`ehem_otp_generate`), random bytes
  (`ehem_random`) and the bearer tokens in login replies (`auth/token`,
  `auth/init`, `ext/token`). A binding added later that carries such
  material belongs to the list; its REQ says so.
- **Covered buffers:** the JSON request string the binding builds, the
  base64 encodings it makes on the way, the response body the transport
  returns (including every block the default transport's write callback
  outgrows — growth copies and wipes instead of a plain `realloc`), the
  parsed JSON tree (every string value) and any decode scratch buffer.
  A secret-bearing response body is not copied into
  `ehem_last_error()->device_payload` (it reads NULL for such requests).
- **Out of scope** (documented in docs/API-GUIDE.md "Conventions"):
  buffers inside libcurl, the TLS library and the operating system, the
  caller's own input buffers, and output structs, which their
  `ehem_*_free()` already zeroize (ARCHITECTURE.md §4).

**Rationale:** ARCHITECTURE.md §4 promises that secret material is
zeroized on free, and the output structs keep that promise — but the wire
copies of the same bytes (the request body holding the plaintext, the
response body and cJSON nodes holding the shared secret) go back to the
heap unwiped, and the transport's `realloc` growth leaves older copies
behind (study DQ12; src/proto_common.c:294, src/json.c:40-43,
src/transport_curl.c:122-133). M14 adds several secret-bearing bindings
(HPKE, X-Wing, KDF, OTP, the native random endpoint), so the user decided
to close the gap for all of them at once (D19). Device error bodies are
empty on 1.3.x (OAS 327), so keeping secret bodies out of the error detail
costs no diagnostics.

**Acceptance criteria:**
- [x] One internal scrub path exists (e.g. a zeroize-then-free helper for
      strings and a JSON free that wipes every string node before
      `cJSON_Delete`), and every binding in the list above releases its
      request body, response body and JSON tree through it (code review
      recorded; `grep` lists the call sites). — 2026-11-27
      (STEP-M14-190): src/json.c / json.h `ehem_json_wipe`,
      `ehem_json_free_secret`, `ehem_json_print_secret` (one buffer sized
      by an exact walk, `cJSON_PrintPreallocated`, no realloc),
      `ehem_json_string_free_secret` and `ehem_json_parse_secret` (an
      allocation-free RFC 8259 pre-check, so cJSON never frees a
      half-built tree of a cut-short secret reply); src/proto_common.h
      `EHEM_PROTO_SECRET` with `ehem_proto_request_json_flags` (secret
      parse, no `device_payload`, the body zeroized before release on
      every path — `free_body` wipes every reply body the JSON path
      parsed, flag or not); the transport wipes every body it releases
      (`ehem_response_free`) and every outgrown block
      (`ehem_curl_write_cb`), and the bearer copies (`free_bearer`, the
      curl header list). The raw path (`ehem_proto_request_raw`) hands its
      body to the caller, and its callers (verify, key delete / update,
      the check-in legs, reboot / config / shutdown, the TLS recovery,
      storage, logger) free it plainly — none of those replies is on the
      list. The pre-check also refuses the escape `\u0000` (RFC-valid,
      but cJSON decodes it to a NUL inside the value, past which the
      strlen-bounded wipe cannot reach — a review finding), so every
      string of a secret reply's tree is wiped whole. Per binding
      (request / response), from
      `git grep -n 'EHEM_PROTO_SECRET\|_secret(' src`:
      `ehem_encrypt` — the plaintext body (`b64_free_secret`,
      `cipher_body` print / free secret, `ehem_json_string_free_secret`)
      / `EHEM_PROTO_SECRET` (the IV `ehem_random` harvests);
      `ehem_decrypt` — the same body path / `EHEM_PROTO_SECRET`
      (plaintext; partial decode wiped); `ehem_wrap` — the key-material
      body (`build_wrap_body`) / plain reply, tree freed secret;
      `ehem_unwrap` — the same body path / `EHEM_PROTO_SECRET`;
      `ehem_ecdh` — public body / `EHEM_PROTO_SECRET`; `ehem_hmac` — the
      message body (`hmac_build`) / `EHEM_PROTO_SECRET` (the MAC; and
      `ehem_mac_free` now wipes); `ehem_hmac_verify` — the message + MAC
      body / plain `{verified}`; `ehem_mlkem_encaps` / `_decaps`,
      `ehem_xwing_encaps` / `_decaps` (`xwing_send`) — public bodies /
      `EHEM_PROTO_SECRET` (`ss`); `ehem_random` — through `ehem_encrypt`,
      the harvested IV zeroized before `ehem_ciphertext_free`; the login
      `auth/token` (`build_auth_body`, `acquire_token`) and `auth/init`
      (`build_init_body`, `ehem_device_init`) — the signed JWT body /
      `EHEM_PROTO_SECRET` (bearer); `ehem_ext_token` — the authreply body
      / `EHEM_PROTO_SECRET` via `ext_login_post` (and
      `ehem_ext_token_free` now wipes). Not in the tree yet (their steps
      use the path from their first commit): `ehem_ecdh_hkdf`
      (STEP-M14-170), `ehem_hpke_seal` / `_open`, `ehem_kdf`,
      `ehem_otp_generate`, the native random endpoint.
      — 2026-11-27 (STEP-M14-210), on this path from their first commit:
      `ehem_kdf` — public body {kid, alg, len, salt, info} /
      `EHEM_PROTO_SECRET` (the derived okm, decoded straight into the
      caller's buffer, wiped on every failure), tree freed secret;
      `ehem_otp_generate` — public body (printed and freed through the
      secret helpers, one `otp_body` for both calls) / `EHEM_PROTO_SECRET`
      through the new status-reporting variant
      `ehem_proto_request_json_status` (the code), tree freed secret,
      `code[]` zeroed on every failure; `ehem_otp_verify` — the body with
      the code sent (`otp_body`: `ehem_json_print_secret`,
      `ehem_json_free_secret`, `ehem_json_string_free_secret`) / plain
      `{verified, step}` reply through `ehem_proto_request_any_2xx`
      (payload kept, as `ehem_hmac_verify`).

      — 2026-11-27 (STEP-M14-200): the native random endpoint is in the
      tree — `ehem_random` (src/proto_crypto.c) requests every
      `GET /api/crypto/random/<n>` with `EHEM_PROTO_SECRET` (scope
      `EHEM_PROTO_SCOPE_ANY`), frees the tree with
      `ehem_json_free_secret` and decodes `rnd` straight into the
      caller's `buf` (no scratch copy), which it zeroes whole on every
      failure; the IV harvest through `ehem_encrypt` is gone (the
      encrypt reply stays on the secret path).

      — 2026-11-27 (STEP-M14-170), on this path from its first commit:
      `ehem_ecdh_hkdf` (src/proto_crypto.c) — the body {kid, peer, alg,
      hkdf_args} with the HKDF salt / info built, printed and released
      through the secret helpers (`ecdh_hkdf_body`: `add_b64_field` →
      `b64_free_secret`, `ehem_json_print_secret`, `ehem_json_free_secret`;
      the string freed with `ehem_json_string_free_secret`) /
      `EHEM_PROTO_SECRET` (the HKDF outputs), the tree freed with
      `ehem_json_free_secret` on every path, every output decoded before
      a failure zeroized by `ehem_hkdf_outputs_free`, which zeroizes all
      eight slots. `ehem_ecdh` stays on the path (public body /
      `EHEM_PROTO_SECRET`); its 403 detail is rebuilt from the message
      only, no payload.

      — 2026-11-27 (STEP-M14-230), on this path from their first commit
      (new src/proto_hpke.c): `ehem_hpke_seal` — the body
      {kid[, ext_kid] | pubkey, kem}[, kdf][, aead][, info][, aad], msg with
      the base64 plaintext built through `add_b64` (its scratch encoding
      zeroized before free), printed with `ehem_json_print_secret`, the
      tree freed with `ehem_json_free_secret` and the string with
      `ehem_json_string_free_secret` (`seal_body`) / plain reply {suite,
      enc, ct} (public, payload kept); `ehem_hpke_open` — public body
      {kid[, ext_kid][, kdf][, aead][, info][, aad], enc, ct} /
      `EHEM_PROTO_SECRET` (the plaintext), the tree freed with
      `ehem_json_free_secret` on every path, the plaintext decoded straight
      into the result buffer (`decode_member`) and zeroized on every
      refusal, `ehem_hpke_opened_free` zeroizing it. With these the list
      above is complete in the tree.
- [x] Unit (Linux, a dedicated test binary with a link-time wrapper around
      `free` and `realloc`, fake transport): for one request of each listed
      binding — success, a malformed reply (PROTOCOL) and a device error —
      no block released during the call contains the test's marker bytes,
      raw or as base64. — 2026-11-27 (STEP-M14-190), for the bindings in
      the tree (the later ones add their cases with STEP-M14-170 and
      STEP-M14-200 … 230): tests/unit/test_secret_wire.c 18/18 (its own
      binary, `-Wl,--wrap=free -Wl,--wrap=realloc`, Linux only) — one case
      per binding (`ehem_encrypt`, `_decrypt`, `ehem_wrap`, `_unwrap`,
      `ehem_ecdh`, `ehem_hmac`, `_hmac_verify`, `ehem_mlkem_encaps` /
      `_decaps`, `ehem_xwing_encaps` / `_decaps`, `ehem_random`, the
      `auth/token` login, `ehem_device_init`, `ehem_ext_token`), each run
      on success, a malformed reply, a well-formed reply the binding
      refuses (PROTOCOL) and a device 409 carrying the secret in its body:
      no released (or realloc-moved) block holds the request / reply
      marker raw or as base64, nor the bearer's signature segment (the
      Authorization copy), nor the output after its `ehem_*_free`;
      `test_harness_detects_leaks` proves the wrappers see an unwiped
      free, a moved block, an unwiped tree and a realloc-grown print;
      `test_wire_escaped_nul` — an `ehem_decrypt` and an `ehem_ecdh`
      reply whose value starts with `\u0000` → PROTOCOL / 0, `malformed
      JSON response`, `device_payload` NULL, no output, the secret in no
      released block (before the scanner refused the escape, the decrypt
      returned `EHEM_OK` with an empty plaintext and the ecdh failed as
      `response missing 'ecdh'` / 200 with the secret's base64 in a
      released block — scratchpad step-m14-190/logs/nul_prefix.log,
      nul_prefix_ecdh.log).
      Mutation check (scratch copy rsynced from the worktree after the
      review fixes, scratchpad step-m14-190/mut/mut3.log, 2026-11-27
      14:06Z): 22 mutants, each reverting one wipe or check (the
      `\u0000` refusal run against test_secret_wire and test_json): 21
      killed; the survivor is `decode_reply_exact`'s stack buffer, which
      no heap wrapper can see (kept as defence in depth). Green under
      `./dev test asan` (gcc) as well.
      — 2026-11-27 (STEP-M14-210): test_secret_wire 21/21 — new
      `test_wire_kdf` (the okm marker as reply; success, malformed,
      refused base64, device 409 with the secret in the body; the caller's
      buffer the marker on success and all zero otherwise),
      `test_wire_otp_generate` (an 8-digit code marker built from the
      reply bytes, `SECRET_RSP_DIGITS`; `code[]` all zero on failure),
      `test_wire_otp_verify` (the code sent as the request marker,
      `SECRET_REQ_DIGITS`, plain reply with the payload kept): no released
      block holds the marker, nor the bearer's signature segment. Mutation
      check (scratchpad step-m14-210/mut/mutation.log, mutation2.log):
      the kdf reply without `EHEM_PROTO_SECRET`, its tree, the generate
      tree and the OTP body tree freed without the wipe, generate's reply
      without the flag — each killed by test_secret_wire (and test_kdf /
      test_otp where they see it). Green under `./dev test asan` too.

      — 2026-11-27 (STEP-M14-200): `test_wire_random` rewritten for
      `GET /api/crypto/random/32` (still 18/18): success, a malformed
      reply, a one-byte-short `rnd` (decoded into `buf`, then refused)
      and a 409 carrying the secret — no released block holds the
      32-byte reply marker raw or as base64, nor the reused
      `keymgmt:use:<kid>` bearer's signature (the any-token rule sends
      the prefetched bearer), `device_payload` NULL on every failure,
      `buf` all zero on every failure; mutants without
      `EHEM_PROTO_SECRET` and with a plain `ehem_json_free` of the tree
      are killed by it (scratchpad step-m14-200/mut/mut.log).

      — 2026-11-27 (STEP-M14-170): test_secret_wire 22/22 — new
      `test_wire_ecdh_hkdf` (two 32-byte items; the request marker as the
      first item's info and the second's salt, the reply marker as the
      first output): success, a malformed reply, a refused reply (the
      marker decoded into okm[0], then okm[1] one byte short — the
      partial outputs wiped on the way out) and a 409 carrying the
      secret: no released or realloc-moved block holds either marker raw
      or as base64, nor the bearer's signature segment, nor the outputs
      after `ehem_hkdf_outputs_free`; device_payload NULL on every
      failure. `test_wire_ecdh` unchanged and green with the new 403
      path. Mutation check (scratchpad step-m14-170/mut/mutation.log,
      mutation2.log): the outputs freed without the zeroize, the reply
      without `EHEM_PROTO_SECRET`, the tree freed with a plain
      `ehem_json_free`, the body string freed plainly, the body printed
      and its tree freed plainly — each killed by test_secret_wire.
      Green under `./dev test asan` too.

      — 2026-11-27 (STEP-M14-230): test_secret_wire 27/27 — new
      `test_wire_hpke_seal` (to a kid) and `test_wire_hpke_seal_pubkey` (to
      an external key; the any-token rule reuses the prefetched bearer):
      the 32-byte message is the request marker — success, a malformed
      reply, a refused reply (ct one byte short) and a 409 — no released
      block holds it raw or as base64, nor the bearer's signature segment,
      and the plain reply keeps its payload; `test_wire_hpke_open`: the
      plaintext is the reply marker — success (the output equals it), a
      malformed reply, a refused reply (31 bytes decoded into the output
      buffer, then refused for its length) and a 409 carrying the secret —
      no released block holds it, device_payload NULL on every failure, nor
      after `ehem_hpke_opened_free`. Mutation check (scratch copy,
      scratchpad step-m14-230/mut/mutation.log): the open reply without
      `EHEM_PROTO_SECRET`, its tree freed plainly, the seal body printed /
      its tree freed plainly, the body string freed plainly, the base64
      scratch unwiped, a refused decode unwiped and `ehem_hpke_opened_free`
      without the zeroize — each killed by test_secret_wire (20 of 20
      proto_hpke.c mutants killed in all, by test_secret_wire or
      test_hpke). Green under `./dev test asan` too.
- [x] Unit: a secret-bearing request that fails with a malformed body
      leaves `ehem_last_error()->device_payload` NULL; a non-secret request
      keeps today's payload copy. — 2026-11-27 (STEP-M14-190):
      test_secret_wire `test_payload_secret_vs_normal` (`ehem_ecdh` on a
      malformed body → PROTOCOL, payload NULL, message
      `/api/crypto/ecdh: malformed JSON response`; a non-object reply the
      same; `ehem_sign` on the same body → PROTOCOL with the body in
      `device_payload`), and every secret case's failure variants
      (payload NULL) beside the plain-reply cases (`ehem_wrap`,
      `ehem_hmac_verify`: payload kept); test_auth
      `test_login_post_401_auth_failed` now asserts NULL. — 2026-11-27
      (STEP-M14-230): test_hpke `test_open_bad_replies` (every PROTOCOL
      reply of `ehem_hpke_open` → device_payload NULL) and the
      test_secret_wire HPKE cases (open: NULL on every failure; seal, a
      plain reply: the payload kept).
- [x] The default transport's response buffer growth wipes the old block
      (unit test of the write callback through the existing curl seam, or
      code review recorded when no seam reaches it). — 2026-11-27
      (STEP-M14-190): the callback is `ehem_curl_write_cb` in
      transport_curl.h (the `ehem_curl_map_error` seam) with a `released`
      test hook; test_transport_curl `test_write_cb_growth_wipes` — 7000 B
      in 700-B chunks outgrow 1024 → 2048 → 4096 → 8192, every released
      block all zero, the body intact and NUL-terminated,
      `ehem_curl_body_free` wipes the last block, an overflowing size ×
      nmemb aborts; mutants without either wipe fail it.
- [x] `./dev ci` (gcc + clang), `./dev ci --openssl` and `./dev test asan`
      green with the scrub path in place (no leak, no use after free).
      — 2026-11-27 (STEP-M14-190): gcc 43/43, clang 43/43, OpenSSL gcc /
      clang 43/43, ASan 43/43 with no AddressSanitizer / LeakSanitizer
      report; 0 warning lines.
      — 2026-11-27 (STEP-M14-200, `ehem_random` on the path): gcc /
      clang 44/44, OpenSSL gcc / clang 44/44, ASan 44/44, no sanitizer
      report, 0 warning lines.
      — 2026-11-27 (STEP-M14-230, `ehem_hpke_seal` / `_open` on the path):
      gcc / clang 50/50, OpenSSL gcc / clang 50/50, ASan 50/50, no
      sanitizer report, 0 warning lines.
- [x] docs/API-GUIDE.md "Conventions" states what is wiped and what is out
      of scope. — 2026-11-27 (STEP-M14-190): "Memory and ownership" (the
      wire copies, the reply list, `device_payload` NULL, the out-of-scope
      list), "Error model" (the payload exception), a "Migrating from 1.x"
      row for the payload change.
