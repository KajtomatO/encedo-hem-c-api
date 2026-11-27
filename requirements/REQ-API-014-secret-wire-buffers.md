---
id: REQ-API-014
title: Secret-bearing request and response buffers wiped before release
status: approved
priority: must
revision: 1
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
- [ ] One internal scrub path exists (e.g. a zeroize-then-free helper for
      strings and a JSON free that wipes every string node before
      `cJSON_Delete`), and every binding in the list above releases its
      request body, response body and JSON tree through it (code review
      recorded; `grep` lists the call sites).
- [ ] Unit (Linux, a dedicated test binary with a link-time wrapper around
      `free` and `realloc`, fake transport): for one request of each listed
      binding — success, a malformed reply (PROTOCOL) and a device error —
      no block released during the call contains the test's marker bytes,
      raw or as base64.
- [ ] Unit: a secret-bearing request that fails with a malformed body
      leaves `ehem_last_error()->device_payload` NULL; a non-secret request
      keeps today's payload copy.
- [ ] The default transport's response buffer growth wipes the old block
      (unit test of the write callback through the existing curl seam, or
      code review recorded when no seam reaches it).
- [ ] `./dev ci` (gcc + clang), `./dev ci --openssl` and `./dev test asan`
      green with the scrub path in place (no leak, no use after free).
- [ ] docs/API-GUIDE.md "Conventions" states what is wiped and what is out
      of scope.
