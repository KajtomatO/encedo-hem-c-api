---
id: REQ-API-002
title: No mutable global state outside the context
status: verified
priority: must
revision: 6   # 2026-12-05 (STEP-M14-300 done): needs-reverify → verified — the rev-5 criterion ticked at the user's decision (2026-12-03); test_context.c (verifies) green on every ci.yml unit leg of the RC push run 47445687566 and of the v2.0.0-rc1 tag run 47450597333. Rev 5: 2026-12-03 (STEP-M14-300, §6.1 change approved by the user — decision of 2026-12-03, "Amend wording (Recommended)": "§6.1: the REQ names the sanctioned exceptions (test-only hooks whose defaults production code never changes; cJSON's write-only error record). No code change at the RC gate. I add a BACKLOG item: move the hooks into a test-only library variant and patch cJSON's global."): MEANING CHANGE — the statement and criterion 1 name the sanctioned exceptions as found: the global-init pair with its guard flag; the four test-only hooks (written only by their setters, which no library code calls, no public header declares and the shared library does not export); vendored cJSON's own file-scope objects (the parse-error record every parse writes and the SDK never reads; the allocator hooks and version buffer only uncalled cJSON functions write); none holds per-connection state. Criterion 1 ticked with evidence produced today; verified → needs-reverify (§6.2 step 5); no code change (src/context.c:363's stale comment says the same now; BACKLOG.md candidate of 2026-12-03). A test_context.c citation moved to the lines the new tracked context tests shifted it to. Rev 4: 2026-12-02 (STEP-M14-300, record only): criteria 2 and 3 ticked with current evidence (the records sweep found at STEP-M14-195); criterion 1 left open — the scan finds writable file-scope objects besides the global-init flag (four test seams; vendored cJSON's parse-error record, its allocator hooks and version buffer), reported to the RC gate for a decision; no meaning change, status kept. Rev 3: (no revision comment; the rev 3 note is in source:)
source: ARCHITECTURE.md §1, §4 (context-based, no global state); HEM-GEN-5 (consumer extract); rev 3 — wording 2026-10-12 (M12 decomposition, §6.2 approved in chat; the obligation is unchanged, status kept): the global-init pair is described backend-generically — wolfCrypt's `wolfCrypt_Init` on the default backend, `OPENSSL_init_crypto` on the OpenSSL backend of REQ-BUILD-007 (whose cleanup is a deliberate no-op so the pair stays idempotent) — and REQ-API-010's compatibility check runs inside `ehem_global_init` without touching the global state when it refuses; rev 5 — §6.1 change, user decision 2026-12-03 at the STEP-M14-300 RC gate ("Amend wording (Recommended)"), verbatim: "§6.1: the REQ names the sanctioned exceptions (test-only hooks whose defaults production code never changes; cJSON's write-only error record). No code change at the RC gate. I add a BACKLOG item: move the hooks into a test-only library variant and patch cJSON's global."; raised by the STEP-M14-300 records sweep (2026-12-02: `objdump -t` lists eight writable file-scope objects in libencedo-hem.a, the global-init flag among them)
depends_on: ["REQ-API-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions", "ARCHITECTURE.md#1-decisions-fixed"]
---

# No mutable global state outside the context

The library SHALL NOT keep mutable state outside `ehem_ctx` instances,
except these sanctioned exceptions, none of which holds per-connection
state:
- the documented, idempotent `ehem_global_init` / `ehem_global_cleanup`
  pair that exists only to wrap the backends' process-global
  initialization (libcurl's `curl_global_init`; the crypto backend's —
  wolfCrypt's `wolfCrypt_Init` on the default backend,
  `OPENSSL_init_crypto` on the OpenSSL backend of REQ-BUILD-007), with
  its one guard flag;
- test-only hooks: file-scope values whose defaults production code never
  changes — only their setters write them, no library code calls a
  setter, no public header (`include/ehem/`) declares one, and the shared
  library does not export them;
- vendored cJSON's (REQ-BUILD-003) own file-scope objects: its
  parse-error record, which every parse writes and the SDK never reads
  (no `cJSON_GetErrorPtr` call), and its allocator hooks and version
  buffer, which only cJSON functions the SDK never calls
  (`cJSON_InitHooks`, `cJSON_Version`) write.

**Rationale:** Contexts must be independent (multiple HEMs per process) and
the state layout must allow adding a per-context lock later without redesign
(mirrors HEM-GEN-5). `curl_global_init` and the crypto backend's init are
the two unavoidable process-global steps (`wolfCrypt_Init` initializes
wolfSSL's global mutexes, mandatory on Windows); they are isolated and
documented rather than hidden. *(Rev 3, 2026-10-12: on OpenSSL the
cleanup is a no-op — `OPENSSL_cleanup` is one-shot and would break
init-after-cleanup; REQ-API-010's compatibility check runs inside
`ehem_global_init` and a refused init leaves the global state untouched,
so cleanup after a refusal is a no-op and a later init re-checks — the
idempotency criterion below is extended by that REQ.)* *(Rev 5,
2026-12-03, §6.1 — the user's decision of that day: the STEP-M14-300
records sweep found, besides the guard flag, four test-only hooks — the
auth clock, the PBKDF2 iteration count, the forced backend mismatch and
the confirm poll interval, which let the tests reach paths no option
reaches — and cJSON's own objects. A shipped program never changes the
hooks' defaults. cJSON's parse-error record is a formal data race when two
contexts parse on two threads at once, benign because the SDK never reads
it. The hooks are global, hidden-visibility symbols in the static
library, so a program that links it can call them. BACKLOG.md's candidate
of 2026-12-03 — the hooks built only into a test-support library variant,
cJSON patched to stop writing its global — shrinks these exceptions.)*

**Acceptance criteria:**
- [x] No file-scope mutable variables in library sources outside the
      global-init wrapper and the statement's sanctioned exceptions — the
      test-only hooks (written only by their setters; no setter called
      from src/, declared in `include/ehem/` or exported by the shared
      library) and vendored cJSON's own objects (the parse-error record
      the SDK never reads; the allocator hooks and version buffer that
      only the uncalled `cJSON_InitHooks` / `cJSON_Version` write)
      (reviewable by grep for `static` non-const data and by
      `objdump -t` over the static library). — 2026-12-03
      (STEP-M14-300): `objdump -t` over a gcc scratch build's
      libencedo-hem.a lists eight writable objects (.bss / .data /
      .data.rel; every other data object is .rodata or .data.rel.ro): the
      guard `g_global_ready` (src/context.c:374, written only by
      `ehem_global_init` / `ehem_global_cleanup`, :388, :398); the hooks
      `g_now_fn` (src/proto_auth.c:74, written only at :83 by
      `ehem_auth_test_set_clock`), `g_kdf_iters` (:87; :96,
      `ehem_auth_test_set_kdf_iters`), `g_force_mismatch`
      (src/crypto_shim_common.c:77; :81,
      `ehem_crypto_test_force_mismatch`), `g_poll_interval_ms`
      (src/proto_ext.c:711; :715, `ehem_ext_test_set_poll_interval`);
      cJSON's `global_error` (src/vendor/cjson/cJSON.c:92; written at
      :1110-1111 and :1177 by every `cJSON_ParseWithLengthOpts`, read
      only by `cJSON_GetErrorPtr`, :96), `global_hooks` (:186; written
      only by `cJSON_InitHooks`, :209-237) and `cJSON_Version`'s buffer
      (:126; written only at :127). A grep for non-const `static` data
      in src/*.c finds the same five SDK objects and no other (none in
      crypto_shim_openssl.c; the one function-local static,
      crypto_shim_wolfssl.c:852, is const). `git grep` finds the four
      setters declared only in src/ headers (src/proto_auth.h:246, :265;
      src/crypto_shim.h:294; src/proto_ext.h:18), none in include/, no
      caller in src/ (the callers are in tests/unit, tests/support and
      tests/consumer), and no `cJSON_InitHooks` / `cJSON_Version` /
      `cJSON_GetErrorPtr` call outside src/vendor/cjson (the SDK parses
      through src/json.c:32, :46, :482). `nm -D --defined-only` of
      libencedo-hem.so.2.0.0: 133 symbols, no `_test_` one (the setters
      are local `t` there); in the .a they are global with hidden
      visibility (`objdump -t`: `.hidden`).
- [x] `ehem_global_init`/`ehem_global_cleanup` are idempotent (unit test:
      double init, double cleanup, init-after-cleanup). — 2026-12-02
      (STEP-M14-300): test_context `test_global_init_cleanup_idempotent`
      (test_context.c:398-408: init, init, cleanup, cleanup, init, cleanup
      — each init `EHEM_OK`, no crash) and, for REQ-API-010's extension,
      test_backend_compat `test_refusal_leaves_global_state_untouched`
      (test_backend_compat.c:82: cleanup after a refused init is a no-op,
      a later init succeeds); both passed in a gcc and in an ASan
      scratch build.
- [x] All per-connection state is reachable only from the `ehem_ctx` struct.
      — 2026-12-02 (STEP-M14-300): the URL, timeouts, TLS mode / CA path,
      transport handle, check-in and confirm settings, the session state
      and the last-error detail are the struct of src/context.h:27-74 and
      what it owns (`struct ehem_auth`, src/proto_auth.c:58-68; the curl
      transport's per-instance state with its own base URL,
      src/transport_curl.c:38). `objdump -t` over the scratch build's
      libencedo-hem.a lists eight writable file-scope objects —
      `g_global_ready` (src/context.c:374), the test seams `g_now_fn`,
      `g_kdf_iters` (src/proto_auth.c:74, 87), `g_force_mismatch`
      (src/crypto_shim_common.c:77), `g_poll_interval_ms`
      (src/proto_ext.c:711), and vendored cJSON's `global_error`,
      `global_hooks` and `cJSON_Version`'s buffer — none of them holds
      per-connection state (cJSON's `global_error` is a parse-error
      position the SDK never reads; no `cJSON_GetErrorPtr` call in src/).
