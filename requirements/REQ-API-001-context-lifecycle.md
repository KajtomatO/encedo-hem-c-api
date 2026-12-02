---
id: REQ-API-001
title: Opaque context handle with create/destroy lifecycle
status: verified
priority: must
revision: 2   # 2026-12-02 (STEP-M14-300, record only): the four acceptance criteria ticked with current evidence (the records sweep found at STEP-M14-195 — set verified in M1 without ticking); no meaning change, status kept. Rev 1: (no revision comment)
source: ARCHITECTURE.md §4; HEM-SDK-1 (requirements/start_point/encedo-pkcs11/REQUIREMENTS-hem.md)
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions"]
---

# Opaque context handle with create/destroy lifecycle

The SDK SHALL expose an opaque context handle (`ehem_ctx`), created from a
device URL plus an options structure and destroyed by a single call that
releases every resource the context owns.

**Rationale:** One context = one HEM instance. encedo-pkcs11 needs one
connection per slot, i.e. several independent contexts in one process
(HEM-SDK-1, HEM-CFG-1 upstream). An opaque handle keeps the ABI stable and
hides all third-party types.

**Acceptance criteria:**
- [x] `ehem_ctx` is opaque in public headers (forward-declared struct only).
      — 2026-12-02 (STEP-M14-300): `grep -rn 'struct ehem_ctx' include/`
      → one line, include/ehem/ehem.h:291 `typedef struct ehem_ctx
      ehem_ctx;`; the struct is defined only in the internal
      src/context.h:27.
- [x] Create takes a URL and an options struct (timeouts, TLS trust,
      transport override); invalid arguments return `EHEM_ERR_ARG`.
      — 2026-12-02 (STEP-M14-300): `ehem_ctx_create(url, opts, out)`
      (include/ehem/ehem.h:300-302) with `ehem_options` (ehem.h:175-274:
      connect / total timeouts, `tls_mode` + `ca_file`, the `transport`
      override); test_context `test_create_rejects_bad_args`
      (test_context.c:32-50: NULL URL, `ftp://`, `https://` without a
      host, `out` NULL → `EHEM_ERR_ARG`, *out NULL),
      `test_options_ca_file_requires_path` (CA_FILE without a path →
      ARG), `test_options_uninitialized_rejected` (abi_size 0 → ARG),
      `test_options_init_and_apply`; the override carries every
      fake-transport unit test (e.g. test_transport.c:27). test_context
      13/13 in a gcc and in an ASan scratch build.
- [x] Two contexts for different URLs coexist in one process without
      interference (unit test via fake transport). — 2026-12-02
      (STEP-M14-300): test_context `test_two_contexts_independent`
      (test_context.c:59-77: `https://one.local` and
      `http://two.local:8080` live together; a failure recorded on one is
      absent from the other); over the fake transport, test_ext
      `test_validate_406_and_args` (test_ext.c:510-525: a second context,
      opened on its own fake transport while the first is live, takes a
      409 — the detail is its own, exactly one request on its own
      transport); and a scratch cmocka probe of the exact form run now
      (the two URLs above, one fake transport each, interleaved
      `ehem_system_version`: 500 + body on one, 200 on the other — each
      context its own detail, one request per transport, the second still
      served after the first is destroyed), passed in the gcc and the
      ASan/LSan scratch builds.
- [x] Destroy frees all context resources; destroy of NULL is a safe no-op
      (verified with ASan/LSan in the unit suite). — 2026-12-02
      (STEP-M14-300): src/context.c:336-356 releases the owned transport,
      the auth state (zeroized), the URL, CA path, check-in URL and error
      payload, then wipes and frees the struct; test_context
      `test_destroy_null_is_safe` (test_context.c:52-56); the unit suite
      54/54 in a gcc `EHEM_SANITIZE=ON` scratch build (ASan/UBSan;
      LeakSanitizer active on this host — a deliberate 77-byte leak is
      reported) with no sanitizer report.
