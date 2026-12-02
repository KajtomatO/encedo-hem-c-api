---
id: REQ-NET-001
title: All network I/O behind an injectable transport vtable
status: verified
priority: must
revision: 2   # 2026-12-02 (STEP-M14-300, record only): the records sweep — all three criteria ticked with evidence re-checked on the RC tree (the boxes were never ticked when the status was set at M1-M2); no meaning change, status kept. Rev 1: 
source: ARCHITECTURE.md §7; §1 (transport injection decision)
depends_on: ["REQ-API-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#1-decisions-fixed"]
---

# All network I/O behind an injectable transport vtable

All HTTP(S) traffic SHALL pass through a transport vtable — create/destroy
plus a single send operation mapping a request (method, path, headers,
body, timeouts) to a response (status, headers, body) — which context
options can override with a caller-supplied implementation.

**Rationale:** The vtable seam is what makes every protocol and auth test
runnable offline (fake transport) and keeps libcurl swappable. The
transport knows nothing about JSON or authentication; headers arrive
prepared by the caller.

**Acceptance criteria:**
- [x] The vtable type is defined in one place; protocol bindings reach the
      network only through it (no direct libcurl calls outside the default
      transport implementation — greppable). — 2026-12-02 (STEP-M14-300):
      `ehem_transport_ops` and `struct ehem_transport` are defined only in
      src/transport.h:94-115 (include/ehem/ehem.h:146 forward-declares the
      opaque type); every request is dispatched by `ehem_transport_send`
      (src/transport.c:16-24), called only from src/proto_common.c:364 and
      src/proto_notify.c:118; `git grep -n -E
      '\bcurl_[a-z_]+\s*\(|\bCURL[A-Z_]*\b|#\s*include\s*[<"]curl/' -- src
      ':!src/vendor'` hits only src/transport_curl.c and its private header
      src/transport_curl.h (included by transport_curl.c and
      tests/unit/test_transport_curl.c only).
- [x] Context options accept a caller-supplied transport; when set, no
      libcurl code runs (unit tests exercise a binding end-to-end through
      the fake transport). — 2026-12-02 (STEP-M14-300):
      src/context.c:156-160 borrows `ehem_options.transport`; :317-330 runs
      `ehem_global_init` and `ehem_transport_default_new` only when no
      override is set. test_transport (`ctx_with_fake`,
      test_transport.c:21-32: the context exposes exactly the injected
      transport) and test_system (24 cases: `ehem_system_status`,
      `ehem_system_version` and the firmware check end to end through the
      fake, e.g. `test_status_oas_ppa`, test_system.c:167) green; both run
      under gdb with a breakpoint on each of the 108 `curl_*` functions
      (libcurl's API and the default transport's own) hit none of them,
      while the control, test_transport_curl (the default transport), hits
      66.
- [x] The request carries per-call timeouts so later flows (mobile confirm)
      can pass longer waits without vtable changes. — 2026-12-02
      (STEP-M14-300): `ehem_request.connect_timeout_ms` /
      `total_timeout_ms` (src/transport.h:62-63), filled per request by
      both request builders (src/proto_common.c:355-356,
      src/proto_notify.c:113-114) and applied on every send by the default
      transport (src/transport_curl.c:426-431); the ops table (`send`,
      `last_detail`, `last_tls_expired`, `destroy`) has no timeout member;
      test_transport `test_get_roundtrip_both_directions`
      (test_transport.c:36) sends a request carrying 4000 / 9000 ms through
      the fake — green.
