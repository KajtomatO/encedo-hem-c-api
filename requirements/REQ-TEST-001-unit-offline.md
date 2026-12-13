---
id: REQ-TEST-001
title: Unit suite runs offline through injected fake transport
status: verified
priority: must
revision: 2   # 2026-12-02 (STEP-M14-300, record only): the records sweep — all three criteria ticked with evidence re-checked on the RC tree (both backends' unit suites under strace, CI run 46328045560's MinGW legs); no meaning change, status kept. Rev 1: 
source: ARCHITECTURE.md §9 (Testing policy); §1 (CMocka decision)
depends_on: ["REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy"]
---

# Unit suite runs offline through injected fake transport

Unit tests (CTest label `unit`) SHALL run entirely without network access,
exercising the library through an injected fake transport.

**Rationale:** Offline unit tests run on every build on both platforms and
in CI without a device. The fake transport (canned request→response pairs,
request capture for assertions) lives in `tests/support/` and is the
concrete payoff of the vtable seam (REQ-NET-001).

**Acceptance criteria:**
- [x] A fake transport exists in `tests/support/` supporting canned
      responses and capture of the outgoing request for assertions. —
      2026-12-02 (STEP-M14-300): tests/support/fake_transport.h / .c:
      canned outcomes queued FIFO (`fake_transport_push_response`,
      fake_transport.h:51 — a transport error or an HTTP status + body;
      also `_push_tls_expired`, `_set_default_rc`, `_set_detail`) and
      every outgoing request deep-copied (`fake_transport_request_count` /
      `_request` / `_request_header`, fake_transport.h:71-80: method, path,
      headers, body, TLS override, fresh-connection flag); test_transport
      `test_get_roundtrip_both_directions` / `test_post_body_captured`
      (test_transport.c:36, :87) assert both directions — green.
- [x] All tests labeled `unit` pass with no network interface use (no real
      sockets; verifiable by running with networking disabled). —
      2026-12-02 (STEP-M14-300): `ctest -L unit` 54/54 green on fresh gcc
      builds of both backends (wolfSSL, OpenSSL), each run under `strace -f
      -e trace=socket,socketpair,connect,bind,listen,sendto,sendmsg` over
      ctest and every child: no such syscall in either trace (only SIGCHLD
      lines); a control run of a public-API probe under the same filter
      records its `socket(AF_INET…)` and `connect`. A run in an empty
      network namespace was not possible on the dev host (unprivileged user
      namespaces off: `kernel.apparmor_restrict_unprivileged_userns = 1`);
      the trace shows the stronger fact, no socket at all.
- [x] Unit tests are written in CMocka and run via `ctest -L unit` on
      Linux and Windows (MinGW). — 2026-12-02 (STEP-M14-300): the 46
      tests/unit/test_*.c programs include `<cmocka.h>`, run
      `cmocka_run_group_tests` and are registered by `ehem_add_unit_test`
      (tests/CMakeLists.txt:32-44: links cmocka::cmocka, label `unit`;
      :13-27 makes cmocka mandatory); the label's other 8 entries are the
      gates (export_symbols, public_headers_dep_free, docs_coverage,
      ascii_strings, tests_backend_free, ci_workflow, consumer_interface,
      subdir_consumer). Linux: the 54/54 above. Windows: CI run
      46328045560 (the push of 7676cc6; no src change up to the RC tree,
      whose include / tests changes are comments and tests only), the
      four MSYS2 MinGW legs ran `ctest --test-dir build -L
      unit --output-on-failure` — 53/53 (default, shared-only, OpenSSL)
      and 52/52 (static-only) passed — read with `gh run view --log`.
