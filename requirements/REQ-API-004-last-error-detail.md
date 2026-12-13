---
id: REQ-API-004
title: Retrievable last-error detail on the context
status: verified
priority: must
revision: 4   # 2026-12-03 (STEP-M14-300, record only): criterion 3's scratch-probe evidence replaced by the tracked case test_context `test_last_error_reset_by_successful_call`; its test_context.c line citation moved to the shifted lines; no meaning change, status kept. Rev 3: 2026-12-02 (STEP-M14-300, record only): the three acceptance criteria ticked with current evidence (the records sweep found at STEP-M14-195 — set verified in M1 without ticking); no meaning change, status kept. Rev 2: 2026-10-09 (STEP-M10-060, mini §6.2 in chat): `tls_expired` field APPENDED to ehem_error — the public form of the REQ-NET-005 expired-certificate classification, needed by hem-tool `recovery` (REQ-TOOL-023). Context-owned struct, append-only → ABI-safe (REQ-API-008); no criterion changes, status kept.
source: ARCHITECTURE.md §4 (Errors)
depends_on: ["REQ-API-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#4-public-api--conventions"]
---

# Retrievable last-error detail on the context

After a failed call, the context SHALL make retrievable — via
`ehem_last_error` — the last HTTP status code, the device error payload (if
any), and a human-readable message.

**Rationale:** The enum (REQ-API-003) is for programmatic branching; humans
debugging a failure need the raw HTTP status and device error body. Keeping
detail on the context (not in every return) keeps signatures simple, which
is acceptable under the 1.x single-thread-per-context rule.

**Acceptance criteria:**
- [x] `ehem_last_error` returns HTTP status, device error payload, and
      message after a failing call (unit test with fake transport returning
      an HTTP error). — 2026-12-02 (STEP-M14-300): test_auth
      `test_scoped_403_scope_denied` (test_auth.c:1313-1345: the fake
      transport answers 403 with `{"error":"scope not granted"}` →
      `http_status` 403, `device_payload` carrying the body, `message`
      "... HTTP 403 (scope, role or device policy; declared scope ...)");
      test_checkin `test_checkin_leg_errors` (test_checkin.c:222: per
      failing leg the status, the exact message and the payload). Passed
      in a gcc and in an ASan scratch build.
- [x] Detail is valid until the next API call on the same context and is
      owned by the context (caller does not free it). — 2026-12-02
      (STEP-M14-300): documented at include/ehem/ehem.h:331-338; the
      struct and its strings live in the context (src/context.h:69-74:
      `last_error`, the heap copy `err_payload`, the inline
      `err_message`), are replaced on the next call (`ehem_ctx_clear_error`,
      src/context.c:198, called on entry by the bindings — 82 call sites in
      src/proto_*.c) and released by `ehem_ctx_destroy` (context.c:352);
      test_arg_refusal (one case per module: the next call's refusal
      replaces a device 500 + payload with its own detail); test_context
      `test_last_error_set_and_reset` reads the detail and never frees it
      — LeakSanitizer clean in the ASan scratch build.
- [x] After a successful call the detail is reset/empty. — 2026-12-02
      (STEP-M14-300): test_context `test_last_error_set_and_reset`
      (test_context.c:318-351: a recorded 409 + payload, then the reset
      every binding runs on entry → `http_status` 0, `device_payload`
      NULL, `message` ""); test_system `test_status_oas_ppa`
      (test_system.c:210-212: after a successful `ehem_system_status`,
      `http_status` 0 and `message` ""). — 2026-12-03 (STEP-M14-300): the
      scratch probe this box cited is now the tracked case test_context
      `test_last_error_reset_by_successful_call` (test_context.c:357-388).
      Over the fake transport, `ehem_system_version` fails with 500 + body
      (detail 500 / the body / a message), then succeeds on the same
      context. The same `ehem_error` then reads 0 / NULL / "" /
      `tls_expired` 0 (`assert_detail_empty`, test_context.c:43-52).
      test_context 15/15 and the unit label 54/54 in scratch builds: gcc
      and clang on wolfSSL and on OpenSSL, plus a gcc `EHEM_SANITIZE=ON`
      build (ASan/UBSan, LeakSanitizer active) with no sanitizer report.
      A scratch mutant without the reset on entry to `ehem_system_version`
      (src/proto_system.c:344) fails this case and
      `test_two_contexts_fake_transport`, while
      `test_last_error_set_and_reset` still passes.
