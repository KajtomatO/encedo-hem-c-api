# Offline unit tests (label `unit`).

ehem_add_unit_test(test_version SOURCES test_version.c)

# REQ-BUILD-003: JSON round-trips through the internal helper layer.
ehem_add_unit_test(test_json SOURCES test_json.c)

# REQ-API-001..004: context lifecycle, options, error enum, last-error.
ehem_add_unit_test(test_context SOURCES test_context.c)

# REQ-API-004: an argument refusal replaces the previous call's detail — one
# case per module (STEP-M14-190's sweep; key update / derive have their own).
ehem_add_unit_test(test_arg_refusal SOURCES test_arg_refusal.c)

# REQ-API-010: crypto-backend compatibility check at ehem_global_init — the
# seam-forced refusals, implicit-init propagation, idempotency across a refusal.
ehem_add_unit_test(test_backend_compat SOURCES test_backend_compat.c)

# REQ-API-011: build information. The expected values come from the build's
# own dependency discovery (pkg-config / FindOpenSSL, FindCURL, the link-mode
# detection in the top-level CMakeLists.txt) — no test includes a backend header.
ehem_add_unit_test(test_build_info SOURCES test_build_info.c)
target_compile_definitions(test_build_info PRIVATE
  EHEM_TEST_CRYPTO_BACKEND="${EHEM_CRYPTO_NAME}"
  EHEM_TEST_CRYPTO_VERSION="${EHEM_CRYPTO_VERSION}"
  EHEM_TEST_CRYPTO_LINK="${EHEM_CRYPTO_LINK}"
  EHEM_TEST_TRANSPORT_VERSION="${EHEM_CURL_VERSION}"
  EHEM_TEST_TRANSPORT_LINK="${EHEM_TRANSPORT_LINK}")

# REQ-NET-001, REQ-TEST-001: transport vtable seam via the injected fake.
ehem_add_unit_test(test_transport SOURCES test_transport.c)

# REQ-NET-002..004: default (libcurl) transport error mapping + option plumbing.
ehem_add_unit_test(test_transport_curl SOURCES test_transport_curl.c)

# REQ-SYS-001, REQ-SYS-002, REQ-API-005: system status/version bindings.
ehem_add_unit_test(test_system SOURCES test_system.c)

# REQ-SYS-003, REQ-NET-005: check-in flow + automatic certificate recovery.
ehem_add_unit_test(test_checkin SOURCES test_checkin.c)

# REQ-SYS-006: public cert-inspection helper (serial + validity) — what
# hem-tool's cert-install skip-if-current builds on (encedo-hem-tool).
ehem_add_unit_test(test_cert SOURCES test_cert.c)

# REQ-TEST-006: simulated ExtAuth authenticator — shim AES-128-CBC vector,
# scheme-A codec (round-trip, firmware-construction cross-check, tamper),
# HS256 JWT build/open/peek (M8).
ehem_add_unit_test(test_ext_sim SOURCES test_ext_sim.c)

# REQ-AUTH-006: ExtAuth pairing bindings init/validate/mac (M8).
ehem_add_unit_test(test_ext SOURCES test_ext.c)

# REQ-AUTH-008: notification-broker client (M8).
ehem_add_unit_test(test_notify SOURCES test_notify.c)

# REQ-AUTH-009: mobile confirmation engine — pollable + blocking wait (M8).
ehem_add_unit_test(test_confirm SOURCES test_confirm.c)

# REQ-AUTH-010: mobile login mode via the ensure-token chokepoint (M8).
ehem_add_unit_test(test_mobile SOURCES test_mobile.c)

# The 18 hem-tool unit tests, the forced-mismatch CLI run and their helpers
# moved to encedo-hem-tool (c/tests/unit) with the tool — M13, 2026-10-28.

# REQ-SYS-004, REQ-SYS-005: config GET / cert install / reboot bindings;
# REQ-SYS-014 / REQ-SYS-022: the classic and factory wipe.
ehem_add_unit_test(test_config SOURCES test_config.c)

# REQ-SYS-018, REQ-SYS-019: the nonce-bound GET attestation (path encoding,
# the genuine prefix check) and the attestation POST (bodies per PoP method,
# the token choice, the guards with zero I/O, the JWT decode, the statuses).
ehem_add_unit_test(test_attest SOURCES test_attest.c)

# REQ-SYS-016, REQ-SYS-017: the key-storage reclaim — defrag/check report,
# defrag/start outcomes (202 / 200 / 409 with the report), the internal
# empty-2xx request variant.
ehem_add_unit_test(test_defrag SOURCES test_defrag.c)

# REQ-KEY-001: keymgmt list binding + full-repository walk (pagination).
ehem_add_unit_test(test_keymgmt SOURCES test_keymgmt.c)

# REQ-KEY-006: key-type classifier (pure — no transport, no crypto backend).
ehem_add_unit_test(test_keytype SOURCES test_keytype.c)

# REQ-OPS-001: exdsa sign binding — body/scope/decode/error mapping.
ehem_add_unit_test(test_sign SOURCES test_sign.c)

# REQ-OPS-003: exdsa verify binding — body/empty-200/scope-share/error mapping.
ehem_add_unit_test(test_verify SOURCES test_verify.c)

# REQ-OPS-004: ecdh binding — peer selection, body bytes, decode, errors.
ehem_add_unit_test(test_ecdh SOURCES test_ecdh.c)

# REQ-OPS-013: ecdh HKDF derivations (hkdf_args) — bodies, guards with zero
# I/O, the reply count / lengths, the statuses, the shared token.
ehem_add_unit_test(test_ecdh_hkdf SOURCES test_ecdh_hkdf.c)

# REQ-OPS-005: hmac hash/verify bindings — flows, bodies, bounds, errors.
ehem_add_unit_test(test_hmac SOURCES test_hmac.c)

# REQ-OPS-006: cipher encrypt/decrypt bindings — bodies, shapes, bounds.
ehem_add_unit_test(test_cipher SOURCES test_cipher.c)

# REQ-OPS-007/008: ML-KEM + ML-DSA bindings — bodies, the ML-DSA modes and
# their guards, the 1.3.1 status tables, the 7300 B verify boundary.
ehem_add_unit_test(test_pqc SOURCES test_pqc.c)

# REQ-OPS-014: X-Wing encaps / decaps — bodies, the two-value scope set (one
# acquisition, the 401 set re-acquisition), guards, replies, statuses.
ehem_add_unit_test(test_xwing SOURCES test_xwing.c)

# REQ-OPS-015 / 016: HPKE seal / open — the params struct and abi_size, the
# bodies, the scope per recipient kind (kid, the X-Wing set, the any-token
# posture for a pubkey), every guard with zero I/O, the replies, statuses.
ehem_add_unit_test(test_hpke SOURCES test_hpke.c)

# REQ-OPS-011: crypto/kdf — bodies, guards with zero I/O, the exact okm
# length, the status table, the zeroed caller buffer, the shared token.
ehem_add_unit_test(test_kdf SOURCES test_kdf.c)

# REQ-OPS-012: hmac/otp generate / verify — bodies, guards with zero I/O, the
# reply checks, verified true / false / malformed, the clock 409 detail.
ehem_add_unit_test(test_otp SOURCES test_otp.c)

# The KDF / OTP live tests' reference helpers (crypto_ref ref_hmac, kdf_ref
# SP 800-108 / HOTP / TOTP) against RFC 2202 / 4231 / 4226 / 6238 and fixed
# SP 800-108 vectors — a supports-tagged self-check (REQ-OPS-011 / 012).
ehem_add_unit_test(test_otp_ref SOURCES test_otp_ref.c)

# The HPKE live tests' RFC 9180 reference (hpke_ref.c on crypto_ref) against
# the RFC 9180 Appendix A.1 / A.2 / A.3 / A.6 Base vectors and RFC 7748 X448,
# plus fresh-key round trips of every KEM the backend has — a supports-tagged
# self-check (REQ-OPS-015 / 016).
ehem_add_unit_test(test_hpke_ref SOURCES test_hpke_ref.c)

# REQ-API-014: no block released during a secret-bearing call holds the
# secret — every binding on the list, success / malformed / refused / device
# error. Linux only: its own binary, linked with GNU ld's --wrap around free
# and realloc (the wrappers log each released block; malloc_usable_size is
# glibc's) — the static SDK and the test support are linked into it, so the
# SDK's (and vendored cJSON's) calls are the wrapped ones.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  ehem_add_unit_test(test_secret_wire SOURCES test_secret_wire.c)
  target_link_options(test_secret_wire PRIVATE
    "LINKER:--wrap=free" "LINKER:--wrap=realloc")
  # The test's own malloc / realloc / free calls must stay ordinary calls:
  # as builtins the optimizer (-O2 / -O3 — the release job builds the suite
  # in Release) deletes the marker copy into a block that is freed next (a
  # dead store), and the harness self-check then sees nothing. The other
  # half — glibc's `leaf` free hiding the wrappers' state — is the volatile
  # state in test_secret_wire.c.
  target_compile_options(test_secret_wire PRIVATE
    -fno-builtin-malloc -fno-builtin-realloc -fno-builtin-free)
endif()

# REQ-OPS-010: ehem_random over GET /api/crypto/random/<n> — the chunks, the
# exact length, the whole-buffer wipe, the any-token header rules.
ehem_add_unit_test(test_random SOURCES test_random.c)

# REQ-API-013, REQ-NET-007: the 2.0 device status table beside the generic
# cloud table, and the device request limits checked before anything is sent.
ehem_add_unit_test(test_status_map SOURCES test_status_map.c)

# REQ-AUTH-001: crypto shim (PBKDF2 / HMAC-SHA256 / X25519) against RFC vectors.
ehem_add_unit_test(test_crypto SOURCES test_crypto.c)

# REQ-AUTH-001: base64/base64url codecs + eJWT builder vs the python fixture.
ehem_add_unit_test(test_ejwt SOURCES test_ejwt.c)

# REQ-AUTH-001, REQ-AUTH-002: login sequence + scope-keyed token cache.
ehem_add_unit_test(test_auth SOURCES test_auth.c)

# REQ-AUTH-012: BIP39 mnemonic → the Manager's master secret (fixtures produced
# by the Manager's own JavaScript).
ehem_add_unit_test(test_bip39 SOURCES test_bip39.c)

# REQ-AUTH-011: device initialisation binding via the fake transport (M10).
ehem_add_unit_test(test_init SOURCES test_init.c)

# REQ-TEST-008 (+ REQ-TEST-009 support): the live harness's pure checks in
# tests/support/integration_env.h — the firmware gate's fwv rule and the
# certificate-name rule. Offline: no request, no environment.
ehem_add_unit_test(test_live_gate SOURCES test_live_gate.c)

# REQ-BUILD-012 rev 3: the live harness's KDF count (integration_env.h under
# EHEM_TEST_KDF_SEAM, as the SDK's live-test targets compile it) — the strict
# EHEM_TEST_KDF_ITERS parser, the effective count (600 000 when unset) and
# the -sim rule. Pure functions of the value: no environment, no request.
ehem_add_unit_test(test_kdf_env SOURCES test_kdf_env.c)
target_compile_definitions(test_kdf_env PRIVATE EHEM_TEST_KDF_SEAM=1)

# REQ-TEST-010: the disposable-module guard's pure functions in
# tests/support/disposable_env.h — the URL / opt-in / proxy vectors and the
# libcurl URL-parser facts the host rule relies on (curl_url, no request), so a
# libcurl change on any leg (Ubuntu's, MSYS2's) shows up here; and the -sim
# rule. Offline: no request, no environment.
ehem_add_unit_test(test_disposable_guard SOURCES test_disposable_guard.c)
target_link_libraries(test_disposable_guard PRIVATE CURL::libcurl)

# REQ-BUILD-002 rev 2, REQ-BUILD-012, REQ-TEST-002 rev 2: the offline check of
# .github/workflows/ci.yml (and release.yml) — only the `live` job runs a live
# label or sets EHEM_TEST_URL, and that job has the shape REQ-BUILD-012 fixes.
# Plain text rules in a CMake script (no Python, no YAML library), so it runs
# on every leg, Windows included. Registered only where the workflow files are
# part of the source tree (a git checkout).
if(EXISTS ${PROJECT_SOURCE_DIR}/.github/workflows/ci.yml)
  add_test(NAME ci_workflow
    COMMAND ${CMAKE_COMMAND}
      -DEHEM_CI_WORKFLOW=${PROJECT_SOURCE_DIR}/.github/workflows/ci.yml
      -DEHEM_RELEASE_WORKFLOW=${PROJECT_SOURCE_DIR}/.github/workflows/release.yml
      -P ${CMAKE_CURRENT_SOURCE_DIR}/check_ci_workflow.cmake)
  set_tests_properties(ci_workflow PROPERTIES LABELS unit)
endif()

# REQ-NET-002 + REQ-AUTH-001 + REQ-BUILD-007: public headers must not reference
# libcurl, wolfSSL or OpenSSL.
add_test(NAME public_headers_dep_free
  COMMAND ${CMAKE_COMMAND}
    -DEHEM_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_public_headers.cmake)
set_tests_properties(public_headers_dep_free PROPERTIES LABELS unit)

# REQ-BUILD-007: no test knows the crypto backend — only the per-backend
# tests/support/crypto_ref_<backend>.c includes a wolfSSL or OpenSSL header.
add_test(NAME tests_backend_free
  COMMAND ${CMAKE_COMMAND}
    -DEHEM_TESTS_DIR=${PROJECT_SOURCE_DIR}/tests
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_tests_backend_free.cmake)
set_tests_properties(tests_backend_free PROPERTIES LABELS unit)

# REQ-API-006: the shared library must export only ehem_* symbols; REQ-API-012:
# every name of the 2.0 ABI baseline (a working list until the 2.0.0 freeze)
# must still be exported. Scripted nm/objdump check, run as a CTest with the
# `unit` label — wherever a shared library is built (EHEM_BUILD_SHARED,
# REQ-BUILD-006).
if(TARGET encedo-hem)
  add_test(NAME export_symbols
    COMMAND ${CMAKE_COMMAND}
      -DEHEM_SHARED_LIB=$<TARGET_FILE:encedo-hem>
      -DEHEM_EXPORTS_BASELINE=${CMAKE_CURRENT_SOURCE_DIR}/exports_baseline_2.0.txt
      -P ${CMAKE_CURRENT_SOURCE_DIR}/check_exports.cmake)
  set_tests_properties(export_symbols PROPERTIES LABELS unit)
endif()

# REQ-API-007: docs/API-GUIDE.md must index every public symbol (the
# headers are the per-symbol reference; the guide is the map to them).
add_test(NAME docs_coverage
  COMMAND ${CMAKE_COMMAND}
    -DEHEM_INCLUDE_DIR=${PROJECT_SOURCE_DIR}/include
    -DEHEM_DOCS_FILE=${PROJECT_SOURCE_DIR}/docs/API-GUIDE.md
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_docs_coverage.cmake)
set_tests_properties(docs_coverage PROPERTIES LABELS unit)

# REQ-API-009: every string/character literal in the SDK sources
# is ASCII (a small lexer — comments keep their typography; vendored code is
# third-party and excluded).
file(GLOB_RECURSE EHEM_ASCII_SOURCES CONFIGURE_DEPENDS
  ${PROJECT_SOURCE_DIR}/src/*.c ${PROJECT_SOURCE_DIR}/src/*.h
  ${PROJECT_SOURCE_DIR}/include/*.h)
list(FILTER EHEM_ASCII_SOURCES EXCLUDE REGEX "/vendor/")
add_executable(check_ascii_strings check_ascii_strings.c)
target_compile_options(check_ascii_strings PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME ascii_strings COMMAND check_ascii_strings ${EHEM_ASCII_SOURCES})
set_tests_properties(ascii_strings PROPERTIES LABELS unit)
ehem_add_unit_test(test_logger_storage SOURCES test_logger_storage.c)
