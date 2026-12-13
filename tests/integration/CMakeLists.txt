# Integration tests (label `integration`). Real device; skipped unless
# EHEM_TEST_URL is set (REQ-TEST-002). See tests/README.md. Every test here
# carries TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT} (tests/CMakeLists.txt) — the
# helper sets it, the directly declared ones below set it themselves.
#
# Every target of this directory compiles the harness's KDF hook
# (tests/support/integration_env.h, EHEM_TEST_KDF_SEAM; REQ-BUILD-012 rev 3):
# EHEM_TEST_KDF_ITERS, when set, is the PBKDF2 count of every sign-in. Each
# links the static SDK, where the hidden seam lives: the public-API tests
# through ehem_add_integration_test (the static target itself, include/ only),
# the internal-linking ones below through ehem_test_support.
add_compile_definitions(EHEM_TEST_KDF_SEAM=1)

ehem_add_integration_test(test_system_live SOURCES test_system_live.c)

# REQ-SYS-003: live check-in (device + Encedo cloud relay).
ehem_add_integration_test(test_checkin_live SOURCES test_checkin_live.c)

# REQ-SYS-004: live authenticated config GET (public API only); REQ-SYS-011,
# REQ-SYS-018: the attestation GET and its nonce-bound form (local reference
# base64url encoder in the test).
ehem_add_integration_test(test_config_live SOURCES test_config_live.c)

# REQ-SYS-019: live attestation POST — a device-only token, a key token with
# the signature PoP on an EHEMTEST SECP256R1 key, the unknown-kid cases.
# Internal-linking (like test_sign_live) for the test-side checks the SDK does
# not make: the JWT's ES256 signature and the PoP through the crypto shim,
# crypto_ref SHA-1 for the header kid, the base64 codecs and the JSON reader.
add_executable(test_attest_live test_attest_live.c)
target_link_libraries(test_attest_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_attest_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_attest_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_attest_live COMMAND test_attest_live)
set_tests_properties(test_attest_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-SYS-016: live key-storage reclaim report (defrag/check — a dry run,
# nothing written, not audited; public API only). The reclaim itself is the
# disruptive test_defrag_start_live.
ehem_add_integration_test(test_defrag_live SOURCES test_defrag_live.c)

# REQ-KEY-001: live authenticated keymgmt list walk (public API only).
ehem_add_integration_test(test_keymgmt_live SOURCES test_keymgmt_live.c)

# REQ-KEY-004/005, REQ-TEST-003: live create → list → delete round-trip with
# EHEMTEST key hygiene, the 64 / 128 limits round trip, the 1.3.1 mode / type
# strings; REQ-KEY-012: the record create returns (record_out, return_pubkey)
# against ehem_key_get. Exception to the public-API-only rule (like test_keymgmt_get_live):
# the reserved-EXTAID probe drives the INTERNAL ehem_proto_request_json to send
# a create body the public binding refuses, so it links the static lib +
# internal headers via ehem_test_support. Still `integration`.
add_executable(test_keymgmt_mutate_live test_keymgmt_mutate_live.c)
target_link_libraries(test_keymgmt_mutate_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_keymgmt_mutate_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_keymgmt_mutate_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_keymgmt_mutate_live COMMAND test_keymgmt_mutate_live)
set_tests_properties(test_keymgmt_mutate_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-KEY-002: live descr prefix search (hit + no-match); REQ-KEY-011: the
# type / mode filters and with_pubkey against the module's policy (public API
# only).
ehem_add_integration_test(test_keymgmt_search_live SOURCES test_keymgmt_search_live.c)

# REQ-KEY-010: live key list with public keys (EHEM_KEY_LIST_PUBKEY) — the
# module's pubkey_in_list policy read and its branch asserted, the PQC page
# cut met by four ML-KEM keys (public API only).
ehem_add_integration_test(test_keymgmt_list_pubkey_live SOURCES test_keymgmt_list_pubkey_live.c)

# REQ-KEY-003: live single-key get + a per-KID scope probe. Exception to the
# public-API-only rule (like test_auth_live): the scope probe drives the INTERNAL
# ehem_proto_request_json to try scopes the public binding never uses, so it links
# the static lib + internal headers via ehem_test_support. Still `integration`.
add_executable(test_keymgmt_get_live test_keymgmt_get_live.c)
target_link_libraries(test_keymgmt_get_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_keymgmt_get_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_keymgmt_get_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_keymgmt_get_live COMMAND test_keymgmt_get_live)
set_tests_properties(test_keymgmt_get_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-KEY-007/008: live update round-trip + import→ECDH cross-check + the
# unknown-kid / label-required / dedup / type-support probes. Internal-linking
# (crypto shim X25519 + internal request path for the label-less body probe).
add_executable(test_update_import_live test_update_import_live.c)
target_link_libraries(test_update_import_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_update_import_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_update_import_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_update_import_live COMMAND test_update_import_live)
set_tests_properties(test_update_import_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-009: live wrap/unwrap — direct round-trip + tamper + width +
# alignment probes + the ECDH-KEK byte-exact local wc_AesKeyWrap cross-check.
# Internal-linking (shim + the crypto_ref key wrap, either backend).
add_executable(test_wrap_live test_wrap_live.c)
target_link_libraries(test_wrap_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_wrap_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_wrap_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_wrap_live COMMAND test_wrap_live)
set_tests_properties(test_wrap_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-AUTH-008: live broker session probe (GET + POST-with-eid) — the one
# notify endpoint under the plain integration label (REQ-TEST-006).
# Internal-linking (ext_sim JWT peek).
add_executable(test_notify_session_live test_notify_session_live.c)
target_link_libraries(test_notify_session_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_notify_session_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_notify_session_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_notify_session_live COMMAND test_notify_session_live)
set_tests_properties(test_notify_session_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-AUTH-006, REQ-TEST-006: live ExtAuth pairing via the simulated
# authenticator (init → reply → validate → code check → dedup 406 → mac).
# Internal-linking (crypto shim + ext_sim).
add_executable(test_ext_pair_live test_ext_pair_live.c)
target_link_libraries(test_ext_pair_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_ext_pair_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_ext_pair_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_ext_pair_live COMMAND test_ext_pair_live)
set_tests_properties(test_ext_pair_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-AUTH-007, REQ-TEST-006: live ExtAuth login round-trip via the simulated
# authenticator (request → decrypt scheme-A entry → authreply → token → bearer
# used on the wire; no-auth probe; scope-rewrite probe). Internal-linking.
add_executable(test_ext_login_live test_ext_login_live.c)
target_link_libraries(test_ext_login_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_ext_login_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_ext_login_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_ext_login_live COMMAND test_ext_login_live)
set_tests_properties(test_ext_login_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-SYS-009, REQ-SYS-021: live logger — the key triple checked with
# ehem_logger_key_verify (the labelled proof; a flipped copy fails), the
# REQ-SYS-020 challenge form (random 32 / 64 bytes echoed, verified), list with
# limit 1 and its statistics → get of the first file, the open current file's
# 409. Public API only (the 1.x test linked the internal shim for its own
# raw-nonce check).
ehem_add_integration_test(test_logger_live SOURCES test_logger_live.c)

# REQ-KEY-009: live derive — the firmware 1.3.x HKDF-SHA512 pipeline
# reproduced byte for byte (ECDH and HMAC parents, salt, ext_kid peer,
# CURVE25519 and SHA1 targets), SECP* determinism, the 406 / 409 / 400
# refusals and the exact-scope probe; REQ-KEY-012: the derive reply's record
# (record_out, return_pubkey). Internal-linking (shim, crypto_ref
# HKDF-SHA512 / SHA-1 on either backend, internal request path).
add_executable(test_derive_live test_derive_live.c)
target_link_libraries(test_derive_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_derive_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_derive_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_derive_live COMMAND test_derive_live)
set_tests_properties(test_derive_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-001 (+ REQ-KEY-006 live cross-check): live sign → local verify
# through the crypto shim, either backend (the M4 gate criterion) + the sign
# scope probe closing §12 risk 3.
# Internal-linking like test_keymgmt_get_live (probe + crypto shim).
add_executable(test_sign_live test_sign_live.c)
target_link_libraries(test_sign_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_sign_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_sign_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_sign_live COMMAND test_sign_live)
set_tests_properties(test_sign_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-TEST-004: the per-family generation matrix — all 24 create types, one
# key alive at a time. In the `disruptive` label from 2026-08-06 (rev 3: it
# hard-stalled the fw 1.2.2 unit) to 2026-12-13; `integration` since rev 6
# (STEP-M14-311): no stall on the physical 1.3.1 device, unpaced or paced
# (STEP-M14-310, KNOWN-ISSUES). Internal-linking (crypto shim local verify),
# like test_sign_live.
add_executable(test_keygen_matrix_live test_keygen_matrix_live.c)
target_link_libraries(test_keygen_matrix_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_keygen_matrix_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_keygen_matrix_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_keygen_matrix_live COMMAND test_keygen_matrix_live)
set_tests_properties(test_keygen_matrix_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-003: live sign → device-side verify + tamper negatives (public API).
ehem_add_integration_test(test_verify_live SOURCES test_verify_live.c)

# REQ-OPS-004: live ECDH — X25519 shim cross-check + P-384 truncation probe.
# Internal-linking (crypto shim + crypto_ref SHA-256), like test_sign_live.
add_executable(test_ecdh_live test_ecdh_live.c)
target_link_libraries(test_ecdh_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_ecdh_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_ecdh_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_ecdh_live COMMAND test_ecdh_live)
set_tests_properties(test_ecdh_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-005: live HMAC round-trips + the derived-key HKDF-conflict probe.
# Internal-linking (crypto shim X25519/HMAC), like test_ecdh_live.
add_executable(test_hmac_live test_hmac_live.c)
target_link_libraries(test_hmac_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_hmac_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_hmac_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_hmac_live COMMAND test_hmac_live)
set_tests_properties(test_hmac_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-006: live cipher matrix + HKDF-info probe. Internal-linking (shim
# X25519 + crypto_ref HKDF/AES-GCM), like test_ecdh_live.
add_executable(test_cipher_live test_cipher_live.c)
target_link_libraries(test_cipher_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_cipher_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_cipher_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_cipher_live COMMAND test_cipher_live)
set_tests_properties(test_cipher_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-007/008: live ML-KEM/ML-DSA round trips, key rules, the ML-DSA modes,
# the statuses and — on OpenSSL >= 3.5 — the external interop checks (crypto_ref
# ML-KEM / ML-DSA / SHAKE256). Internal-linking for crypto_ref (the SDK calls
# are public API), like test_cipher_live.
add_executable(test_pqc_live test_pqc_live.c)
target_link_libraries(test_pqc_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_pqc_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_pqc_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_pqc_live COMMAND test_pqc_live)
set_tests_properties(test_pqc_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-014: live X-Wing on an MLKEM768 + CURVE25519 pair — round trip with
# one login for the scope set, implicit rejection, the low-order ct_X 406, the
# key rules and — on OpenSSL >= 3.5 — the interop checks against crypto_ref's
# X-Wing. Internal-linking (crypto_ref, the acquisition counter).
add_executable(test_xwing_live test_xwing_live.c)
target_link_libraries(test_xwing_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_xwing_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_xwing_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_xwing_live COMMAND test_xwing_live)
set_tests_properties(test_xwing_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-015 / 016: live HPKE seal / open — every KEM on an HPKE-mode key and
# the X-Wing pair, the 3 x 3 suites, the boundaries, the refusals and 406s, the
# pubkey recipient and the external cross-checks against the RFC 9180
# reference (hpke_ref.c; ML-KEM / X-Wing on OpenSSL >= 3.5). Internal-linking
# (crypto_ref / hpke_ref, the acquisition counter), like test_xwing_live.
add_executable(test_hpke_live test_hpke_live.c)
target_link_libraries(test_hpke_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_hpke_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_hpke_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_hpke_live COMMAND test_hpke_live)
set_tests_properties(test_hpke_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-011: live crypto/kdf — the SP800-108 / ehem_hmac cross-check on a
# created key, HKDF and SP800-108 byte-exact on SHA2-256 / SHA2-512 keys
# derived from a local ECDH (their secrets known locally), the 400 / 404
# refusals. Internal-linking (shim X25519, crypto_ref HKDF / HMAC / SHA-1,
# kdf_ref.c), like test_derive_live.
add_executable(test_kdf_live test_kdf_live.c)
target_link_libraries(test_kdf_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_kdf_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_kdf_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_kdf_live COMMAND test_kdf_live)
set_tests_properties(test_kdf_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-OPS-012: live hmac/otp — HOTP / TOTP generate byte-exact on a SHA1 key
# derived from a local ECDH (the seed known locally), verify matches and the
# window edges, the 400 / 404 refusals. Internal-linking (shim X25519,
# crypto_ref HKDF-SHA512 / HMAC-SHA1, kdf_ref.c), like test_derive_live.
add_executable(test_otp_live test_otp_live.c)
target_link_libraries(test_otp_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_otp_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_otp_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_otp_live COMMAND test_otp_live)
set_tests_properties(test_otp_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-AUTH-001/002/003: live authenticated token acquisition. Exception to the
# public-API-only rule for integration tests — no public authenticated binding
# exists until M2-050, so this drives the INTERNAL ehem_auth_ensure_token and
# therefore links the static lib + internal headers (via ehem_test_support),
# like the unit suite. Still carries the `integration` label + skip gating.
add_executable(test_auth_live test_auth_live.c)
target_link_libraries(test_auth_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_auth_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_auth_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_auth_live COMMAND test_auth_live)
set_tests_properties(test_auth_live PROPERTIES LABELS integration SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# The two live tests of hem-tool's `random` and `keys rm` (test_random_live,
# test_keys_rm_live) moved to encedo-hem-tool with the tool — M13, 2026-10-28
# (that repository builds this SDK with BUILD_TESTING OFF, so the SDK's own
# test_random_live below does not clash with its target).

# REQ-OPS-010: live ehem_random over GET /api/crypto/random/<n> — 32 / 8192 /
# 8193 bytes, distinct draws, the any-token rules (a reused keymgmt:use:<kid>
# bearer under no_credential_retention, a never-logged-in context's 401).
# Public API only.
ehem_add_integration_test(test_random_live SOURCES test_random_live.c)
