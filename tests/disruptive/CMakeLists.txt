# Disruptive tests (label `disruptive`). Real device; MUTATES + REBOOTS it, so
# gated on EHEM_TEST_URL + EHEM_ALLOW_DISRUPTIVE=1 (STEP-M2-060). Excluded from
# `-L integration`; run with `./dev test it -d` or
# `EHEM_ALLOW_DISRUPTIVE=1 ctest -L disruptive`. In CI only the live job runs
# them, against the module that job created (REQ-BUILD-012). Every test here
# carries TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT} (tests/CMakeLists.txt).
#
# Every target of this directory compiles the harness's KDF hook
# (tests/support/integration_env.h, EHEM_TEST_KDF_SEAM; REQ-BUILD-012 rev 3)
# and links the static SDK (ehem_test_support), where the hidden seam lives.
add_compile_definitions(EHEM_TEST_KDF_SEAM=1)

# hem-tool's live cert-install test (test_cert_install_live) moved to
# encedo-hem-tool with the tool — M13, 2026-10-28. This directory is added
# unconditionally since then (tests/CMakeLists.txt).

# REQ-SYS-010: storage unlock/lock probe. Disruptive-labelled because a
# successful unlock exposes the microSD to the host on the device's USB port
# (the 1.2.2 handlers' uninitialised-pointer read is fixed in 1.3.x); public
# API + cmocka, declared directly.
add_executable(test_storage_live test_storage_live.c)
target_link_libraries(test_storage_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_storage_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_storage_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_storage_live COMMAND test_storage_live)
set_tests_properties(test_storage_live PROPERTIES LABELS disruptive SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-AUTH-008: broker registration probe — register/init + pending polls.
# Disruptive per REQ-TEST-006 broker gating (creates a dangling broker
# registration; never touches a phone). Public API + cmocka, declared
# directly, like test_storage_live.
add_executable(test_notify_register_live test_notify_register_live.c)
target_link_libraries(test_notify_register_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_notify_register_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_notify_register_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_notify_register_live COMMAND test_notify_register_live)
set_tests_properties(test_notify_register_live PROPERTIES LABELS disruptive SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-SYS-017: the key-storage reclaim request (defrag/start). Disruptive by
# decision D17: a 202 reboots the module and rewrites its key storage (keys
# keep their KIDs; keys in broken ranges are lost) — never attended-only like a
# wipe, never in the integration label. Public API + cmocka + the EHEMTEST key
# helpers, declared directly like test_storage_live.
add_executable(test_defrag_start_live test_defrag_start_live.c)
target_link_libraries(test_defrag_start_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_defrag_start_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_defrag_start_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_defrag_start_live COMMAND test_defrag_start_live)
set_tests_properties(test_defrag_start_live PROPERTIES LABELS disruptive SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-TEST-004: the per-family generation matrix — QUARANTINED into the
# disruptive label (M8 gate, user decision 2026-08-06): on the current
# device state it reproducibly hard-stalls the firmware (4/4 that day, even
# alone on a fresh boot), and recovery is a PHYSICAL power-cycle — the
# definition of disruptive. History + details in KNOWN-ISSUES ("Device
# stalls/hangs") and REQ-TEST-004 rev 3. Internal-linking (crypto shim).
add_executable(test_keygen_matrix_live test_keygen_matrix_live.c)
target_link_libraries(test_keygen_matrix_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_keygen_matrix_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_keygen_matrix_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_keygen_matrix_live COMMAND test_keygen_matrix_live)
set_tests_properties(test_keygen_matrix_live PROPERTIES LABELS disruptive SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT})

# REQ-SYS-005: the device reboot (ehem_system_reboot) — the new instance
# waited for (a down gap, or the uptime reset the virtual HEM shows instead),
# then an authenticated call on the same context through the transparent
# re-login. User decision 2026-12-03 ("New disruptive reboot test"). Declared
# last, so a serial run reboots the module after the other disruptive tests;
# RUN_SERIAL keeps it from running beside any other test under `ctest -j` (a
# reboot ends every bearer on the module). Public API + cmocka, declared
# directly like test_storage_live.
add_executable(test_reboot_live test_reboot_live.c)
target_link_libraries(test_reboot_live PRIVATE ehem_test_support cmocka::cmocka)
target_include_directories(test_reboot_live PRIVATE ${PROJECT_SOURCE_DIR}/tests/support)
target_compile_options(test_reboot_live PRIVATE ${EHEM_WARNING_FLAGS})
add_test(NAME test_reboot_live COMMAND test_reboot_live)
set_tests_properties(test_reboot_live PROPERTIES LABELS disruptive SKIP_RETURN_CODE 77 TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT} RUN_SERIAL TRUE)
