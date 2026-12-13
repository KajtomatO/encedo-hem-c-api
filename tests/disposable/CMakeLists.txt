# Disposable-class live tests (label `disposable`; REQ-TEST-007 rev 3): device
# wipe and initialisation on a module the run itself created. Each test passes
# the REQ-TEST-010 guard (tests/support/disposable_env.h: EHEM_TEST_DISPOSABLE
# exactly 1, the host of EHEM_TEST_URL a loopback host by libcurl's URL parser,
# no proxy variable applying to it) before its first request, else it skips
# (exit 77). In CI they run last in the live job (REQ-BUILD-012), in a
# `ctest -L disposable` of their own, because they wipe the module.
#
# Declared like an integration test — public API, the static SDK target
# itself (its PUBLIC include path is include/ only, src/ stays PRIVATE; static
# because the harness's KDF hook reaches the hidden seam
# ehem_auth_test_set_kdf_iters: EHEM_TEST_KDF_SEAM, defined for every target
# of this directory — the helper playground_init included —, REQ-BUILD-012
# rev 3), cmocka — plus CURL::libcurl for the guard's
# URL parser; RUN_SERIAL keeps each of them from running beside any other test
# under `ctest -j` (CTest keeps the declaration order only in a serial run, so
# they run after the other labels in a plain serial `ctest`, never in a
# parallel one — tests/README.md).
add_compile_definitions(EHEM_TEST_KDF_SEAM=1)

function(ehem_disposable_target name)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE ${EHEM_STATIC_TARGET} CURL::libcurl)
  target_include_directories(${name} PRIVATE
    ${PROJECT_SOURCE_DIR}/tests/support ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_options(${name} PRIVATE ${EHEM_WARNING_FLAGS})
endfunction()

function(ehem_add_disposable_test name)
  ehem_disposable_target(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE cmocka::cmocka)
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES
    LABELS disposable
    SKIP_RETURN_CODE 77
    TIMEOUT ${EHEM_LIVE_TEST_TIMEOUT}
    RUN_SERIAL TRUE)
endfunction()

# REQ-SYS-014 / REQ-SYS-022 (+ REQ-AUTH-011, REQ-SYS-003, REQ-OPS-010,
# REQ-OPS-015 on the uninitialised module): wipe → back uninitialised → the
# uninitialised-device probes → check-in → re-init with the saved policy →
# verify, once per wipe mode (the shared sequence: disposable_wipe.h).
ehem_add_disposable_test(test_wipe_classic_disposable test_wipe_classic_disposable.c)
ehem_add_disposable_test(test_wipe_factory_disposable test_wipe_factory_disposable.c)

# playground_init — the CI init helper of the live job (REQ-BUILD-012): it
# initialises the job's fresh hem-playground module with the job's passphrase
# and the leg's policy, behind the same guard. Built with the tests on every
# leg, NOT a CTest (like tests/release's tls-probe): the job and its local
# replay call it before the live labels.
ehem_disposable_target(playground_init playground_init.c)
