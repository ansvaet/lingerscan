FetchContent_Declare(Catch2
    URL https://github.com/catchorg/Catch2/archive/refs/tags/v3.7.1.tar.gz
    URL_HASH SHA256=c991b247a1a0d7bb9c39aa35faf0fe9e19764213f28ffba3109388e62ee0269c
    DOWNLOAD_EXTRACT_TIMESTAMP ON)
FetchContent_MakeAvailable(Catch2)
list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
include(Catch)

add_executable(unit_tests
    unit/test_aes.cpp
    unit/test_core_source.cpp
    unit/test_duration.cpp
    unit/test_mask.cpp
    unit/test_maps.cpp
    unit/test_needle.cpp
    unit/test_raw_source.cpp
    unit/test_scanner.cpp
    unit/test_watch.cpp
    unit/test_process_source.cpp
)
target_link_libraries(unit_tests PRIVATE lingerscan_core Catch2::Catch2WithMain)
target_compile_definitions(unit_tests PRIVATE TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/unit/data")
catch_discover_tests(unit_tests)

# Victim programs: deliberately leave secrets in memory for the scanner.
add_executable(victim targets/victim.cpp)
# Warnings only, no sanitizers: keep the victim's memory layout predictable
# (no ASan shadow/redzones/quarantine even in Debug).
target_link_libraries(victim PRIVATE lingerscan_warnings)

if(OpenSSL_FOUND)
    add_executable(victim_aes targets/victim_aes.cpp)
    target_link_libraries(victim_aes PRIVATE lingerscan_warnings OpenSSL::Crypto)
else()
    message(WARNING "OpenSSL not found: victim_aes is not built")
endif()

# Detector throughput, run by hand: build/tests/bench_detectors [MiB]
add_executable(bench_detectors bench/bench_detectors.cpp)
target_link_libraries(bench_detectors PRIVATE lingerscan_core)
