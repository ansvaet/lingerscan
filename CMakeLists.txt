cmake_minimum_required(VERSION 3.25)
project(lingerscan VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(LINGERSCAN_BUILD_TESTS "Build unit tests and victim programs" ON)

# --- Warnings / sanitizers: only for our own targets, not for fetched deps ---
add_library(lingerscan_warnings INTERFACE)
target_compile_options(lingerscan_warnings INTERFACE -Wall -Wextra -Werror)

add_library(lingerscan_options INTERFACE)
target_link_libraries(lingerscan_options INTERFACE lingerscan_warnings)
target_compile_options(lingerscan_options INTERFACE
    $<$<CONFIG:Debug>:-fsanitize=address,undefined -fno-omit-frame-pointer>)
target_link_options(lingerscan_options INTERFACE
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>)

# --- Dependencies (fetched, nothing installed system-wide) ---
include(FetchContent)
set(FETCHCONTENT_QUIET ON)

FetchContent_Declare(CLI11
    URL https://github.com/CLIUtils/CLI11/archive/refs/tags/v2.4.2.tar.gz
    URL_HASH SHA256=f2d893a65c3b1324c50d4e682c0cdc021dd0477ae2c048544f39eed6654b699a
    DOWNLOAD_EXTRACT_TIMESTAMP ON)
FetchContent_Declare(nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
    DOWNLOAD_EXTRACT_TIMESTAMP ON)
FetchContent_MakeAvailable(CLI11 nlohmann_json)

# OpenSSL is needed later (AES victim, vault); optional until then.
find_package(OpenSSL)

# --- Scanner core (Source, Region, detectors, report) ---
add_library(lingerscan_core STATIC
    src/core/core_source.cpp
    src/core/duration.cpp
    src/core/file_reader.cpp
    src/core/maps.cpp
    src/core/process_source.cpp
    src/core/raw_source.cpp
    src/core/scanner.cpp
    src/detect/aes.cpp
    src/detect/needle.cpp
    src/report/mask.cpp
    src/report/table.cpp
    src/report/json.cpp
    src/report/watch.cpp
)
target_include_directories(lingerscan_core PUBLIC src)
target_link_libraries(lingerscan_core PUBLIC lingerscan_options nlohmann_json::nlohmann_json)

# --- CLI ---
add_executable(lingerscan
    src/cli/main.cpp
    src/cli/detectors.cpp
    src/cli/scan.cpp
    src/cli/watch.cpp
)
target_link_libraries(lingerscan PRIVATE lingerscan_core CLI11::CLI11 nlohmann_json::nlohmann_json)
target_compile_definitions(lingerscan PRIVATE LINGERSCAN_VERSION="${PROJECT_VERSION}")

# --- Tests and victims ---
if(LINGERSCAN_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
