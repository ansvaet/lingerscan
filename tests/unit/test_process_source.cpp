#include "core/process_source.hpp"
#include "core/scanner.hpp"
#include "detect/needle.hpp"

#include <catch2/catch_test_macros.hpp>

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <memory>

using namespace lingerscan;

// Reading our own process needs no special permissions.

TEST_CASE("ProcessSource reads own memory") {
    ProcessSource src(getpid());
    CHECK_FALSE(src.comm().empty());

    const char data[] = "hello process_vm_readv";
    std::byte buf[sizeof data];
    REQUIRE(src.read(reinterpret_cast<uint64_t>(data), buf) == sizeof data);
    CHECK(std::memcmp(buf, data, sizeof data) == 0);
}

TEST_CASE("ProcessSource stops exactly at an unreadable page") {
    const long page = sysconf(_SC_PAGESIZE);
    auto* p = static_cast<std::byte*>(mmap(nullptr, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(p != MAP_FAILED);
    std::memset(p, 'A', 3 * page);
    REQUIRE(mprotect(p + page, page, PROT_NONE) == 0);

    ProcessSource src(getpid());
    std::vector<std::byte> buf(3 * page);
    const uint64_t start = reinterpret_cast<uint64_t>(p) + 100;
    CHECK(src.read(start, buf) == static_cast<std::size_t>(page - 100));
    CHECK(src.read(reinterpret_cast<uint64_t>(p + page), buf) == 0);
    munmap(p, 3 * page);
}

TEST_CASE("no such process") {
    CHECK_THROWS_AS(ProcessSource(999999999), ScanError);
}

TEST_CASE("scan own process finds a heap copy at its address") {
    // Build the marker at runtime so it is not a literal in .rodata.
    std::string marker = "Tr4ce";
    marker += "-Self-Test-";
    marker += std::to_string(getpid());
    auto heap = std::make_unique<char[]>(marker.size());
    std::memcpy(heap.get(), marker.data(), marker.size());
    // Without this barrier -O2 removes the memcpy: the buffer is never read before
    // delete[], so the store is "dead" (same reason memset() does not wipe secrets).
    asm volatile("" : : "r"(heap.get()) : "memory");

    const auto d = NeedleDetector::from_text(marker, {Encoding::Utf8});
    const Detector* dets[] = {&d};
    ProcessSource src(getpid());
    const auto res = scan(src, dets);

    const auto addr = reinterpret_cast<uint64_t>(heap.get());
    const bool found = std::any_of(res.hits.begin(), res.hits.end(), [&](const Hit& h) { return h.addr == addr; });
    CHECK(found);
    CHECK(res.bytes_scanned > 0);
}
