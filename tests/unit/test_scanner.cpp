#include "core/maps.hpp"
#include "core/scanner.hpp"
#include "detect/needle.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstring>
#include <set>

using namespace lingerscan;

namespace {

// In-memory Source: one region, with some pages marked unreadable.
class FakeSource : public Source {
public:
    FakeSource(uint64_t base, std::size_t size, std::string path = "[heap]")
        : base_(base), mem_(size, std::byte{'x'}), path_(std::move(path)) {}

    std::vector<Region> regions() override {
        Region r;
        r.start = base_;
        r.end = base_ + mem_.size();
        r.perms = "rw-p";
        r.path = path_;
        r.kind = classify(path_);
        return {r};
    }

    std::size_t read(uint64_t addr, std::span<std::byte> out) override {
        std::size_t got = 0;
        while (got < out.size()) {
            const uint64_t a = addr + got;
            if (a < base_ || a >= base_ + mem_.size() || bad_pages_.count((a - base_) / 4096)) break;
            out[got] = mem_[a - base_];
            ++got;
        }
        return got;
    }

    void put(std::size_t off, const std::vector<std::byte>& b) { std::memcpy(mem_.data() + off, b.data(), b.size()); }
    void bad_page(std::size_t page) { bad_pages_.insert(page); }

private:
    uint64_t base_;
    std::vector<std::byte> mem_;
    std::string path_;
    std::set<std::size_t> bad_pages_;
};

const std::string kMarker = "Tr4ce-Me-7391-Lingerscan";

std::vector<std::byte> utf8() { return encode(decode_utf8(kMarker), Encoding::Utf8); }
std::vector<std::byte> utf32() { return encode(decode_utf8(kMarker), Encoding::Utf32le); }

ScanResult run(FakeSource& src, const NeedleDetector& d, ScanOptions opts) {
    const Detector* dets[] = {&d};
    return scan(src, dets, opts);
}

} // namespace

TEST_CASE("matches across block boundaries are found exactly once") {
    // Small blocks so that the region spans many of them.
    const ScanOptions opts{.block_size = 1024, .overlap = 128, .page_size = 4096};
    FakeSource src(0x10000, 16 * 1024);

    // Place copies at every offset around the first few block boundaries.
    std::vector<uint64_t> expected;
    const std::size_t step = opts.block_size - opts.overlap;  // where blocks start
    for (std::size_t b = 1; b <= 6; ++b) {
        const std::size_t off = b * step - 40 + b * 7;  // straddles a block start
        src.put(off, utf32());
        expected.push_back(0x10000 + off);
    }

    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf32le});
    const auto res = run(src, d, opts);
    REQUIRE(res.hits.size() == expected.size());
    for (std::size_t i = 0; i < expected.size(); ++i) {
        CHECK(res.hits[i].addr == expected[i]);
        CHECK(res.hits[i].complete);
        CHECK(res.hits[i].region == "[heap]");
    }
    CHECK(res.bytes_scanned == 16 * 1024);
}

TEST_CASE("overlap is raised to the longest match") {
    // overlap 8 < 96-byte UTF-32 marker: the scanner must widen it itself.
    const ScanOptions opts{.block_size = 1024, .overlap = 8, .page_size = 4096};
    FakeSource src(0, 8192);
    src.put(1024 - 50, utf32());
    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf32le});
    const auto res = run(src, d, opts);
    REQUIRE(res.hits.size() == 1);
    CHECK(res.hits[0].addr == 1024 - 50);
}

TEST_CASE("fragments crossing block boundaries are not duplicated") {
    const ScanOptions opts{.block_size = 1024, .overlap = 128, .page_size = 4096};
    for (std::size_t off = 880; off < 920; off += 1) {
        // a fresh source for each placement: fragment starting near block 2's start (896)
        FakeSource s(0, 8192);
        auto m = utf8();
        m[0] = std::byte{0};
        s.put(off, m);
        const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf8}, {.partial = 6});
        const auto res = run(s, d, opts);
        INFO("offset " << off);
        REQUIRE(res.hits.size() == 1);
        CHECK(res.hits[0].addr == off + 1);
        CHECK(res.hits[0].fragment_units == 23);
    }
}

TEST_CASE("unreadable pages are skipped and reported") {
    const ScanOptions opts{.block_size = 1 << 20, .overlap = 4096, .page_size = 4096};
    FakeSource src(0x40000, 5 * 4096);
    src.bad_page(1);
    src.bad_page(2);
    src.put(100, utf8());
    src.put(3 * 4096 + 5, utf8());

    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf8});
    const auto res = run(src, d, opts);
    REQUIRE(res.hits.size() == 2);
    CHECK(res.hits[1].addr == 0x40000 + 3 * 4096 + 5);
    CHECK(res.bytes_unreadable == 2 * 4096);
    REQUIRE(res.unreadable.size() == 1);  // two adjacent pages merged
    CHECK(res.unreadable[0].first == 0x40000 + 4096);
    CHECK(res.unreadable[0].second == 0x40000 + 3 * 4096);
    CHECK(res.bytes_scanned == 3 * 4096);
}

TEST_CASE("oversized regions are skipped and reported") {
    FakeSource src(0, 8192);
    src.put(0, utf8());
    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf8});
    const auto res = run(src, d, {.max_region_size = 4096});
    CHECK(res.hits.empty());
    CHECK(res.regions.empty());
    REQUIRE(res.skipped.size() == 1);
    CHECK(res.skipped[0].size() == 8192);
}

TEST_CASE("non-scannable regions are skipped") {
    FakeSource src(0, 4096, "[vvar]");
    src.put(0, utf8());
    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf8});
    const auto res = run(src, d, {});
    CHECK(res.hits.empty());
    CHECK(res.regions.empty());
}
