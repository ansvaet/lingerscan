#include "core/raw_source.hpp"
#include "core/scanner.hpp"
#include "detect/needle.hpp"
#include "temp_file.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstring>

using namespace lingerscan;

TEST_CASE("raw image: address is the file offset") {
    const std::string marker = "Tr4ce-Me-7391-Qx9vZk2Wp";
    std::vector<std::byte> img(3 << 20);
    const std::size_t at[] = {0, (1 << 20) - 10, img.size() - marker.size()};  // start, block border, very end
    for (const auto off : at) std::memcpy(img.data() + off, marker.data(), marker.size());
    const TempFile file(img);

    RawSource src(file.path());
    const auto d = NeedleDetector::from_text(marker, {Encoding::Utf8});
    const Detector* dets[] = {&d};
    const auto res = scan(src, dets, {.max_region_size = UINT64_MAX});
    REQUIRE(res.hits.size() == 3);
    for (int i = 0; i < 3; ++i) CHECK(res.hits[i].addr == at[i]);
    CHECK(res.hits[0].region == "[raw]");
    CHECK(res.bytes_scanned == img.size());
    CHECK(res.bytes_unreadable == 0);
}

TEST_CASE("raw: missing files and directories are rejected") {
    CHECK_THROWS_AS(RawSource("/nonexistent/image"), ScanError);
    CHECK_THROWS_AS(RawSource("/"), ScanError);
}
