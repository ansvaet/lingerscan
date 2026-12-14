#include "core/maps.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <fstream>

using namespace lingerscan;

TEST_CASE("parse a single maps line") {
    auto r = parse_maps_line("55d1c3a40000-55d1c3b61000 rw-p 00000000 00:00 0                          [heap]");
    REQUIRE(r);
    CHECK(r->start == 0x55d1c3a40000);
    CHECK(r->end == 0x55d1c3b61000);
    CHECK(r->perms == "rw-p");
    CHECK(r->kind == RegionKind::Heap);
    CHECK(r->label() == "[heap]");
    CHECK(is_scannable(*r));
}

TEST_CASE("anonymous region has empty path") {
    auto r = parse_maps_line("7f2b4c000000-7f2b4c021000 rw-p 00000000 00:00 0 ");
    REQUIRE(r);
    CHECK(r->path.empty());
    CHECK(r->kind == RegionKind::Anon);
    CHECK(r->label() == "[anon]");
}

TEST_CASE("malformed lines are rejected") {
    CHECK_FALSE(parse_maps_line("garbage line"));
    CHECK_FALSE(parse_maps_line(""));
    CHECK_FALSE(parse_maps_line("2000-1000 rw-p 0 00:00 0"));
    CHECK_FALSE(parse_maps_line("1000-2000 rw 0 00:00 0"));
}

TEST_CASE("sample maps file") {
    std::ifstream f(TEST_DATA_DIR "/maps_sample.txt");
    REQUIRE(f);
    const auto regs = parse_maps(f);
    REQUIRE(regs.size() == 15);  // garbage line skipped

    auto find = [&](std::string_view path) {
        auto it = std::find_if(regs.begin(), regs.end(), [&](const Region& r) { return r.path == path; });
        REQUIRE(it != regs.end());
        return *it;
    };

    const auto secret = find("/secretmem (deleted)");
    CHECK(secret.kind == RegionKind::Secret);
    CHECK(is_scannable(secret));  // scanned so that unreadable bytes are reported

    const auto memfd = find("/memfd:my buffer (deleted)");  // path with a space
    CHECK(memfd.kind == RegionKind::File);
    CHECK(memfd.label() == "memfd:my buffer");

    CHECK_FALSE(is_scannable(find("/dev/dri/renderD128")));
    CHECK(is_scannable(find("/dev/zero (deleted)")));
    CHECK(find("[anon:glibc: malloc arena]").kind == RegionKind::Anon);

    const auto libc = find("/usr/lib64/libc.so.6");
    CHECK(libc.offset == 0x1fa000);
    CHECK(libc.label() == "libc.so.6");

    CHECK(find("[stack]").kind == RegionKind::Stack);
    CHECK_FALSE(is_scannable(find("[vvar]")));       // not writable, special
    CHECK_FALSE(is_scannable(find("[vsyscall]")));

    const auto scannable = std::count_if(regs.begin(), regs.end(), is_scannable);
    CHECK(scannable == 9);
}
