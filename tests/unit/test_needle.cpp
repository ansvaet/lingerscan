#include "detect/needle.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstring>

using namespace lingerscan;

namespace {

const std::string kMarker = "Tr4ce-Me-7391-Lingerscan";  // 24 chars
const std::vector<Encoding> kAll = {Encoding::Utf8, Encoding::Utf16le, Encoding::Utf32le};

std::vector<std::byte> filler(std::size_t n) { return std::vector<std::byte>(n, std::byte{'x'}); }

void put(std::vector<std::byte>& mem, std::size_t at, const std::vector<std::byte>& bytes) {
    std::memcpy(mem.data() + at, bytes.data(), bytes.size());
}

std::vector<Hit> run(const NeedleDetector& d, const std::vector<std::byte>& mem, uint64_t base = 0x1000) {
    std::vector<Hit> out;
    d.detect(mem, base, out);
    return out;
}

} // namespace

TEST_CASE("encodings") {
    const auto cps = decode_utf8("Aж€");
    REQUIRE(cps == U"Aж€");
    CHECK(encode(cps, Encoding::Utf8).size() == 1 + 2 + 3);
    CHECK(encode(cps, Encoding::Utf16le).size() == 6);
    CHECK(encode(cps, Encoding::Utf32le).size() == 12);
    CHECK(encode(U"\U0001F600", Encoding::Utf16le).size() == 4);  // surrogate pair
    CHECK_THROWS(decode_utf8("\xff"));
}

TEST_CASE("hex parsing") {
    const auto b = parse_hex_bytes("de ad:BE-ef");
    REQUIRE(b.size() == 4);
    CHECK(b[0] == std::byte{0xde});
    CHECK(b[3] == std::byte{0xef});
    CHECK_THROWS(parse_hex_bytes("abc"));
    CHECK_THROWS(parse_hex_bytes("zz"));
}

TEST_CASE("complete copies in three encodings") {
    const auto cps = decode_utf8(kMarker);
    auto mem = filler(4096);
    put(mem, 100, encode(cps, Encoding::Utf8));
    put(mem, 1001, encode(cps, Encoding::Utf16le));  // odd address: no alignment assumed
    put(mem, 2000, encode(cps, Encoding::Utf32le));
    put(mem, 3000, encode(cps, Encoding::Utf8));

    const auto d = NeedleDetector::from_text(kMarker, kAll);
    const auto hits = run(d, mem);
    REQUIRE(hits.size() == 4);
    for (const auto& h : hits) {
        CHECK(h.complete);
        CHECK(h.preview == "Tr4***(24)");
    }
    CHECK(hits[0].detector == "needle-utf8");
    CHECK(hits[0].addr == 0x1000 + 100);
    CHECK(hits[0].length == 24);
}

TEST_CASE("UTF-16 copy found by its own detector") {
    auto mem = filler(512);
    put(mem, 10, encode(decode_utf8(kMarker), Encoding::Utf16le));
    const auto hits = run(NeedleDetector::from_text(kMarker, kAll), mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].detector == "needle-utf16");
    CHECK(hits[0].length == 48);
}

TEST_CASE("without --partial a damaged copy is invisible") {
    auto mem = filler(512);
    put(mem, 64, encode(decode_utf8(kMarker), Encoding::Utf8));
    mem[64] = std::byte{0};  // std::string::clear()
    CHECK(run(NeedleDetector::from_text(kMarker, kAll), mem).empty());
}

TEST_CASE("partial: finds what std::string::clear() and free() leave") {
    auto mem = filler(512);
    put(mem, 64, encode(decode_utf8(kMarker), Encoding::Utf8));
    mem[64] = std::byte{0};                                       // clear(): first byte zeroed
    put(mem, 256, encode(decode_utf8(kMarker), Encoding::Utf8));
    std::memset(mem.data() + 256, 0, 16);                         // free(): tcache next + key

    const auto d = NeedleDetector::from_text(kMarker, kAll, {.partial = 8});
    const auto hits = run(d, mem);
    REQUIRE(hits.size() == 2);

    CHECK_FALSE(hits[0].complete);
    CHECK(hits[0].addr == 0x1000 + 65);
    CHECK(hits[0].fragment_offset == 1);
    CHECK(hits[0].fragment_units == 23);
    CHECK(hits[0].preview == "r4c***(23/24 @1)");

    CHECK(hits[1].addr == 0x1000 + 256 + 16);
    CHECK(hits[1].fragment_offset == 16);
    CHECK(hits[1].fragment_units == 8);  // "ngerscan"
}

TEST_CASE("partial: threshold and complete copies") {
    auto mem = filler(512);
    put(mem, 10, encode(decode_utf8(kMarker), Encoding::Utf8));
    std::memset(mem.data() + 10, 0, 20);  // only 4 chars survive
    put(mem, 100, encode(decode_utf8(kMarker), Encoding::Utf8));

    const auto hits = run(NeedleDetector::from_text(kMarker, kAll, {.partial = 8}), mem);
    REQUIRE(hits.size() == 1);  // the 4-char tail is below the threshold
    CHECK(hits[0].complete);
    CHECK(hits[0].preview == "Tr4***(24)");
}

TEST_CASE("UTF-16 fragments keep code-unit alignment") {
    auto mem = filler(512);
    put(mem, 10, encode(decode_utf8(kMarker), Encoding::Utf16le));
    mem[10] = std::byte{0};  // first byte of 'T'
    const auto hits = run(NeedleDetector::from_text(kMarker, {Encoding::Utf16le}, {.partial = 8}), mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].addr == 0x1000 + 12);
    CHECK(hits[0].fragment_offset == 1);
    CHECK(hits[0].fragment_units == 23);
    CHECK(hits[0].length == 46);
}

TEST_CASE("raw bytes needle") {
    const auto key = parse_hex_bytes("00112233445566778899aabbccddeeff");
    auto mem = filler(256);
    put(mem, 40, key);
    const auto hits = run(NeedleDetector::from_bytes(key), mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].detector == "needle-raw");
    CHECK(hits[0].preview == "..\"***(16)");
}

TEST_CASE("no-mask shows the fragment") {
    auto mem = filler(128);
    put(mem, 0, encode(decode_utf8(kMarker), Encoding::Utf8));
    const auto hits = run(NeedleDetector::from_text(kMarker, {Encoding::Utf8}, {.mask = false}), mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].preview == kMarker);
}
