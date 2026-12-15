#include "detect/aes.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <random>

using namespace lingerscan;

namespace {

// FIPS-197, Appendix A.1 and A.3.
const std::vector<uint8_t> kKey128 = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                      0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
const std::vector<uint8_t> kKey256 = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                                      0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                                      0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

std::vector<std::byte> random_mem(std::size_t n, unsigned seed) {
    std::mt19937 rng(seed);
    std::vector<std::byte> mem(n);
    for (auto& b : mem) b = static_cast<std::byte>(rng() & 0xff);
    return mem;
}

void put(std::vector<std::byte>& mem, std::size_t at, const std::vector<uint8_t>& bytes) {
    std::memcpy(mem.data() + at, bytes.data(), bytes.size());
}

std::vector<Hit> run(const AesDetector& d, const std::vector<std::byte>& mem, uint64_t base = 0x10000) {
    std::vector<Hit> out;
    d.detect(mem, base, out);
    return out;
}

} // namespace

TEST_CASE("key expansion matches FIPS-197") {
    const auto w128 = aes_expand_key(kKey128);
    REQUIRE(w128.size() == 44);
    CHECK(w128[4] == 0xa0fafe17);
    CHECK(w128[43] == 0xb6630ca6);

    const auto w256 = aes_expand_key(kKey256);
    REQUIRE(w256.size() == 60);
    CHECK(w256[8] == 0x9ba35411);
    CHECK(w256[59] == 0x706c631e);

    CHECK_THROWS(aes_expand_key(std::vector<uint8_t>(24)));
}

TEST_CASE("finds AES-128 and AES-256 schedules in natural byte order") {
    auto mem = random_mem(64 * 1024, 1);
    put(mem, 1024, aes_schedule_bytes(kKey128, AesByteOrder::Natural));
    put(mem, 8192, aes_schedule_bytes(kKey256, AesByteOrder::Natural));

    const auto hits = run(AesDetector{}, mem);
    REQUIRE(hits.size() == 2);
    CHECK(hits[0].detector == "aes-128");
    CHECK(hits[0].addr == 0x10000 + 1024);
    CHECK(hits[0].length == 176);
    CHECK(hits[0].preview == "key 2b7e… (16 B), natural order, exact");
    CHECK(hits[1].detector == "aes-256");
    CHECK(hits[1].addr == 0x10000 + 8192);
    CHECK(hits[1].length == 240);
}

TEST_CASE("finds schedules stored as host-order words") {
    auto mem = random_mem(16 * 1024, 2);
    put(mem, 4000, aes_schedule_bytes(kKey256, AesByteOrder::HostWords));
    const auto hits = run(AesDetector{}, mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].detector == "aes-256");
    CHECK(hits[0].preview == "key 603d… (32 B), host-order words, exact");
}

TEST_CASE("unmasked preview shows the whole key") {
    auto mem = random_mem(4096, 3);
    put(mem, 512, aes_schedule_bytes(kKey128, AesByteOrder::Natural));
    const auto hits = run(AesDetector{{.mask = false}}, mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].preview == "key 2b7e151628aed2a6abf7158809cf4f3c (16 B), natural order, exact");
}

TEST_CASE("unaligned schedules need --every-byte") {
    auto mem = random_mem(16 * 1024, 4);
    put(mem, 1001, aes_schedule_bytes(kKey128, AesByteOrder::Natural));
    CHECK(run(AesDetector{}, mem).empty());
    const auto hits = run(AesDetector{{.every_byte = true}}, mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].addr == 0x10000 + 1001);
}

TEST_CASE("alignment is by address, not by block offset") {
    auto mem = random_mem(4096, 5);
    put(mem, 2, aes_schedule_bytes(kKey128, AesByteOrder::Natural));
    // base ends in ...2: offset 2 is a 4-byte aligned address
    const auto hits = run(AesDetector{}, mem, 0x10002 - 4);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].addr == 0x10000);
}

TEST_CASE("bit errors need --tolerance") {
    auto mem = random_mem(8192, 6);
    auto sched = aes_schedule_bytes(kKey256, AesByteOrder::Natural);
    sched[100] ^= 0x01;  // decayed bits in round keys, key itself intact
    sched[200] ^= 0x80;
    sched[33] ^= 0x10;   // inside w8: the fast filter must tolerate it too
    put(mem, 256, sched);

    CHECK(run(AesDetector{}, mem).empty());
    CHECK(run(AesDetector{{.tolerance = 2}}, mem).empty());
    const auto hits = run(AesDetector{{.tolerance = 3}}, mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].preview == "key 603d… (32 B), natural order, 3 bit errors");
}

TEST_CASE("CTR-DRBG derivation function key is labelled") {
    std::vector<uint8_t> df(32);
    for (int i = 0; i < 32; ++i) df[i] = static_cast<uint8_t>(i);
    auto mem = random_mem(4096, 8);
    put(mem, 64, aes_schedule_bytes(df, AesByteOrder::Natural));
    const auto hits = run(AesDetector{}, mem);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].preview == "key 0001… (32 B), natural order, exact [known constant: CTR-DRBG df key, not a secret]");
}

TEST_CASE("no false positives on random data and zeros") {
    CHECK(run(AesDetector{{.every_byte = true}}, random_mem(4 << 20, 7)).empty());
    CHECK(run(AesDetector{{.every_byte = true}}, std::vector<std::byte>(1 << 20)).empty());
    CHECK(run(AesDetector{{.every_byte = true}}, std::vector<std::byte>(1 << 20, std::byte{0xff})).empty());
}
