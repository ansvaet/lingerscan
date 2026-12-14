#include "report/mask.hpp"

#include <catch2/catch_test_macros.hpp>

using lingerscan::mask;

TEST_CASE("mask keeps 3 chars and length") {
    CHECK(mask(std::string_view{"Tr4ce-Me-7391-Lingerscan"}) == "Tr4***(24)");
}

TEST_CASE("mask of short secret") {
    CHECK(mask(std::string_view{"ab"}) == "ab***(2)");
    CHECK(mask(std::string_view{""}) == "***(0)");
}

TEST_CASE("mask replaces non-printable bytes") {
    const std::byte key[] = {std::byte{0x00}, std::byte{0x41}, std::byte{0xff}, std::byte{0x42}};
    CHECK(mask(std::span<const std::byte>(key)) == ".A.***(4)");
}
