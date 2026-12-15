#include "core/duration.hpp"

#include <catch2/catch_test_macros.hpp>

using lingerscan::format_duration;
using lingerscan::parse_duration;
using std::chrono::milliseconds;

TEST_CASE("parse durations") {
    CHECK(parse_duration("2s") == milliseconds(2000));
    CHECK(parse_duration("500ms") == milliseconds(500));
    CHECK(parse_duration("1.5s") == milliseconds(1500));
    CHECK(parse_duration("15m") == milliseconds(15 * 60'000));
    CHECK(parse_duration("15min") == milliseconds(15 * 60'000));
    CHECK(parse_duration("1h") == milliseconds(3'600'000));
    CHECK(parse_duration("30") == milliseconds(30'000));
    CHECK(parse_duration("0") == milliseconds(0));
}

TEST_CASE("reject bad durations") {
    CHECK_THROWS(parse_duration(""));
    CHECK_THROWS(parse_duration("s"));
    CHECK_THROWS(parse_duration("-1s"));
    CHECK_THROWS(parse_duration("2 s"));
    CHECK_THROWS(parse_duration("2d"));
    CHECK_THROWS(parse_duration("1.2.3s"));
}

TEST_CASE("format durations") {
    CHECK(format_duration(milliseconds(2000)) == "2s");
    CHECK(format_duration(milliseconds(1500)) == "1.5s");
    CHECK(format_duration(milliseconds(90'000)) == "1m30s");
    CHECK(format_duration(milliseconds(15 * 60'000)) == "15m");
    CHECK(format_duration(milliseconds(3'723'000)) == "1h02m03s");
}
