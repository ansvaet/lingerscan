#include "report/watch.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

using namespace lingerscan;

namespace {

Hit hit(RegionKind k, bool complete) {
    Hit h;
    h.where = k;
    h.complete = complete;
    h.region = k == RegionKind::Heap ? "[heap]" : "[stack]";
    h.detector = "needle-utf8";
    return h;
}

WatchSample sample(double t, std::size_t complete, std::size_t fragments) {
    std::vector<Hit> hits;
    for (std::size_t i = 0; i < complete; ++i) hits.push_back(hit(RegionKind::Heap, true));
    for (std::size_t i = 0; i < fragments; ++i) hits.push_back(hit(RegionKind::Stack, false));
    return make_sample(t, 5, std::move(hits), 4096, 0);
}

} // namespace

TEST_CASE("make_sample counts by completeness and region") {
    const auto s = sample(1, 2, 3);
    CHECK(s.complete == 2);
    CHECK(s.fragments == 3);
    CHECK(s.total() == 5);
    CHECK(s.by_kind.at(RegionKind::Heap) == 2);
    CHECK(s.by_kind.at(RegionKind::Stack) == 3);
}

TEST_CASE("summary: first, last and max") {
    const std::vector<WatchSample> ss = {sample(0, 0, 0), sample(2, 3, 0), sample(4, 2, 2), sample(6, 0, 1),
                                         sample(8, 0, 0)};
    const auto sum = summarize(ss);
    CHECK(sum.samples == 5);
    REQUIRE(sum.first_seen);
    CHECK(*sum.first_seen == 2);
    CHECK(*sum.last_seen == 6);
    CHECK(sum.max_copies == 4);
    CHECK(sum.max_at == 4);
    CHECK_FALSE(summarize({sample(0, 0, 0)}).first_seen);
}

TEST_CASE("event effects: copies at the event and time until gone") {
    const std::vector<WatchSample> ss = {sample(0, 3, 0), sample(2, 3, 0), sample(3.1, 1, 2),  // after "lock"
                                         sample(4, 0, 2), sample(6, 0, 0), sample(8, 0, 0)};
    const std::vector<WatchEvent> evs = {{3.0, "lock"}, {7.0, "late"}, {9.0, "after the end"}};
    const auto eff = event_effects(ss, evs);
    REQUIRE(eff.size() == 3);

    CHECK(eff[0].label == "lock");
    CHECK(eff[0].copies_at == 3);  // first sample at/after the event
    REQUIRE(eff[0].gone_after);
    CHECK(*eff[0].gone_after == 3.0);  // 0 copies at t=6

    CHECK(eff[1].copies_at == 0);
    REQUIRE(eff[1].gone_after);
    CHECK(*eff[1].gone_after == 1.0);

    CHECK(eff[2].copies_at == 0);
    CHECK_FALSE(eff[2].gone_after);  // no sample after it
}

TEST_CASE("copies that never disappear") {
    const auto eff = event_effects({sample(0, 2, 0), sample(2, 2, 0)}, {{1, "lock"}});
    REQUIRE(eff.size() == 1);
    CHECK(eff[0].copies_at == 2);
    CHECK_FALSE(eff[0].gone_after);
}

TEST_CASE("watch JSON layout") {
    const std::vector<WatchSample> ss = {sample(0, 1, 0), sample(2, 0, 0)};
    auto s1 = ss;
    s1[1].events = {"wipe"};
    const auto j = watch_to_json(Target{"process", 42, "victim"}, ReportMeta{"Tr4***(23)", "utf8", 6},
                                 WatchMeta{"2026-12-17T10:00:00Z", 2.0, "no copies for 30s"}, s1, {{1.5, "wipe"}});
    CHECK(j["mode"] == "watch");
    CHECK(j["target"]["pid"] == 42);
    CHECK(j["interval_s"] == 2.0);
    CHECK(j["summary"]["samples"] == 2);
    CHECK(j["summary"]["last_seen_s"] == 0.0);
    CHECK(j["events"][0]["label"] == "wipe");
    CHECK(j["events"][0]["gone_after_s"] == 0.5);
    CHECK(j["samples"][0]["by_kind"]["heap"] == 1);
    CHECK(j["samples"][1]["events"][0] == "wipe");
    CHECK(j["samples"][0]["hits"][0]["kind"] == "heap");
}
