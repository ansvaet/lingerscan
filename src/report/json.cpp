#include "report/report.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <format>

namespace lingerscan {

nlohmann::json to_json(const Target& t, const ReportMeta& meta, const ScanResult& r) {
    using nlohmann::json;
    json j;
    j["tool"] = "lingerscan";
    j["time"] = std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()));
    j["target"] = {{"kind", t.kind}, {"name", t.name}};
    if (t.kind == "process") j["target"]["pid"] = t.pid;
    j["needle"] = {{"masked", meta.needle_masked}, {"encodings", meta.encodings}, {"partial", meta.partial}};
    j["summary"] = {
        {"complete", r.complete_count()},
        {"fragments", r.fragment_count()},
        {"regions", r.regions.size()},
        {"bytes_scanned", r.bytes_scanned},
        {"bytes_unreadable", r.bytes_unreadable},
    };

    json unreadable = json::array();
    for (const auto& [s, e] : r.unreadable) unreadable.push_back({{"start", hex_addr(s)}, {"end", hex_addr(e)}});
    j["unreadable"] = std::move(unreadable);

    j["unreadable_by_region"] = r.unreadable_by_region();

    json skipped = json::array();
    for (const auto& s : r.skipped)
        skipped.push_back({{"start", hex_addr(s.start)}, {"end", hex_addr(s.end)}, {"region", s.label()}});
    j["skipped"] = std::move(skipped);

    json hits = json::array();
    for (const auto& h : r.hits) {
        hits.push_back({
            {"addr", hex_addr(h.addr)},
            {"length", h.length},
            {"region", h.region},
            {"kind", to_string(h.where)},
            {"detector", h.detector},
            {"complete", h.complete},
            {"fragment_offset", h.fragment_offset},
            {"fragment_units", h.fragment_units},
            {"secret_units", h.secret_units},
            {"preview", h.preview},
        });
    }
    j["hits"] = std::move(hits);
    return j;
}

} // namespace lingerscan
