#include "report/watch.hpp"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <ostream>

namespace lingerscan {

WatchSample make_sample(double t, double scan_ms, std::vector<Hit> hits, uint64_t bytes_scanned,
                        uint64_t bytes_unreadable) {
    WatchSample s;
    s.t = t;
    s.scan_ms = scan_ms;
    s.bytes_scanned = bytes_scanned;
    s.bytes_unreadable = bytes_unreadable;
    for (const auto& h : hits) {
        (h.complete ? s.complete : s.fragments)++;
        s.by_kind[h.where]++;
    }
    s.hits = std::move(hits);
    return s;
}

std::vector<EventEffect> event_effects(const std::vector<WatchSample>& samples, const std::vector<WatchEvent>& events) {
    std::vector<EventEffect> out;
    for (const auto& e : events) {
        EventEffect eff{e.t, e.label, 0, std::nullopt};
        bool first = true;
        for (const auto& s : samples) {
            if (s.t < e.t) continue;
            if (first) {
                eff.copies_at = s.total();
                first = false;
            }
            if (s.total() == 0) {
                eff.gone_after = s.t - e.t;
                break;
            }
        }
        out.push_back(std::move(eff));
    }
    return out;
}

WatchSummary summarize(const std::vector<WatchSample>& samples) {
    WatchSummary sum;
    sum.samples = samples.size();
    for (const auto& s : samples) {
        if (s.total() == 0) continue;
        if (!sum.first_seen) sum.first_seen = s.t;
        sum.last_seen = s.t;
        if (s.total() > sum.max_copies) {
            sum.max_copies = s.total();
            sum.max_at = s.t;
        }
    }
    return sum;
}

namespace {

nlohmann::json opt(const std::optional<double>& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); }

double round3(double v) { return static_cast<double>(static_cast<long long>(v * 1000 + 0.5)) / 1000; }

} // namespace

nlohmann::json watch_to_json(const Target& t, const ReportMeta& meta, const WatchMeta& wm,
                             const std::vector<WatchSample>& samples, const std::vector<WatchEvent>& events) {
    using nlohmann::json;
    json j;
    j["tool"] = "lingerscan";
    j["mode"] = "watch";
    j["started"] = wm.started;
    j["target"] = {{"kind", t.kind}, {"pid", t.pid}, {"name", t.name}};
    j["needle"] = {{"masked", meta.needle_masked}, {"encodings", meta.encodings}, {"partial", meta.partial}};
    j["interval_s"] = wm.interval_s;
    j["stop_reason"] = wm.stop_reason;

    const auto sum = summarize(samples);
    j["summary"] = {
        {"samples", sum.samples},
        {"first_seen_s", opt(sum.first_seen)},
        {"last_seen_s", opt(sum.last_seen)},
        {"max_copies", sum.max_copies},
        {"max_at_s", sum.max_at},
    };

    json ev = json::array();
    for (const auto& e : event_effects(samples, events)) {
        ev.push_back({{"t", round3(e.t)}, {"label", e.label}, {"copies_at", e.copies_at},
                      {"gone_after_s", e.gone_after ? json(round3(*e.gone_after)) : json(nullptr)}});
    }
    j["events"] = std::move(ev);

    json ss = json::array();
    for (const auto& s : samples) {
        json by_kind = json::object();
        for (const auto& [k, n] : s.by_kind) by_kind[std::string(to_string(k))] = n;
        json hits = json::array();
        for (const auto& h : s.hits) {
            hits.push_back({{"addr", hex_addr(h.addr)}, {"kind", to_string(h.where)}, {"region", h.region},
                            {"detector", h.detector}, {"complete", h.complete}, {"units", h.fragment_units}});
        }
        ss.push_back({
            {"t", round3(s.t)},
            {"complete", s.complete},
            {"fragments", s.fragments},
            {"by_kind", std::move(by_kind)},
            {"events", s.events},
            {"bytes_scanned", s.bytes_scanned},
            {"bytes_unreadable", s.bytes_unreadable},
            {"scan_ms", round3(s.scan_ms)},
            {"hits", std::move(hits)},
        });
    }
    j["samples"] = std::move(ss);
    return j;
}

void print_watch_header(std::ostream& out) {
    out << "       t  complete  fragments   heap  stack   anon   file     scan\n";
}

void print_watch_row(std::ostream& out, const WatchSample& s) {
    auto kind = [&](RegionKind k) {
        const auto it = s.by_kind.find(k);
        return it == s.by_kind.end() ? std::size_t{0} : it->second;
    };
    char line[160];
    std::snprintf(line, sizeof line, "%7.1fs  %8zu  %9zu  %5zu  %5zu  %5zu  %5zu  %5.0f ms", s.t, s.complete,
                  s.fragments, kind(RegionKind::Heap), kind(RegionKind::Stack), kind(RegionKind::Anon),
                  kind(RegionKind::File), s.scan_ms);
    out << line;
    for (const auto& e : s.events) out << "  <- " << e;
    out << '\n';
}

void print_watch_summary(std::ostream& out, const WatchSummary& s, const std::vector<EventEffect>& effects) {
    char buf[160];
    out << "samples: " << s.samples;
    if (s.first_seen) {
        std::snprintf(buf, sizeof buf, "; copies first seen at %.1fs, max %zu at %.1fs, last seen at %.1fs",
                      *s.first_seen, s.max_copies, s.max_at, *s.last_seen);
        out << buf;
    } else {
        out << "; no copies seen";
    }
    out << '\n';
    for (const auto& e : effects) {
        if (e.gone_after)
            std::snprintf(buf, sizeof buf, "  event '%s' at %.1fs: %zu copies, gone after %.1fs\n", e.label.c_str(),
                          e.t, e.copies_at, *e.gone_after);
        else
            std::snprintf(buf, sizeof buf, "  event '%s' at %.1fs: %zu copies, still present at the end\n",
                          e.label.c_str(), e.t, e.copies_at);
        out << buf;
    }
}

} // namespace lingerscan
