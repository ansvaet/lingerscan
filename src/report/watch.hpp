#pragma once

#include "core/region.hpp"
#include "report/report.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <iosfwd>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace lingerscan {

// One scan taken by `watch`.
struct WatchSample {
    double t = 0;                     // seconds since watch started (at scan start)
    std::size_t complete = 0;
    std::size_t fragments = 0;
    std::map<RegionKind, std::size_t> by_kind;  // hits per region kind
    uint64_t bytes_scanned = 0;
    uint64_t bytes_unreadable = 0;
    double scan_ms = 0;
    std::vector<std::string> events;  // labels entered just before this sample
    std::vector<Hit> hits;

    std::size_t total() const { return complete + fragments; }
};

// A label typed by the researcher ("lock", "ssh-add -D") at time t.
struct WatchEvent {
    double t = 0;
    std::string label;
};

// What happened to the copies after an event.
struct EventEffect {
    double t = 0;
    std::string label;
    std::size_t copies_at = 0;            // in the first sample at or after the event
    std::optional<double> gone_after;     // seconds until the first sample with 0 copies; nullopt = never
};

struct WatchSummary {
    std::size_t samples = 0;
    std::optional<double> first_seen;     // first sample with copies
    std::optional<double> last_seen;      // last sample with copies
    std::size_t max_copies = 0;
    double max_at = 0;
};

WatchSample make_sample(double t, double scan_ms, std::vector<Hit> hits, uint64_t bytes_scanned,
                        uint64_t bytes_unreadable);

std::vector<EventEffect> event_effects(const std::vector<WatchSample>& samples, const std::vector<WatchEvent>& events);

WatchSummary summarize(const std::vector<WatchSample>& samples);

struct WatchMeta {
    std::string started;      // ISO 8601 wall clock
    double interval_s = 0;
    std::string stop_reason;
};

nlohmann::json watch_to_json(const Target& t, const ReportMeta& meta, const WatchMeta& wm,
                             const std::vector<WatchSample>& samples, const std::vector<WatchEvent>& events);

void print_watch_header(std::ostream& out);
void print_watch_row(std::ostream& out, const WatchSample& s);
void print_watch_summary(std::ostream& out, const WatchSummary& s, const std::vector<EventEffect>& effects);

} // namespace lingerscan
