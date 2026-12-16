#include "report/report.hpp"

#include <cstdio>
#include <ostream>

namespace lingerscan {

std::string human_bytes(uint64_t n) {
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(n);
    int u = 0;
    while (v >= 1024 && u < 4) { v /= 1024; ++u; }
    char buf[32];
    std::snprintf(buf, sizeof buf, u == 0 ? "%.0f %s" : "%.1f %s", v, units[u]);
    return buf;
}

std::string hex_addr(uint64_t a) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%012llx", static_cast<unsigned long long>(a));
    return buf;
}

void print_table(std::ostream& out, const Target& t, const ScanResult& r) {
    if (t.kind == "process")
        out << "PID " << t.pid << " (" << t.name << ")";
    else
        out << t.name;
    out << " — " << r.complete_count() << " complete copies, " << r.fragment_count() << " fragments\n";

    for (const auto& h : r.hits) {
        char line[512];
        std::snprintf(line, sizeof line, "  %-11s %s  %-13s %s\n", h.region.c_str(), hex_addr(h.addr).c_str(),
                      h.detector.c_str(), h.preview.c_str());
        out << line;
    }

    out << "scanned " << human_bytes(r.bytes_scanned) << " in " << r.regions.size() << " regions";
    if (r.bytes_unreadable) {
        out << "; unreadable " << human_bytes(r.bytes_unreadable) << ":";
        const char* sep = " ";
        for (const auto& [label, bytes] : r.unreadable_by_region()) {
            out << sep << label << " " << human_bytes(bytes);
            sep = ", ";
        }
    }
    if (!r.skipped.empty()) {
        uint64_t total = 0;
        for (const auto& s : r.skipped) total += s.size();
        out << "; skipped " << r.skipped.size() << " oversized regions (" << human_bytes(total) << ")";
    }
    out << "\n";
}

} // namespace lingerscan
