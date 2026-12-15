#include "core/duration.hpp"

#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <stdexcept>

namespace lingerscan {

std::chrono::milliseconds parse_duration(std::string_view s) {
    const std::string original(s);
    auto bad = [&]() { return std::invalid_argument("bad duration '" + original + "' (use e.g. 2s, 500ms, 15m)"); };

    std::size_t num_end = 0;
    while (num_end < s.size() && (std::isdigit(static_cast<unsigned char>(s[num_end])) || s[num_end] == '.'))
        ++num_end;
    if (num_end == 0) throw bad();

    double value = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + num_end, value);
    if (ec != std::errc{} || p != s.data() + num_end || !std::isfinite(value)) throw bad();

    const std::string_view unit = s.substr(num_end);
    double ms_per_unit;
    if (unit.empty() || unit == "s") ms_per_unit = 1000;
    else if (unit == "ms") ms_per_unit = 1;
    else if (unit == "m" || unit == "min") ms_per_unit = 60'000;
    else if (unit == "h") ms_per_unit = 3'600'000;
    else throw bad();

    return std::chrono::milliseconds(static_cast<long long>(std::llround(value * ms_per_unit)));
}

std::string format_duration(std::chrono::milliseconds d) {
    const long long ms = d.count();
    char buf[48];
    if (ms < 60'000) {
        if (ms % 1000 == 0) std::snprintf(buf, sizeof buf, "%llds", ms / 1000);
        else std::snprintf(buf, sizeof buf, "%gs", static_cast<double>(ms) / 1000);
    } else {
        const long long total_s = ms / 1000;
        const long long h = total_s / 3600, m = total_s % 3600 / 60, sec = total_s % 60;
        if (h) std::snprintf(buf, sizeof buf, "%lldh%02lldm%02llds", h, m, sec);
        else std::snprintf(buf, sizeof buf, sec ? "%lldm%02llds" : "%lldm", m, sec);
    }
    return buf;
}

} // namespace lingerscan
