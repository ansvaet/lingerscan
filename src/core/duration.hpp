#pragma once

#include <chrono>
#include <string>
#include <string_view>

namespace lingerscan {

// "2s", "500ms", "1.5s", "15m", "1h", or a bare number of seconds ("30").
// Throws std::invalid_argument on garbage or negative values.
std::chrono::milliseconds parse_duration(std::string_view s);

// 1500ms -> "1.5s", 90s -> "1m30s"
std::string format_duration(std::chrono::milliseconds d);

} // namespace lingerscan
