#pragma once

#include "core/region.hpp"

#include <iosfwd>
#include <optional>
#include <string_view>
#include <vector>

namespace lingerscan {

// Parses one line of /proc/<pid>/maps:
//   7f3a1c000000-7f3a1c021000 rw-p 00000000 00:00 0      [heap]
// Returns nullopt for malformed lines.
std::optional<Region> parse_maps_line(std::string_view line);

std::vector<Region> parse_maps(std::istream& in);

RegionKind classify(std::string_view path);

// Regions worth scanning for secrets: readable and writable, not kernel-special,
// not device mappings (except /dev/zero shared memory).
bool is_scannable(const Region& r);

} // namespace lingerscan
