#pragma once

#include "core/region.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace lingerscan {

// A detector looks at one block of memory and appends hits.
// It knows nothing about processes or regions: Hit::where/region are filled by the scanner.
class Detector {
public:
    virtual ~Detector() = default;
    virtual std::string_view name() const = 0;
    // Longest match in bytes. The scanner overlaps blocks by at least this much
    // so that no match is lost on a block boundary.
    virtual std::size_t max_match_len() const = 0;
    virtual void detect(std::span<const std::byte> block, uint64_t base, std::vector<Hit>& out) const = 0;
};

} // namespace lingerscan
