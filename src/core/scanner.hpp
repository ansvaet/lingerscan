#pragma once

#include "core/region.hpp"
#include "detect/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace lingerscan {

struct ScanOptions {
    std::size_t block_size = 1 << 20;  // 1 MiB
    std::size_t overlap = 4096;        // raised to the longest detector match if needed
    std::size_t page_size = 4096;      // step over an unreadable page
    // Larger regions are skipped and listed in ScanResult::skipped: e.g. the ~15 TiB
    // ASan shadow or huge PROT_READ|WRITE reservations that are almost all zero pages.
    uint64_t max_region_size = uint64_t{64} << 30;  // 64 GiB
};

struct ScanResult {
    std::vector<Region> regions;   // regions actually scanned
    std::vector<Hit> hits;         // sorted by region kind, then address
    uint64_t bytes_scanned = 0;
    uint64_t bytes_unreadable = 0;
    std::vector<std::pair<uint64_t, uint64_t>> unreadable;  // [start, end) ranges
    std::vector<Region> skipped;   // scannable but larger than max_region_size

    // Unreadable bytes per region label: tells "[secretmem] is protected" from a random hole.
    std::map<std::string, uint64_t> unreadable_by_region() const;
    std::size_t complete_count() const;
    std::size_t fragment_count() const;
};

// Reads every scannable region of `src` block by block and runs all detectors.
// A match is attributed to the block it starts in; blocks overlap by at least the
// longest match, so nothing is lost or double-counted on a boundary.
ScanResult scan(Source& src, std::span<const Detector* const> detectors, const ScanOptions& opts = {});

} // namespace lingerscan
