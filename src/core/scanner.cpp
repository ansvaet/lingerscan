#include "core/scanner.hpp"

#include "core/maps.hpp"

#include <algorithm>
#include <stdexcept>
#include <tuple>

namespace lingerscan {

std::size_t ScanResult::complete_count() const {
    return static_cast<std::size_t>(std::count_if(hits.begin(), hits.end(), [](const Hit& h) { return h.complete; }));
}

std::map<std::string, uint64_t> ScanResult::unreadable_by_region() const {
    std::map<std::string, uint64_t> out;
    for (const auto& r : regions) {
        // Both lists are in scan order, but a merged range may span several regions.
        for (const auto& [s, e] : unreadable) {
            const uint64_t lo = std::max(s, r.start), hi = std::min(e, r.end);
            if (lo < hi) out[r.label()] += hi - lo;
        }
    }
    return out;
}

std::size_t ScanResult::fragment_count() const { return hits.size() - complete_count(); }

namespace {

void add_unreadable(ScanResult& res, uint64_t start, uint64_t end) {
    res.bytes_unreadable += end - start;
    if (!res.unreadable.empty() && res.unreadable.back().second == start)
        res.unreadable.back().second = end;
    else
        res.unreadable.emplace_back(start, end);
}

// Drops hits contained in another hit of the same detector: a fragment cut at a
// block start is a suffix of the one found in the previous block.
void drop_contained(std::vector<Hit>& hits) {
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) {
        return std::tie(a.detector, a.addr, b.length) < std::tie(b.detector, b.addr, a.length);
    });
    std::vector<Hit> kept;
    std::string cur_det;
    uint64_t cur_end = 0;
    for (auto& h : hits) {
        const uint64_t end = h.addr + h.length;
        if (!kept.empty() && h.detector == cur_det) {
            if (end <= cur_end) continue;
            cur_end = end;
        } else {
            cur_det = h.detector;
            cur_end = end;
        }
        kept.push_back(std::move(h));
    }
    hits = std::move(kept);
}

int kind_order(RegionKind k) {
    switch (k) {
    case RegionKind::Heap: return 0;
    case RegionKind::Stack: return 1;
    case RegionKind::Anon: return 2;
    case RegionKind::Secret: return 3;
    case RegionKind::File: return 4;
    case RegionKind::Special: return 5;
    case RegionKind::Raw: return 6;
    }
    return 7;
}

} // namespace

ScanResult scan(Source& src, std::span<const Detector* const> detectors, const ScanOptions& opts) {
    std::size_t overlap = opts.overlap;
    for (const auto* d : detectors) overlap = std::max(overlap, d->max_match_len());
    if (opts.block_size <= overlap) throw std::invalid_argument("block size must exceed overlap");

    ScanResult res;
    std::vector<std::byte> buf(opts.block_size);
    std::vector<Hit> block_hits;

    for (auto& region : src.regions()) {
        if (!is_scannable(region)) continue;
        if (region.size() > opts.max_region_size) {
            res.skipped.push_back(std::move(region));
            continue;
        }

        uint64_t pos = region.start;
        while (pos < region.end) {
            const std::size_t want = static_cast<std::size_t>(std::min<uint64_t>(opts.block_size, region.end - pos));
            const std::size_t got = src.read(pos, std::span(buf.data(), want));

            if (got == 0) {
                // Skip the unreadable page and continue right after it.
                const uint64_t next = std::min<uint64_t>(region.end, (pos / opts.page_size + 1) * opts.page_size);
                add_unreadable(res, pos, next);
                pos = next;
                continue;
            }

            block_hits.clear();
            const auto block = std::span<const std::byte>(buf.data(), got);
            for (const auto* d : detectors) d->detect(block, pos, block_hits);

            // Memory continues past this block: leave matches starting in the
            // overlap tail to the next block.
            const bool continues = got == want && pos + got < region.end;
            const uint64_t cutoff = continues ? pos + got - overlap : UINT64_MAX;
            for (auto& h : block_hits) {
                if (h.addr >= cutoff) continue;
                h.where = region.kind;
                h.region = region.label();
                res.hits.push_back(std::move(h));
            }
            const std::size_t advance = continues ? got - overlap : got;
            res.bytes_scanned += advance;  // overlap bytes are counted once
            pos += advance;
        }
        res.regions.push_back(std::move(region));
    }

    drop_contained(res.hits);
    std::stable_sort(res.hits.begin(), res.hits.end(), [](const Hit& a, const Hit& b) {
        return std::tuple(kind_order(a.where), a.addr) < std::tuple(kind_order(b.where), b.addr);
    });
    return res;
}

} // namespace lingerscan
