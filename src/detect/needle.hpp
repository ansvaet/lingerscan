#pragma once

#include "detect/detector.hpp"

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace lingerscan {

enum class Encoding { Utf8, Utf16le, Utf32le, Raw };

std::string_view to_string(Encoding e);

struct NeedleOptions {
    // Minimum fragment length in code units (bytes for UTF-8/raw, 16-bit units for
    // UTF-16, 32-bit units for UTF-32). 0 = report only complete copies.
    std::size_t partial = 0;
    bool mask = true;
};

// Counts copies of a known secret: complete ones and, with `partial`, the
// surviving fragments (e.g. after std::string::clear() zeroed the first byte or
// free() overwrote the first 16 bytes with allocator pointers).
class NeedleDetector : public Detector {
public:
    // Text marker (UTF-8 input), searched in each of the given encodings.
    static NeedleDetector from_text(std::string_view text, const std::vector<Encoding>& encodings,
                                    NeedleOptions opts = {});
    // Binary secret (hex / file), searched as-is.
    static NeedleDetector from_bytes(std::vector<std::byte> bytes, NeedleOptions opts = {});

    std::string_view name() const override { return "needle"; }
    std::size_t max_match_len() const override;
    void detect(std::span<const std::byte> block, uint64_t base, std::vector<Hit>& out) const override;

    struct Pattern {
        std::string detector;            // "needle-utf16"
        std::vector<std::byte> bytes;
        std::size_t unit = 1;            // bytes per code unit
        std::size_t min_bytes = 0;       // shortest fragment reported
        // Candidate start offsets in `bytes` indexed by their first two bytes (CSR):
        // offsets[head[key] .. head[key+1]).
        std::vector<uint32_t> head;
        std::vector<uint32_t> offsets;
    };

private:
    NeedleDetector(std::vector<Pattern> patterns, NeedleOptions opts);
    struct Last {  // last fragment reported for a pattern, in block coordinates
        std::size_t start = SIZE_MAX, end = 0;
    };
    void check_at(const Pattern& p, Last& last, std::span<const std::byte> block, std::size_t i, uint64_t base,
                  std::vector<Hit>& out) const;

    std::vector<Pattern> patterns_;
    NeedleOptions opts_;
    // Union of all patterns' candidate 2-byte keys: 8 KiB, stays in L1 cache.
    // One pass over memory; per-pattern tables are consulted only on a hit.
    std::array<uint64_t, 1024> any_key_{};
};

// Helpers, exposed for tests.
std::u32string decode_utf8(std::string_view s);  // throws std::invalid_argument
std::vector<std::byte> encode(std::u32string_view cps, Encoding e);
std::vector<std::byte> parse_hex_bytes(std::string_view hex);  // "de ad:BE-ef" ok; throws

} // namespace lingerscan
