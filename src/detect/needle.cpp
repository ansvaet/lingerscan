#include "detect/needle.hpp"

#include "report/mask.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace lingerscan {

std::string_view to_string(Encoding e) {
    switch (e) {
    case Encoding::Utf8: return "utf8";
    case Encoding::Utf16le: return "utf16";
    case Encoding::Utf32le: return "utf32";
    case Encoding::Raw: return "raw";
    }
    return "?";
}

std::u32string decode_utf8(std::string_view s) {
    std::u32string out;
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        std::size_t len = 0;
        char32_t cp = 0;
        if (c < 0x80) { len = 1; cp = c; }
        else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
        else throw std::invalid_argument("needle is not valid UTF-8");
        if (i + len > s.size()) throw std::invalid_argument("needle is not valid UTF-8");
        for (std::size_t k = 1; k < len; ++k) {
            const auto cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) throw std::invalid_argument("needle is not valid UTF-8");
            cp = (cp << 6) | (cc & 0x3F);
        }
        out.push_back(cp);
        i += len;
    }
    return out;
}

std::vector<std::byte> encode(std::u32string_view cps, Encoding e) {
    std::vector<std::byte> out;
    auto put = [&](uint32_t v, int n) {
        for (int i = 0; i < n; ++i) out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFF));
    };
    for (const char32_t cp : cps) {
        switch (e) {
        case Encoding::Utf8:
        case Encoding::Raw:
            if (cp < 0x80) put(cp, 1);
            else if (cp < 0x800) { put(0xC0 | (cp >> 6), 1); put(0x80 | (cp & 0x3F), 1); }
            else if (cp < 0x10000) {
                put(0xE0 | (cp >> 12), 1); put(0x80 | ((cp >> 6) & 0x3F), 1); put(0x80 | (cp & 0x3F), 1);
            } else {
                put(0xF0 | (cp >> 18), 1); put(0x80 | ((cp >> 12) & 0x3F), 1);
                put(0x80 | ((cp >> 6) & 0x3F), 1); put(0x80 | (cp & 0x3F), 1);
            }
            break;
        case Encoding::Utf16le:
            if (cp < 0x10000) put(cp, 2);
            else { put(0xD800 + ((cp - 0x10000) >> 10), 2); put(0xDC00 + ((cp - 0x10000) & 0x3FF), 2); }
            break;
        case Encoding::Utf32le:
            put(cp, 4);
            break;
        }
    }
    return out;
}

std::vector<std::byte> parse_hex_bytes(std::string_view hex) {
    std::vector<std::byte> out;
    int hi = -1;
    for (const char ch : hex) {
        if (ch == ' ' || ch == ':' || ch == '-' || ch == '\n' || ch == '\t') continue;
        int v;
        if (ch >= '0' && ch <= '9') v = ch - '0';
        else if (ch >= 'a' && ch <= 'f') v = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') v = ch - 'A' + 10;
        else throw std::invalid_argument("bad hex digit in needle");
        if (hi < 0) hi = v;
        else { out.push_back(static_cast<std::byte>(hi << 4 | v)); hi = -1; }
    }
    if (hi >= 0) throw std::invalid_argument("odd number of hex digits in needle");
    return out;
}

namespace {

std::size_t unit_of(Encoding e) {
    switch (e) {
    case Encoding::Utf16le: return 2;
    case Encoding::Utf32le: return 4;
    default: return 1;
    }
}

NeedleDetector::Pattern make_pattern(std::string detector, std::vector<std::byte> bytes,
                                     std::size_t unit, std::size_t partial) {
    if (bytes.size() < 2) throw std::invalid_argument("needle is too short (need at least 2 bytes)");
    NeedleDetector::Pattern p;
    p.detector = std::move(detector);
    p.bytes = std::move(bytes);
    p.unit = unit;
    const std::size_t total_units = p.bytes.size() / unit;
    p.min_bytes = partial == 0 ? p.bytes.size() : std::min(partial, total_units) * unit;
    if (p.min_bytes < 2) p.min_bytes = std::min<std::size_t>(2, p.bytes.size());

    // A fragment may start at any code-unit boundary k with k + min_bytes <= size.
    auto key_at = [&](std::size_t k) {
        return static_cast<uint32_t>(p.bytes[k]) | static_cast<uint32_t>(p.bytes[k + 1]) << 8;
    };
    p.head.assign(65537, 0);
    for (std::size_t k = 0; k + p.min_bytes <= p.bytes.size(); k += unit) ++p.head[key_at(k) + 1];
    for (std::size_t i = 1; i < p.head.size(); ++i) p.head[i] += p.head[i - 1];
    p.offsets.resize(p.head.back());
    auto fill = p.head;
    for (std::size_t k = 0; k + p.min_bytes <= p.bytes.size(); k += unit)
        p.offsets[fill[key_at(k)]++] = static_cast<uint32_t>(k);
    return p;
}

// Printable form of a fragment of the pattern: one char per code unit, '.' for non-ASCII.
std::string units_to_ascii(std::span<const std::byte> bytes, std::size_t unit) {
    std::string s;
    for (std::size_t i = 0; i + unit <= bytes.size(); i += unit) {
        uint32_t v = 0;
        for (std::size_t b = 0; b < unit; ++b) v |= static_cast<uint32_t>(bytes[i + b]) << (8 * b);
        s += (v >= 0x20 && v < 0x7f) ? static_cast<char>(v) : '.';
    }
    return s;
}

} // namespace

NeedleDetector::NeedleDetector(std::vector<Pattern> patterns, NeedleOptions opts)
    : patterns_(std::move(patterns)), opts_(opts) {
    for (const auto& p : patterns_) {
        for (uint32_t key = 0; key < 65536; ++key)
            if (p.head[key] != p.head[key + 1]) any_key_[key >> 6] |= uint64_t{1} << (key & 63);
    }
}

NeedleDetector NeedleDetector::from_text(std::string_view text, const std::vector<Encoding>& encodings,
                                         NeedleOptions opts) {
    const auto cps = decode_utf8(text);
    std::vector<Pattern> pats;
    for (const auto e : encodings) {
        pats.push_back(make_pattern("needle-" + std::string(to_string(e)), encode(cps, e), unit_of(e),
                                    opts.partial));
    }
    if (pats.empty()) throw std::invalid_argument("no encodings selected");
    return NeedleDetector(std::move(pats), opts);
}

NeedleDetector NeedleDetector::from_bytes(std::vector<std::byte> bytes, NeedleOptions opts) {
    std::vector<Pattern> pats;
    pats.push_back(make_pattern("needle-raw", std::move(bytes), 1, opts.partial));
    return NeedleDetector(std::move(pats), opts);
}

std::size_t NeedleDetector::max_match_len() const {
    std::size_t m = 0;
    for (const auto& p : patterns_) m = std::max(m, p.bytes.size());
    return m;
}

void NeedleDetector::detect(std::span<const std::byte> block, uint64_t base, std::vector<Hit>& out) const {
    const std::byte* mem = block.data();
    const std::size_t n = block.size();
    if (n < 2) return;
    std::array<Last, 4> last_small{};
    std::vector<Last> last_big;
    Last* last = last_small.data();
    if (patterns_.size() > last_small.size()) {
        last_big.resize(patterns_.size());
        last = last_big.data();
    }

    for (std::size_t i = 0; i + 1 < n; ++i) {
        const uint32_t key = static_cast<uint32_t>(mem[i]) | static_cast<uint32_t>(mem[i + 1]) << 8;
        if (!((any_key_[key >> 6] >> (key & 63)) & 1)) continue;
        for (std::size_t pi = 0; pi < patterns_.size(); ++pi) check_at(patterns_[pi], last[pi], block, i, base, out);
    }
}

void NeedleDetector::check_at(const Pattern& p, Last& last, std::span<const std::byte> block, std::size_t i,
                              uint64_t base, std::vector<Hit>& out) const {
    const std::byte* mem = block.data();
    const std::size_t n = block.size();
    const std::byte* pat = p.bytes.data();
    const std::size_t len = p.bytes.size();
    if (i + p.min_bytes > n) return;

    {
        const uint32_t key = static_cast<uint32_t>(mem[i]) | static_cast<uint32_t>(mem[i + 1]) << 8;
        const uint32_t b = p.head[key], e = p.head[key + 1];
        for (uint32_t idx = b; idx < e; ++idx) {
            const std::size_t k = p.offsets[idx];
            if (std::memcmp(mem + i, pat + k, p.min_bytes) != 0) continue;

            // Grow to the maximal fragment, then trim to code-unit boundaries.
            std::size_t s = i, ks = k;
            while (s > 0 && ks > 0 && mem[s - 1] == pat[ks - 1]) { --s; --ks; }
            while (ks % p.unit != 0) { ++s; ++ks; }
            std::size_t t = i + p.min_bytes, kt = k + p.min_bytes;
            while (t < n && kt < len && mem[t] == pat[kt]) { ++t; ++kt; }
            while (kt % p.unit != 0) { --t; --kt; }

            if (s == last.start && t == last.end) continue;  // same fragment seen from another position
            last.start = s;
            last.end = t;

            Hit h;
            h.addr = base + s;
            h.length = t - s;
            h.detector = p.detector;
            h.complete = (ks == 0 && kt == len);
            h.fragment_offset = ks / p.unit;
            h.fragment_units = (t - s) / p.unit;
            h.secret_units = len / p.unit;

            const auto frag = std::span<const std::byte>(pat + ks, t - s);
            std::string text = units_to_ascii(frag, p.unit);
            if (!opts_.mask) {
                h.preview = text;
            } else {
                h.preview = mask(std::string_view(text));  // "Tr4***(24)"
            }
            if (!h.complete) {
                // "r4c***(23)" -> "r4c***(23/24 @1)": 23 of 24 units, starting at unit 1.
                if (!h.preview.empty() && h.preview.back() == ')') h.preview.pop_back();
                else h.preview += " (";
                h.preview += "/" + std::to_string(h.secret_units) + " @" + std::to_string(h.fragment_offset) + ")";
            }
            out.push_back(std::move(h));
        }
    }
}

} // namespace lingerscan
