#include "core/maps.hpp"

#include <charconv>
#include <istream>
#include <string>

namespace lingerscan {

std::string_view to_string(RegionKind kind) {
    switch (kind) {
    case RegionKind::Heap: return "heap";
    case RegionKind::Stack: return "stack";
    case RegionKind::Anon: return "anon";
    case RegionKind::File: return "file";
    case RegionKind::Secret: return "secretmem";
    case RegionKind::Special: return "special";
    case RegionKind::Raw: return "raw";
    }
    return "?";
}

std::string Region::label() const {
    switch (kind) {
    case RegionKind::Heap: return "[heap]";
    case RegionKind::Stack: return "[stack]";
    case RegionKind::Secret: return "[secretmem]";
    case RegionKind::Anon: return path.empty() ? "[anon]" : path;
    case RegionKind::Special: return path;
    case RegionKind::Raw: return "[raw]";
    case RegionKind::File: {
        std::string_view p = path;
        if (p.ends_with(" (deleted)")) p.remove_suffix(10);
        const auto slash = p.rfind('/');
        return std::string(slash == std::string_view::npos ? p : p.substr(slash + 1));
    }
    }
    return path;
}

RegionKind classify(std::string_view path) {
    if (path.empty() || path.starts_with("[anon")) return RegionKind::Anon;
    if (path == "[heap]") return RegionKind::Heap;
    if (path == "[stack]" || path.starts_with("[stack:")) return RegionKind::Stack;
    if (path.starts_with("/secretmem")) return RegionKind::Secret;
    if (path.starts_with("/dev/zero")) return RegionKind::Anon;  // shared anonymous memory
    if (path.starts_with("[")) return RegionKind::Special;
    return RegionKind::File;
}

namespace {

std::string_view next_field(std::string_view& s) {
    while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
    const auto sp = s.find(' ');
    const auto field = s.substr(0, sp);
    s.remove_prefix(sp == std::string_view::npos ? s.size() : sp);
    return field;
}

bool parse_hex(std::string_view s, uint64_t& out) {
    if (s.empty()) return false;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out, 16);
    return ec == std::errc{} && p == s.data() + s.size();
}

} // namespace

std::optional<Region> parse_maps_line(std::string_view line) {
    if (!line.empty() && line.back() == '\n') line.remove_suffix(1);
    Region r;

    const auto range = next_field(line);
    const auto dash = range.find('-');
    if (dash == std::string_view::npos) return std::nullopt;
    if (!parse_hex(range.substr(0, dash), r.start) || !parse_hex(range.substr(dash + 1), r.end))
        return std::nullopt;
    if (r.end < r.start) return std::nullopt;

    const auto perms = next_field(line);
    if (perms.size() != 4) return std::nullopt;
    r.perms = perms;

    if (!parse_hex(next_field(line), r.offset)) return std::nullopt;
    if (next_field(line).empty()) return std::nullopt;  // dev
    if (next_field(line).empty()) return std::nullopt;  // inode

    // The path is the rest of the line and may contain spaces.
    while (!line.empty() && line.front() == ' ') line.remove_prefix(1);
    r.path = line;
    r.kind = classify(r.path);
    return r;
}

std::vector<Region> parse_maps(std::istream& in) {
    std::vector<Region> out;
    std::string line;
    while (std::getline(in, line)) {
        if (auto r = parse_maps_line(line)) out.push_back(std::move(*r));
    }
    return out;
}

bool is_scannable(const Region& r) {
    if (!r.readable() || !r.writable()) return false;
    if (r.kind == RegionKind::Special) return false;
    if (r.kind == RegionKind::Raw) return r.size() > 0;  // /dev/vdb is the point here
    if (r.path.starts_with("/dev/") && !r.path.starts_with("/dev/zero")) return false;
    return r.size() > 0;
}

} // namespace lingerscan
