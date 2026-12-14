#pragma once

#include "core/scanner.hpp"

#include <nlohmann/json_fwd.hpp>

#include <iosfwd>
#include <string>

namespace lingerscan {

// What was scanned, for report headers.
struct Target {
    std::string kind;     // "process", "core", "raw"
    long pid = 0;         // for processes
    std::string name;     // comm, or file path
};

struct ReportMeta {
    std::string needle_masked;   // "Tr4***(24)"
    std::string encodings;       // "utf8,utf16,utf32"
    std::size_t partial = 0;
};

void print_table(std::ostream& out, const Target& t, const ScanResult& r);

nlohmann::json to_json(const Target& t, const ReportMeta& meta, const ScanResult& r);

std::string human_bytes(uint64_t n);
std::string hex_addr(uint64_t a);

} // namespace lingerscan
