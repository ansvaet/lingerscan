#pragma once

#include <sys/types.h>

#include <cstddef>
#include <string>

namespace lingerscan::cli {

struct CommonOptions {
    std::string needle;          // text marker
    std::string needle_hex;      // binary secret as hex
    std::string needle_file;     // binary secret from a file
    std::string encodings = "utf8,utf16,utf32";
    std::size_t partial = 0;
    std::string detectors = "needle";
    bool every_byte = false;     // aes: try every byte offset, not only 4-aligned
    unsigned tolerance = 0;      // aes: allowed bit errors in the schedule
    std::string json_out;
    bool no_mask = false;
};

int run_scan(pid_t pid, const CommonOptions& o);

} // namespace lingerscan::cli
