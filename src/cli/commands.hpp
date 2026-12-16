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

struct WatchOptions {
    std::string interval = "2s";
    std::string timeout = "0";      // 0 = no limit
    std::string zero_for = "30s";   // stop after copies are gone this long; 0 = never
};

int run_scan(pid_t pid, const CommonOptions& o);
int run_core(const std::string& path, const CommonOptions& o);
int run_raw(const std::string& path, const CommonOptions& o);
int run_watch(pid_t pid, const CommonOptions& o, const WatchOptions& w);

} // namespace lingerscan::cli
