#include "cli/commands.hpp"

#include "cli/detectors.hpp"
#include "core/core_source.hpp"
#include "core/process_source.hpp"
#include "core/raw_source.hpp"
#include "core/scanner.hpp"
#include "report/report.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <iostream>

namespace lingerscan::cli {

namespace {

// scan, core and raw differ only in where the bytes come from.
void scan_and_report(Source& src, const Target& target, const CommonOptions& o, const ScanOptions& opts = {}) {
    const auto built = build_detectors(o);
    const auto dets = built.pointers();
    const auto result = scan(src, dets, opts);
    print_table(std::cout, target, result);

    if (!o.json_out.empty()) {
        std::ofstream f(o.json_out);
        if (!f) throw ScanError("cannot write " + o.json_out);
        f << to_json(target, built.meta, result).dump(2) << '\n';
    }
}

template <typename F>
int guarded(F&& body) {
    try {
        body();
        return 0;
    } catch (const PermissionError& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 77;
    } catch (const std::exception& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 1;
    }
}

} // namespace

int run_scan(pid_t pid, const CommonOptions& o) {
    return guarded([&] {
        ProcessSource src(pid);
        scan_and_report(src, Target{"process", pid, src.comm()}, o);
    });
}

int run_core(const std::string& path, const CommonOptions& o) {
    return guarded([&] {
        CoreSource src(path);
        std::string name = path;
        if (!src.comm().empty()) name += " (" + src.comm() + ", PID " + std::to_string(src.pid()) + ")";
        scan_and_report(src, Target{"core", src.pid(), name}, o);
    });
}

int run_raw(const std::string& path, const CommonOptions& o) {
    return guarded([&] {
        RawSource src(path);
        // The whole device is one region, so the per-region size limit must not apply.
        scan_and_report(src, Target{"raw", 0, path}, o, ScanOptions{.max_region_size = UINT64_MAX});
    });
}

} // namespace lingerscan::cli
