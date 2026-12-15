#include "cli/commands.hpp"

#include "core/process_source.hpp"
#include "core/scanner.hpp"
#include "cli/detectors.hpp"
#include "report/report.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <iostream>

namespace lingerscan::cli {

int run_scan(pid_t pid, const CommonOptions& o) {
    try {
        auto built = build_detectors(o);
        const auto dets = built.pointers();

        ProcessSource src(pid);
        const Target target{"process", pid, src.comm()};
        const auto result = scan(src, dets);

        print_table(std::cout, target, result);

        if (!o.json_out.empty()) {
            std::ofstream f(o.json_out);
            if (!f) throw ScanError("cannot write " + o.json_out);
            f << to_json(target, built.meta, result).dump(2) << '\n';
        }
        return 0;
    } catch (const PermissionError& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 77;
    } catch (const std::exception& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 1;
    }
}

} // namespace lingerscan::cli
