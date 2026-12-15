#pragma once

#include "cli/commands.hpp"
#include "detect/detector.hpp"
#include "report/report.hpp"

#include <memory>
#include <vector>

namespace lingerscan::cli {

// Detectors selected by --detectors and the needle options; shared by scan and watch.
struct Built {
    std::vector<std::unique_ptr<Detector>> detectors;
    ReportMeta meta;
    std::vector<const Detector*> pointers() const;
};

Built build_detectors(const CommonOptions& o);

} // namespace lingerscan::cli
