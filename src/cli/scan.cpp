#include "cli/commands.hpp"

#include "core/process_source.hpp"
#include "core/scanner.hpp"
#include "detect/aes.hpp"
#include "detect/needle.hpp"
#include "report/mask.hpp"
#include "report/report.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace lingerscan::cli {

namespace {

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    for (std::string item; std::getline(ss, item, ',');)
        if (!item.empty()) out.push_back(item);
    return out;
}

std::vector<Encoding> parse_encodings(const std::string& s) {
    std::vector<Encoding> out;
    for (const auto& e : split_csv(s)) {
        if (e == "utf8") out.push_back(Encoding::Utf8);
        else if (e == "utf16") out.push_back(Encoding::Utf16le);
        else if (e == "utf32") out.push_back(Encoding::Utf32le);
        else throw std::invalid_argument("unknown encoding '" + e + "' (use utf8,utf16,utf32)");
    }
    return out;
}

struct Built {
    std::vector<std::unique_ptr<Detector>> detectors;
    ReportMeta meta;
};

Built build_detectors(const CommonOptions& o) {
    Built b;
    bool want_needle = false;
    for (const auto& name : split_csv(o.detectors)) {
        if (name == "needle") {
            want_needle = true;
        } else if (name == "aes") {
            b.detectors.push_back(std::make_unique<AesDetector>(
                AesOptions{.every_byte = o.every_byte, .tolerance = o.tolerance, .mask = !o.no_mask}));
        } else {
            throw std::invalid_argument("unknown detector '" + name + "' (available: needle, aes)");
        }
    }
    if (b.detectors.empty() && !want_needle) throw std::invalid_argument("no detectors selected");
    if (!want_needle) {
        if (!o.needle.empty() || !o.needle_hex.empty() || !o.needle_file.empty())
            throw std::invalid_argument("--needle given but 'needle' is not in --detectors");
        return b;
    }

    const int given = !o.needle.empty() + !o.needle_hex.empty() + !o.needle_file.empty();
    if (given != 1) throw std::invalid_argument("give exactly one of --needle, --needle-hex, --needle-file");

    NeedleOptions nopt{.partial = o.partial, .mask = !o.no_mask};
    b.meta.partial = o.partial;
    if (!o.needle.empty()) {
        b.detectors.push_back(std::make_unique<NeedleDetector>(
            NeedleDetector::from_text(o.needle, parse_encodings(o.encodings), nopt)));
        b.meta.needle_masked = mask(std::string_view(o.needle));
        b.meta.encodings = o.encodings;
    } else {
        std::vector<std::byte> bytes;
        if (!o.needle_hex.empty()) {
            bytes = parse_hex_bytes(o.needle_hex);
        } else {
            std::ifstream f(o.needle_file, std::ios::binary);
            if (!f) throw std::invalid_argument("cannot open " + o.needle_file);
            std::vector<char> raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            for (char c : raw) bytes.push_back(static_cast<std::byte>(c));
        }
        b.meta.needle_masked = mask(std::span<const std::byte>(bytes));
        b.meta.encodings = "raw";
        b.detectors.push_back(std::make_unique<NeedleDetector>(NeedleDetector::from_bytes(std::move(bytes), nopt)));
    }
    return b;
}

} // namespace

int run_scan(pid_t pid, const CommonOptions& o) {
    try {
        auto built = build_detectors(o);
        std::vector<const Detector*> dets;
        for (const auto& d : built.detectors) dets.push_back(d.get());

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
