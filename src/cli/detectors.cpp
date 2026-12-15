#include "cli/detectors.hpp"

#include "detect/aes.hpp"
#include "detect/needle.hpp"
#include "report/mask.hpp"

#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>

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

} // namespace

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

std::vector<const Detector*> Built::pointers() const {
    std::vector<const Detector*> out;
    for (const auto& d : detectors) out.push_back(d.get());
    return out;
}

} // namespace lingerscan::cli
