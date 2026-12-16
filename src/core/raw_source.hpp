#pragma once

#include "core/file_reader.hpp"
#include "core/region.hpp"

namespace lingerscan {

// A swap partition or disk image as one region; an "address" is the byte offset.
//
// Swap keeps 4 KiB pages in arbitrary order: only matches inside one page are
// reliable. A secret that crossed a page boundary shows up as fragments.
class RawSource : public Source {
public:
    explicit RawSource(const std::string& path) : file_(path) {}

    std::vector<Region> regions() override;
    std::size_t read(uint64_t addr, std::span<std::byte> out) override { return file_.read(addr, out); }

private:
    FileReader file_;
};

} // namespace lingerscan
