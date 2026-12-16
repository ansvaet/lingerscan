#pragma once

#include "core/file_reader.hpp"
#include "core/region.hpp"

#include <string>
#include <vector>

namespace lingerscan {

// ELF64 little-endian core dump, from the kernel (coredumpctl) or from gcore.
//
// PT_LOAD headers give addresses and file offsets; PT_NOTE gives file names (NT_FILE)
// and the process name and PID (NT_PRPSINFO). Cores do not name the heap and the stack,
// so they are recovered:
//   [stack] - the segment holding AT_RANDOM, which the kernel puts on the main stack;
//   [heap]  - the first unnamed rw segment above the executable and not touching it
//             (touching it would be .bss). A heuristic: the brk heap starts there.
// Memory excluded from the dump is kept as an unreadable region where the core mentions it:
// the kernel writes an empty segment for memfd_secret and MADV_DONTDUMP; gcore only lists
// memfd_secret in NT_FILE and leaves no trace at all of anonymous MADV_DONTDUMP memory.
class CoreSource : public Source {
public:
    explicit CoreSource(const std::string& path);

    std::vector<Region> regions() override;
    std::size_t read(uint64_t addr, std::span<std::byte> out) override;

    long pid() const { return pid_; }
    const std::string& comm() const { return comm_; }

private:
    struct Segment {
        Region region;
        uint64_t file_offset = 0;
        uint64_t file_size = 0;   // may be less than region.size(): the rest was not dumped
    };
    struct MappedFile {
        uint64_t start = 0, end = 0, offset = 0;
        std::string path;
    };
    struct Notes {
        std::vector<MappedFile> files;
        uint64_t entry = 0;        // AT_ENTRY: inside the executable
        uint64_t on_stack = 0;     // AT_RANDOM: inside the main stack
    };

    void parse_notes(const std::vector<std::byte>& data, Notes& notes);
    void name_segments(const Notes& notes);

    FileReader file_;
    std::vector<Segment> segments_;  // sorted by address
    long pid_ = 0;
    std::string comm_;
};

} // namespace lingerscan
