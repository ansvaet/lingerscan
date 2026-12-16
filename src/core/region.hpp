#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace lingerscan {

enum class RegionKind {
    Heap,     // [heap]
    Stack,    // [stack]
    Anon,     // anonymous mappings (malloc arenas, mmap'd buffers, thread stacks)
    File,     // file-backed (.data/.bss of libraries, mapped files, memfd)
    Secret,   // memfd_secret ("/secretmem (deleted)")
    Special,  // [vvar], [vdso], [vsyscall], [uprobes] ...
    Raw,      // a swap partition or disk image: no process, only offsets
};

std::string_view to_string(RegionKind kind);

struct Region {
    uint64_t start = 0, end = 0;   // [start, end) in the process (or segment addresses in a core)
    std::string perms;             // "rw-p"
    uint64_t offset = 0;           // file offset of the mapping
    std::string path;              // "[heap]", "/usr/lib64/libssl.so.3", "" for anonymous
    RegionKind kind = RegionKind::Anon;

    uint64_t size() const { return end - start; }
    bool readable() const { return perms.size() > 0 && perms[0] == 'r'; }
    bool writable() const { return perms.size() > 1 && perms[1] == 'w'; }
    // Short name for reports: "[heap]", "[anon]", "libc.so.6", "[secretmem]".
    std::string label() const;
};

struct Hit {
    uint64_t addr = 0;             // address in the process (or offset in a raw file)
    std::size_t length = 0;        // bytes
    RegionKind where = RegionKind::Anon;
    std::string region;            // Region::label()
    std::string detector;          // "needle-utf16", "aes-128", "pem"
    std::string preview;           // truncated and masked
    bool complete = true;          // false: only a fragment of the secret survived
    std::size_t fragment_offset = 0;  // where the fragment starts in the secret (code units)
    std::size_t fragment_units = 0;   // fragment length (code units)
    std::size_t secret_units = 0;     // full secret length (code units)
};

// Where memory comes from: a live process, an ELF core, a raw device.
class Source {
public:
    virtual ~Source() = default;
    virtual std::vector<Region> regions() = 0;
    // Reads up to out.size() bytes starting at addr. Returns the number of
    // contiguous bytes read from addr; a short count means the next byte is unreadable.
    virtual std::size_t read(uint64_t addr, std::span<std::byte> out) = 0;
};

struct ScanError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct PermissionError : ScanError {
    using ScanError::ScanError;
};

} // namespace lingerscan
