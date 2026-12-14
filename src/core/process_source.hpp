#pragma once

#include "core/region.hpp"

#include <sys/types.h>

#include <string>

namespace lingerscan {

// Reads a live process with process_vm_readv(2).
// Needs ptrace access: same user and kernel.yama.ptrace_scope=0, or the target
// allowed us via PR_SET_PTRACER, or root / CAP_SYS_PTRACE.
class ProcessSource : public Source {
public:
    explicit ProcessSource(pid_t pid);

    std::vector<Region> regions() override;
    std::size_t read(uint64_t addr, std::span<std::byte> out) override;

    pid_t pid() const { return pid_; }
    std::string comm() const;  // /proc/<pid>/comm

private:
    // One process_vm_readv call: bytes read, 0 if the range is unmapped/unreadable.
    // Throws PermissionError / ScanError for errors that are not about one page.
    std::size_t read_once(uint64_t addr, std::span<std::byte> out);

    pid_t pid_;
};

std::string permission_hint();

} // namespace lingerscan
