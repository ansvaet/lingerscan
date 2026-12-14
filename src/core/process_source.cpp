#include "core/process_source.hpp"

#include "core/maps.hpp"

#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>

namespace lingerscan {

namespace {

std::size_t page_size() {
    static const auto sz = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    return sz;
}

std::string proc_path(pid_t pid, const char* file) {
    return "/proc/" + std::to_string(pid) + "/" + file;
}

} // namespace

std::string permission_hint() {
    std::string scope = "?";
    std::ifstream f("/proc/sys/kernel/yama/ptrace_scope");
    if (f) std::getline(f, scope);
    return "run with sudo, or grant CAP_SYS_PTRACE "
           "(kernel.yama.ptrace_scope=" + scope + "; with 1 only parents/allowed tracers may read)";
}

ProcessSource::ProcessSource(pid_t pid) : pid_(pid) {
    if (pid <= 0 || access(proc_path(pid, "").c_str(), F_OK) != 0)
        throw ScanError("no such process: " + std::to_string(pid));
}

std::string ProcessSource::comm() const {
    std::ifstream f(proc_path(pid_, "comm"));
    std::string name;
    std::getline(f, name);
    return name;
}

std::vector<Region> ProcessSource::regions() {
    std::ifstream f(proc_path(pid_, "maps"));
    if (!f) {
        if (errno == EACCES || errno == EPERM)
            throw PermissionError("cannot read /proc/" + std::to_string(pid_) + "/maps: " + permission_hint());
        throw ScanError("cannot read /proc/" + std::to_string(pid_) + "/maps: " + std::strerror(errno));
    }
    auto regs = parse_maps(f);
    if (regs.empty() && access(proc_path(pid_, "").c_str(), F_OK) != 0)
        throw ScanError("process " + std::to_string(pid_) + " exited");
    return regs;
}

std::size_t ProcessSource::read_once(uint64_t addr, std::span<std::byte> out) {
    iovec local{out.data(), out.size()};
    iovec remote{reinterpret_cast<void*>(addr), out.size()};
    const ssize_t n = process_vm_readv(pid_, &local, 1, &remote, 1, 0);
    if (n >= 0) return static_cast<std::size_t>(n);
    switch (errno) {
    case EFAULT:  // unmapped page, or not readable at all (e.g. memfd_secret)
    case EIO:
    case ENOMEM:
        return 0;
    case EPERM:
        throw PermissionError("cannot read memory of PID " + std::to_string(pid_) + ": " + permission_hint());
    case ESRCH:
        throw ScanError("process " + std::to_string(pid_) + " exited");
    default:
        throw ScanError(std::string("process_vm_readv: ") + std::strerror(errno));
    }
}

std::size_t ProcessSource::read(uint64_t addr, std::span<std::byte> out) {
    std::size_t got = read_once(addr, out);
    if (got == out.size()) return got;

    // Short or failed read: find exactly where readable memory ends, page by page.
    const std::size_t page = page_size();
    while (got < out.size()) {
        const uint64_t a = addr + got;
        const std::size_t chunk = std::min<std::size_t>(out.size() - got, page - a % page);
        const std::size_t r = read_once(a, out.subspan(got, chunk));
        got += r;
        if (r < chunk) break;
    }
    return got;
}

} // namespace lingerscan
