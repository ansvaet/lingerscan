#include "core/file_reader.hpp"

#include "core/region.hpp"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace lingerscan {

FileReader::FileReader(const std::string& path) : path_(path) {
    fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_ < 0) {
        const std::string msg = "cannot open " + path + ": " + std::strerror(errno);
        if (errno == EACCES || errno == EPERM) throw PermissionError(msg + " (run with sudo)");
        throw ScanError(msg);
    }

    struct stat st {};
    bool ok = ::fstat(fd_, &st) == 0;
    if (ok && S_ISREG(st.st_mode)) {
        size_ = static_cast<uint64_t>(st.st_size);
    } else if (ok && S_ISBLK(st.st_mode)) {
        ok = ::ioctl(fd_, BLKGETSIZE64, &size_) == 0;
    } else {
        ok = false;
    }
    if (!ok) {
        ::close(fd_);
        throw ScanError(path + " is not a regular file or a block device");
    }

    // The kernel writes swap straight to the disk, past the page cache. Without this,
    // a second read of the same device could return pages cached before the swap-out.
    ::posix_fadvise(fd_, 0, 0, POSIX_FADV_DONTNEED);
    ::posix_fadvise(fd_, 0, 0, POSIX_FADV_SEQUENTIAL);
}

FileReader::~FileReader() { ::close(fd_); }

std::size_t FileReader::read(uint64_t offset, std::span<std::byte> out) const {
    if (offset >= size_) return 0;
    const std::size_t want = static_cast<std::size_t>(std::min<uint64_t>(out.size(), size_ - offset));
    std::size_t got = 0;
    while (got < want) {
        const ssize_t n = ::pread(fd_, out.data() + got, want - got, static_cast<off_t>(offset + got));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += static_cast<std::size_t>(n);
    }
    return got;
}

} // namespace lingerscan
