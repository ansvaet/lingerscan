#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace lingerscan {

// Read-only random access to a regular file or a block device.
class FileReader {
public:
    explicit FileReader(const std::string& path);  // throws PermissionError / ScanError
    ~FileReader();
    FileReader(const FileReader&) = delete;
    FileReader& operator=(const FileReader&) = delete;

    uint64_t size() const { return size_; }
    const std::string& path() const { return path_; }

    // Contiguous bytes read from `offset`; short at end of file or at a bad sector.
    std::size_t read(uint64_t offset, std::span<std::byte> out) const;

private:
    std::string path_;
    int fd_ = -1;
    uint64_t size_ = 0;
};

} // namespace lingerscan
