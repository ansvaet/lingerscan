#pragma once

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

#include <stdlib.h>
#include <unistd.h>

// A file with the given contents, removed at the end of the test.
class TempFile {
public:
    explicit TempFile(const std::vector<std::byte>& data) {
        path_ = (std::filesystem::temp_directory_path() / "lingerscan-XXXXXX").string();
        const int fd = ::mkstemp(path_.data());
        REQUIRE(fd >= 0);
        const ssize_t n = ::write(fd, data.data(), data.size());
        ::close(fd);
        REQUIRE(n == static_cast<ssize_t>(data.size()));
    }
    ~TempFile() { ::unlink(path_.c_str()); }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    const std::string& path() const { return path_; }

private:
    std::string path_;
};
