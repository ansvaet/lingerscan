// Throughput of the detectors on random data (single thread).
// Usage: bench_detectors [MiB]   (default 256)

#include "detect/aes.hpp"
#include "detect/needle.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

using namespace lingerscan;

namespace {

double measure(const Detector& d, const std::vector<std::byte>& mem) {
    std::vector<Hit> hits;
    const std::size_t block = 1 << 20;
    const auto t0 = std::chrono::steady_clock::now();
    for (std::size_t off = 0; off < mem.size(); off += block)
        d.detect(std::span(mem.data() + off, std::min(block, mem.size() - off)), off, hits);
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();
    return static_cast<double>(mem.size()) / (1 << 20) / sec;
}

} // namespace

int main(int argc, char** argv) {
    const std::size_t mib = argc > 1 ? std::strtoul(argv[1], nullptr, 10) : 256;
    std::vector<std::byte> mem(mib << 20);
    std::mt19937_64 rng(42);
    for (std::size_t i = 0; i + 8 <= mem.size(); i += 8) {
        const uint64_t v = rng();
        std::memcpy(mem.data() + i, &v, 8);
    }

    const std::string marker = "Tr4ce-Me-7391-Qx9vZk2Wp";
    const std::vector<Encoding> all = {Encoding::Utf8, Encoding::Utf16le, Encoding::Utf32le};
    std::printf("random data: %zu MiB, single thread\n", mib);
    {
        const auto t0 = std::chrono::steady_clock::now();
        uint64_t sum = 0;
        for (std::size_t i = 0; i + 8 <= mem.size(); i += 8) {
            uint64_t v;
            std::memcpy(&v, mem.data() + i, 8);
            sum += v;
        }
        const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::printf("  baseline: read memory         %8.0f MiB/s (sum %llu)\n", static_cast<double>(mib) / sec,
                    static_cast<unsigned long long>(sum & 1));
    }
    std::printf("  needle (3 encodings)          %8.0f MiB/s\n", measure(NeedleDetector::from_text(marker, all), mem));
    std::printf("  needle --partial 6            %8.0f MiB/s\n",
                measure(NeedleDetector::from_text(marker, all, {.partial = 6}), mem));
    std::printf("  aes (4-byte step)             %8.0f MiB/s\n", measure(AesDetector{}, mem));
    std::printf("  aes --every-byte              %8.0f MiB/s\n", measure(AesDetector{{.every_byte = true}}, mem));
    std::printf("  aes --tolerance 8             %8.0f MiB/s\n", measure(AesDetector{{.tolerance = 8}}, mem));
    return 0;
}
