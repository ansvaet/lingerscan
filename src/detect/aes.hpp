#pragma once

#include "detect/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace lingerscan {

// Finds AES-128 and AES-256 keys without knowing them, by their key schedule.
//
// A program that encrypts keeps the expanded key in memory: 176 bytes (11 round
// keys) for AES-128, 240 bytes (15) for AES-256. The expansion is fully determined
// by the first 16/32 bytes, so every offset is tried as a candidate key:
//   1. fast filter: compute only the first derived word and compare it with memory
//      (w4 for AES-128, w8 for AES-256) — rejects almost every offset in a few ops;
//   2. survivors are expanded fully and compared with memory, allowing up to
//      `tolerance` flipped bits (0 for live memory; >0 for decayed dumps).
// Two byte orders are tried: natural (AES-NI, OpenSSL on x86-64) and 32-bit words in
// host order (table-based implementations store round keys as uint32_t).
// Same idea as aeskeyfind (Halderman et al., "Lest We Remember", 2008).
// Limitation: only *encryption* schedules are found; the decryption schedule of the
// equivalent inverse cipher (InvMixColumns applied) is not. GCM/CTR use only the
// encryption schedule.
struct AesOptions {
    bool every_byte = false;   // default: candidates at 4-byte aligned addresses
    unsigned tolerance = 0;    // max bit errors over the whole schedule
    bool mask = true;
};

class AesDetector : public Detector {
public:
    explicit AesDetector(AesOptions opts = {}) : opts_(opts) {}

    std::string_view name() const override { return "aes"; }
    std::size_t max_match_len() const override { return 240; }
    void detect(std::span<const std::byte> block, uint64_t base, std::vector<Hit>& out) const override;

private:
    AesOptions opts_;
};

enum class AesByteOrder { Natural, HostWords };

// FIPS-197 key expansion. key: 16 or 32 bytes. Returns 44 or 60 words; word value is
// big-endian (w = b0<<24 | b1<<16 | b2<<8 | b3), as in the standard.
std::vector<uint32_t> aes_expand_key(std::span<const uint8_t> key);

// Writes the schedule as it would look in memory in the given byte order.
std::vector<uint8_t> aes_schedule_bytes(std::span<const uint8_t> key, AesByteOrder order);

} // namespace lingerscan
