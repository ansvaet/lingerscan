#include "detect/aes.hpp"

#include <array>
#include <bit>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

namespace lingerscan {

namespace {

constexpr std::array<uint8_t, 256> kSbox = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

constexpr std::array<uint32_t, 10> kRcon = {0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
                                            0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000};

inline uint32_t sub_word(uint32_t w) {
    return static_cast<uint32_t>(kSbox[w >> 24]) << 24 | static_cast<uint32_t>(kSbox[(w >> 16) & 0xff]) << 16 |
           static_cast<uint32_t>(kSbox[(w >> 8) & 0xff]) << 8 | kSbox[w & 0xff];
}

inline uint32_t rot_word(uint32_t w) { return (w << 8) | (w >> 24); }

// Word as the standard sees it (b0 is the most significant byte).
template <AesByteOrder Order>
inline uint32_t load(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    if constexpr (Order == AesByteOrder::HostWords) {
        return v;  // stored as a host (little-endian) uint32_t
    } else {
        return __builtin_bswap32(v);  // bytes in natural order
    }
}

// Expands nk key words (4 or 8) into `total` words.
void expand(uint32_t* w, int nk, int total) {
    for (int i = nk; i < total; ++i) {
        uint32_t t = w[i - 1];
        if (i % nk == 0)
            t = sub_word(rot_word(t)) ^ kRcon[i / nk - 1];
        else if (nk > 6 && i % nk == 4)
            t = sub_word(t);
        w[i] = w[i - nk] ^ t;
    }
}

std::string key_hex(const uint32_t* w, int nk, std::size_t shown) {
    std::string s;
    char buf[3];
    for (int i = 0; i < nk * 4 && s.size() < shown * 2; ++i) {
        std::snprintf(buf, sizeof buf, "%02x", (w[i / 4] >> (24 - 8 * (i % 4))) & 0xff);
        s += buf;
    }
    return s;
}

struct Variant {
    int nk;        // key words: 4 or 8
    int total;     // schedule words: 44 or 60
    const char* detector;
};

constexpr Variant kAes128{4, 44, "aes-128"};
constexpr Variant kAes256{8, 60, "aes-256"};

template <AesByteOrder Order>
bool full_check(const uint8_t* p, const Variant& v, unsigned tolerance, uint32_t* w, unsigned& errors) {
    for (int i = 0; i < v.nk; ++i) w[i] = load<Order>(p + 4 * i);
    expand(w, v.nk, v.total);
    errors = 0;
    for (int i = v.nk; i < v.total; ++i) {
        errors += static_cast<unsigned>(std::popcount(w[i] ^ load<Order>(p + 4 * i)));
        if (errors > tolerance) return false;
    }
    return true;
}

template <AesByteOrder Order>
void scan_order(const uint8_t* mem, std::size_t n, uint64_t base, const AesOptions& opts,
                std::vector<Hit>& out) {
    if (n < 176) return;
    const std::size_t step = opts.every_byte ? 1 : 4;
    std::size_t i = opts.every_byte ? 0 : (4 - base % 4) % 4;  // 4-aligned addresses
    uint32_t w[60];
    unsigned errors = 0;

    // NIST SP 800-90A CTR_DRBG derivation function uses this fixed key; every process
    // with OpenSSL's default RNG has its schedule in memory. It is not a secret.
    auto is_drbg_df_key = [&](const Variant& v) {
        if (v.nk != 8) return false;
        for (int i = 0; i < 8; ++i) {
            const uint32_t b = static_cast<uint32_t>(4 * i);
            if (w[i] != (b << 24 | (b + 1) << 16 | (b + 2) << 8 | (b + 3))) return false;
        }
        return true;
    };

    auto report = [&](std::size_t at, const Variant& v) {
        Hit h;
        h.addr = base + at;
        h.length = static_cast<std::size_t>(v.total) * 4;
        h.detector = v.detector;
        h.complete = true;
        h.secret_units = static_cast<std::size_t>(v.nk) * 4;
        const std::size_t key_bytes = h.secret_units;
        h.preview = "key " + (opts.mask ? key_hex(w, v.nk, 2) + "…" : key_hex(w, v.nk, key_bytes)) + " (" +
                    std::to_string(key_bytes) + " B), " +
                    (Order == AesByteOrder::Natural ? "natural order" : "host-order words") +
                    (errors == 0 ? ", exact" : ", " + std::to_string(errors) + " bit errors");
        if (is_drbg_df_key(v)) h.preview += " [known constant: CTR-DRBG df key, not a secret]";
        out.push_back(std::move(h));
    };

    for (; i + 176 <= n; i += step) {
        const uint8_t* p = mem + i;
        const uint32_t w0 = load<Order>(p);

        // AES-128: w4 = w0 ^ SubWord(RotWord(w3)) ^ Rcon[1]
        const uint32_t d128 = w0 ^ sub_word(rot_word(load<Order>(p + 12))) ^ kRcon[0];
        const uint32_t m128 = load<Order>(p + 16);
        if ((opts.tolerance == 0 ? d128 == m128 : std::popcount(d128 ^ m128) <= static_cast<int>(opts.tolerance)) &&
            full_check<Order>(p, kAes128, opts.tolerance, w, errors)) {
            report(i, kAes128);
            continue;
        }

        // AES-256: w8 = w0 ^ SubWord(RotWord(w7)) ^ Rcon[1]
        if (i + 240 > n) continue;
        const uint32_t d256 = w0 ^ sub_word(rot_word(load<Order>(p + 28))) ^ kRcon[0];
        const uint32_t m256 = load<Order>(p + 32);
        if ((opts.tolerance == 0 ? d256 == m256 : std::popcount(d256 ^ m256) <= static_cast<int>(opts.tolerance)) &&
            full_check<Order>(p, kAes256, opts.tolerance, w, errors)) {
            report(i, kAes256);
        }
    }
}

} // namespace

std::vector<uint32_t> aes_expand_key(std::span<const uint8_t> key) {
    if (key.size() != 16 && key.size() != 32) throw std::invalid_argument("AES key must be 16 or 32 bytes");
    const int nk = static_cast<int>(key.size() / 4);
    const int total = nk == 4 ? 44 : 60;
    std::vector<uint32_t> w(static_cast<std::size_t>(total));
    for (int i = 0; i < nk; ++i) w[i] = load<AesByteOrder::Natural>(key.data() + 4 * i);
    expand(w.data(), nk, total);
    return w;
}

std::vector<uint8_t> aes_schedule_bytes(std::span<const uint8_t> key, AesByteOrder order) {
    const auto w = aes_expand_key(key);
    std::vector<uint8_t> out(w.size() * 4);
    for (std::size_t i = 0; i < w.size(); ++i) {
        const uint32_t v = order == AesByteOrder::Natural ? __builtin_bswap32(w[i]) : w[i];
        std::memcpy(out.data() + 4 * i, &v, 4);
    }
    return out;
}

void AesDetector::detect(std::span<const std::byte> block, uint64_t base, std::vector<Hit>& out) const {
    const auto* mem = reinterpret_cast<const uint8_t*>(block.data());
    scan_order<AesByteOrder::Natural>(mem, block.size(), base, opts_, out);
    scan_order<AesByteOrder::HostWords>(mem, block.size(), base, opts_, out);
}

} // namespace lingerscan
