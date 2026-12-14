#include "report/mask.hpp"

#include <algorithm>

namespace lingerscan {

std::string mask(std::span<const std::byte> secret, std::size_t visible) {
    std::string out;
    const std::size_t shown = std::min(visible, secret.size());
    for (std::size_t i = 0; i < shown; ++i) {
        const auto c = static_cast<unsigned char>(secret[i]);
        out += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '.';
    }
    out += "***(";
    out += std::to_string(secret.size());
    out += ')';
    return out;
}

std::string mask(std::string_view secret, std::size_t visible) {
    return mask(std::as_bytes(std::span(secret.data(), secret.size())), visible);
}

} // namespace lingerscan
