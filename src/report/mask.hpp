#pragma once

#include <cstddef>
#include <span>
#include <string>

namespace lingerscan {

// Secrets are never printed in full: first 3 printable chars + "***" + "(length)".
// E.g. "Tr4ce-Me-7391-Lingerscan" -> "Tr4***(24)".
// Non-printable bytes in the prefix are replaced with '.'.
std::string mask(std::span<const std::byte> secret, std::size_t visible = 3);
std::string mask(std::string_view secret, std::size_t visible = 3);

} // namespace lingerscan
