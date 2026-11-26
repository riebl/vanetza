#pragma once

#include <vanetza/security/sha.hpp>
#include <array>
#include <cstddef>
#include <cstdint>

namespace vanetza
{
namespace pki
{

// requestHash of TS 102 941 responses (SIZE(16)), echoing the request
struct RequestHash
{
    static constexpr std::size_t length = 16;
    std::array<std::uint8_t, length> octets;
};

bool operator==(const RequestHash& lhs, const RequestHash& rhs);
bool operator!=(const RequestHash& lhs, const RequestHash& rhs);

// leftmost octets of a request's SHA-256 hash
RequestHash create_request_hash(const security::Sha256Hash& request_digest);

} // namespace pki
} // namespace vanetza
