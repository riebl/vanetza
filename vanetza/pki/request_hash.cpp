#include <vanetza/pki/request_hash.hpp>
#include <algorithm>

namespace vanetza
{
namespace pki
{

bool check_request_hash(const security::Sha256Hash& request_digest, const ByteBuffer& response_hash)
{
    // TS 102 941: requestHash is an OCTET STRING (SIZE(16))
    constexpr std::size_t request_hash_length = 16;
    static_assert(request_hash_length <= security::Sha256Hash::length, "request hash truncates the SHA-256 hash");
    return response_hash.size() == request_hash_length &&
           std::equal(response_hash.begin(), response_hash.end(), request_digest.octets.begin());
}

} // namespace pki
} // namespace vanetza
