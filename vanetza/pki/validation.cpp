#include <vanetza/pki/validation.hpp>
#include <algorithm>

namespace vanetza
{
namespace pki
{

bool check_request_hash(const security::Sha256Hash& request_digest, const ByteBuffer& response_hash)
{
    constexpr std::size_t request_hash_length = 16;
    return response_hash.size() == request_hash_length &&
           std::equal(response_hash.begin(), response_hash.end(), request_digest.octets.begin());
}

} // namespace pki
} // namespace vanetza
