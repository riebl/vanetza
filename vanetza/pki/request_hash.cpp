#include <vanetza/pki/request_hash.hpp>
#include <algorithm>

namespace vanetza
{
namespace pki
{

bool operator==(const RequestHash& lhs, const RequestHash& rhs)
{
    return lhs.octets == rhs.octets;
}

bool operator!=(const RequestHash& lhs, const RequestHash& rhs)
{
    return !(lhs == rhs);
}

RequestHash create_request_hash(const security::Sha256Hash& request_digest)
{
    static_assert(RequestHash::length <= security::Sha256Hash::length, "request hash truncates the SHA-256 hash");
    RequestHash hash;
    std::copy_n(request_digest.octets.begin(), hash.octets.size(), hash.octets.begin());
    return hash;
}

} // namespace pki
} // namespace vanetza
