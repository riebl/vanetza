#include <vanetza/security/v3/hashed_id.hpp>
#include <algorithm>
#include <cassert>
#include <cstring>

namespace vanetza
{
namespace security
{

namespace
{

template<typename HashedId>
HashedId create_hashed_id(const OCTET_STRING_t& in)
{
    assert(in.size == HashedId::length);
    HashedId out {};
    if (in.buf) {
        std::memcpy(out.octets.data(), in.buf, std::min(out.octets.size(), in.size));
    }
    return out;
}

} // namespace

HashedId8 create_hashed_id8(const Vanetza_Security2_HashedId8_t& in)
{
    return create_hashed_id<HashedId8>(in);
}

HashedId3 create_hashed_id3(const Vanetza_Security2_HashedId3_t& in)
{
    return create_hashed_id<HashedId3>(in);
}

} // namespace security
} // namespace vanetza
