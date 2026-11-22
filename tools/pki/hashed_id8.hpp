#pragma once

#include "hexstring.hpp"
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(HashedId8.h)
#include <vanetza/security/hashed_id.hpp>
#include <boost/optional/optional.hpp>
#include <cstring>
#include <string>

namespace vanetza
{
namespace security
{

// ASN.1 HashedId8 equals only a HashedId8 of identical octets, never a missing one
inline bool operator==(const Vanetza_Security2_HashedId8_t& asn, const HashedId8& id)
{
    return asn.size == HashedId8::length && std::memcmp(asn.buf, id.octets.data(), HashedId8::length) == 0;
}

inline bool operator!=(const Vanetza_Security2_HashedId8_t& asn, const HashedId8& id)
{
    return !(asn == id);
}

inline bool operator==(const Vanetza_Security2_HashedId8_t& asn, const boost::optional<HashedId8>& id)
{
    return id && asn == *id;
}

inline bool operator!=(const Vanetza_Security2_HashedId8_t& asn, const boost::optional<HashedId8>& id)
{
    return !(asn == id);
}

} // namespace security

namespace pki
{

using security::HashedId8;

inline std::string hexstring(const security::HashedId8& id)
{
    return hexstring(id.octets);
}

} // namespace pki
} // namespace vanetza
