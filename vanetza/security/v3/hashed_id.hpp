#pragma once
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(HashedId3.h)
#include VANETZA_ASN1_SECURITY_HEADER(HashedId8.h)
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <boost/optional/optional.hpp>
#include <cstring>

namespace vanetza
{
namespace security
{

// HashedId of an ASN.1 HashedId, its size is asserted
HashedId8 create_hashed_id8(const v3::asn1::HashedId8&);
HashedId3 create_hashed_id3(const v3::asn1::HashedId3&);

// ASN.1 HashedId8 equals only a HashedId8 of identical octets, never a missing one
inline bool operator==(const v3::asn1::HashedId8& asn, const HashedId8& id)
{
    return asn.size == HashedId8::length && std::memcmp(asn.buf, id.octets.data(), HashedId8::length) == 0;
}

inline bool operator!=(const v3::asn1::HashedId8& asn, const HashedId8& id)
{
    return !(asn == id);
}

inline bool operator==(const v3::asn1::HashedId8& asn, const boost::optional<HashedId8>& id)
{
    return id && asn == *id;
}

inline bool operator!=(const v3::asn1::HashedId8& asn, const boost::optional<HashedId8>& id)
{
    return !(asn == id);
}

} // namespace security
} // namespace vanetza
