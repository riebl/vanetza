#pragma once
#include <vanetza/security/signature.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Convert an ASN.1 signature of an ECDSA curve supported by IEEE 1609.2
 * \param signature ASN.1 signature
 * \return signature, none for other signature types
 */
boost::optional<Signature> from_asn1(const asn1::Signature& signature);

} // namespace v3
} // namespace security
} // namespace vanetza
