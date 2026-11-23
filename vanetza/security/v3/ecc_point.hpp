#pragma once
#include <vanetza/security/ecc_point.hpp>
#include <vanetza/security/v3/asn1_types.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Convert an EccPoint to its ASN.1 EccP256CurvePoint representation
 * \param point ECC point to convert
 * \return ASN.1 EccP256CurvePoint
 */
asn1::EccP256CurvePoint to_asn1(const EccPoint& point);

} // namespace v3
} // namespace security
} // namespace vanetza
