#pragma once
#include <vanetza/common/byte_view.hpp>
#include <vanetza/security/key_type.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace security
{

/**
 * DER encoded OBJECT IDENTIFIER id-ecPublicKey of RFC 5480, the algorithm of EC keys
 */
byte_view_range ec_public_key_oid();

/**
 * DER encoded OBJECT IDENTIFIER of a key type's named curve
 * \return OID, or empty range for unsupported key types
 */
byte_view_range named_curve_oid(KeyType);

/**
 * Key type of a DER encoded named curve OBJECT IDENTIFIER
 * \return key type, or none for unsupported curves
 */
boost::optional<KeyType> named_curve_key_type(const byte_view_range& oid);

} // namespace security
} // namespace vanetza
