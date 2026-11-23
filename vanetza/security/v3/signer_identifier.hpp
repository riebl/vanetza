#pragma once
#include <vanetza/security/v3/asn1_types.hpp>
#include <boost/optional/optional.hpp>
#include <boost/variant/variant.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

// signer identifying itself by the signed data's own key, IEEE 1609.2 SignerIdentifier "self"
struct SelfSigned
{
};

// signer of signed data, its pointer alternatives are never nullptr
using SignerIdentifier = boost::variant<SelfSigned, const asn1::HashedId8*, const asn1::Certificate*>;

/**
 * Get signer identifier of signed data
 * \param data signed data
 * \return identifier, none if non-conforming, e.g. not exactly one certificate (TS 103 097 clause 5.2)
 */
boost::optional<SignerIdentifier> signer_identifier(const asn1::SignedData& data);

} // namespace v3
} // namespace security
} // namespace vanetza
