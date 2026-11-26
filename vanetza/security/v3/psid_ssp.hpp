#pragma once
#include <vanetza/security/psid_ssp.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <list>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Append a permission to an ASN.1 sequence, a non-empty SSP becomes a bitmap SSP
 * \param sequence ASN.1 sequence of permissions
 * \param permission appended permission
 */
void append(asn1::SequenceOfPsidSsp& sequence, const PsidSsp& permission);

/**
 * Assign permissions to an ASN.1 sequence, replacing its entries, like append() for each permission in order
 * \param sequence ASN.1 sequence of permissions
 * \param permissions permissions in order
 */
void assign(asn1::SequenceOfPsidSsp& sequence, const std::list<PsidSsp>& permissions);

} // namespace v3
} // namespace security
} // namespace vanetza
