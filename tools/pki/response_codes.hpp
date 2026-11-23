#pragma once

#include "certificate.hpp"
#include <vanetza/asn1/asn1c_enum.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(AuthorizationResponseCode.h)
#include VANETZA_ASN1_SECURITY_HEADER(EnrolmentResponseCode.h)
#include <vanetza/common/clock.hpp>
#include <vanetza/pki/asn1.hpp>
#include <boost/optional/optional.hpp>
#include <string>

namespace vanetza
{
namespace pki
{

using EnrolmentResponseCode = asn1::asn1c_enum<enum Vanetza_Security2_EnrolmentResponseCode>;
using AuthorizationResponseCode = asn1::asn1c_enum<enum Vanetza_Security2_AuthorizationResponseCode>;

std::string to_string(EnrolmentResponseCode);
std::string to_string(AuthorizationResponseCode);

/**
 * Note on a rejected request signed by an EC which has expired, a possible cause of the rejection
 * \return note if the EC has expired by now
 */
boost::optional<std::string> expired_ec_note(const Certificate& ec, Clock::time_point now);

} // namespace pki
} // namespace vanetza
