#pragma once

#include <vanetza/asn1/asn1c_enum.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(AuthorizationResponseCode.h)
#include VANETZA_ASN1_SECURITY_HEADER(EnrolmentResponseCode.h)
#include <string>

namespace vanetza
{
namespace pki
{

using EnrolmentResponseCode = asn1::asn1c_enum<enum Vanetza_Security2_EnrolmentResponseCode>;
using AuthorizationResponseCode = asn1::asn1c_enum<enum Vanetza_Security2_AuthorizationResponseCode>;

std::string to_string(EnrolmentResponseCode);
std::string to_string(AuthorizationResponseCode);

} // namespace pki
} // namespace vanetza
