#pragma once

#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include <vanetza/security/v3/certificate.hpp>

namespace vanetza
{
namespace pki
{

using security::v3::Certificate;
using security::CertificateRole;

} // namespace pki
} // namespace vanetza
