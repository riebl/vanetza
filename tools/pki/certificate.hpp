#pragma once

#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include <vanetza/security/v3/certificate.hpp>

// asn1c quirk: complete the struct tags it forward-declares but never defines.
struct Vanetza_Security2_Certificate : Vanetza_Security2_CertificateBase
{
};

struct Vanetza_Security2_EtsiTs103097Certificate : Vanetza_Security2_EtsiTs103097Certificate_t
{
};

namespace vanetza
{
namespace pki
{

using security::v3::Certificate;
using security::v3::CertificateRole;

} // namespace pki
} // namespace vanetza
