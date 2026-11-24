#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include <vanetza/security/v3/secured_data.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

SecuredData::SecuredData() :
    asn1::asn1c_oer_wrapper<asn1::EtsiTs103097Data>(asn_DEF_Vanetza_Security2_EtsiTs103097Data)
{
}

std::uint8_t SecuredData::protocol_version() const
{
    return m_struct->protocolVersion;
}

bool SecuredData::is_signed() const
{
    return m_struct->content && m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
}

bool SecuredData::is_encrypted() const
{
    return m_struct->content && m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData;
}

} // namespace v3
} // namespace security
} // namespace vanetza
