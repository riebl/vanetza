#include <vanetza/pki/asn1.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include <vanetza/pki/error.hpp>

namespace vanetza
{
namespace pki
{

bool MgmtData::decode(const Vanetza_Security2_Opaque_t& opaque)
{
    return wrapper::decode(opaque.buf, opaque.size);
}

expected<MgmtData> MgmtData::decode_expecting(const void* buffer, std::size_t size,
    Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected)
{
    MgmtData mgmt;
    if (!mgmt.decode(buffer, size)) {
        return make_error_code(Error::DecodingFailure);
    } else if (mgmt->content.present != expected) {
        return make_error_code(Error::UnexpectedContent);
    }
    return mgmt;
}

expected<MgmtData> MgmtData::decode_expecting(const Vanetza_Security2_Opaque_t& opaque,
    Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected)
{
    return decode_expecting(opaque.buf, opaque.size, expected);
}

expected<TlmCtlData> TlmCtlData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListTlm);
    if (!mgmt) {
        return mgmt.error();
    }
    return TlmCtlData { std::move(*mgmt) };
}

expected<TlmCtlData> TlmCtlData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<RcaCtlData> RcaCtlData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListRca);
    if (!mgmt) {
        return mgmt.error();
    }
    return RcaCtlData { std::move(*mgmt) };
}

expected<RcaCtlData> RcaCtlData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<EnrolmentResponseData> EnrolmentResponseData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_enrolmentResponse);
    if (!mgmt) {
        return mgmt.error();
    }
    return EnrolmentResponseData { std::move(*mgmt) };
}

expected<EnrolmentResponseData> EnrolmentResponseData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<AuthorizationResponseData> AuthorizationResponseData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationResponse);
    if (!mgmt) {
        return mgmt.error();
    }
    return AuthorizationResponseData { std::move(*mgmt) };
}

expected<AuthorizationResponseData> AuthorizationResponseData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

} // namespace pki
} // namespace vanetza
