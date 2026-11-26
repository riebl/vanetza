#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtResponse.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerEcResponse.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/authority_response.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <algorithm>

namespace vanetza
{
namespace pki
{

namespace
{

// response signed by the authority with SCR as PSID carrying a payload
expected<security::v3::SignedData> verify_response(
    security::CryptoProvider& crypto, const byte_view_range& decrypted, const security::v3::CertificateView& authority)
{
    const expected<security::v3::SignedData> response = security::v3::SignedData::decode(decrypted);
    if (!response) {
        return make_error_code(Error::DecodingFailure);
    }
    const security::v3::asn1::SignedData& signed_data = *security::v3::get_signed_data(**response);

    // the authority signs its responses with signer = digest of its certificate
    if (signed_data.signer.present != Vanetza_Security2_SignerIdentifier_PR_digest ||
            !(signed_data.signer.choice.digest == authority.calculate_digest(crypto))) {
        return make_error_code(Error::UnexpectedSigner);
    } else if (signed_data.tbsData->headerInfo.psid != aid::SCR) {
        return make_error_code(Error::UnexpectedContent);
    }

    const expected<bool> verified = security::v3::verify_signature(crypto, signed_data, authority);
    if (!verified.has_value()) {
        return verified.error();
    } else if (!*verified) {
        return make_error_code(Error::InvalidSignature);
    }

    if (!security::v3::get_signed_payload(signed_data)) {
        return make_error_code(Error::MissingPayload);
    }
    return response;
}

// response of InnerEcResponse or InnerAtResponse, whose ok code requires a certificate
template<typename Response, typename Inner>
expected<Response> make_response(const Inner& inner, long ok_code)
{
    Response response;
    response.code = decltype(response.code) { inner.responseCode };
    // OER enforces requestHash's SIZE(16), checked anyway before copying
    if (inner.requestHash.size != static_cast<int>(response.request_hash.octets.size())) {
        return make_error_code(Error::DecodingFailure);
    }
    std::copy_n(inner.requestHash.buf, response.request_hash.octets.size(), response.request_hash.octets.begin());
    if (inner.certificate) {
        response.certificate = security::v3::Certificate(*inner.certificate);
    } else if (inner.responseCode == ok_code) {
        return make_error_code(Error::MissingCertificate);
    }
    return response;
}

} // namespace

expected<EnrolmentResponse> parse_enrolment_response(
    security::CryptoProvider& crypto, const byte_view_range& decrypted, const security::v3::CertificateView& authority)
{
    const expected<security::v3::SignedData> response = verify_response(crypto, decrypted, authority);
    if (!response) {
        return response.error();
    }
    const security::v3::asn1::Opaque& payload = *security::v3::get_signed_payload(**response);
    const expected<EnrolmentResponseData> data = EnrolmentResponseData::from_opaque(payload);
    if (!data) {
        return data.error();
    } else if ((*data)->version != Vanetza_Security2_Version_v1) {
        return make_error_code(Error::UnsupportedVersion);
    }
    return make_response<EnrolmentResponse>(
        (*data)->content.choice.enrolmentResponse, Vanetza_Security2_EnrolmentResponseCode_ok);
}

expected<AuthorizationResponse> parse_authorization_response(
    security::CryptoProvider& crypto, const byte_view_range& decrypted, const security::v3::CertificateView& authority)
{
    const expected<security::v3::SignedData> response = verify_response(crypto, decrypted, authority);
    if (!response) {
        return response.error();
    }
    const security::v3::asn1::Opaque& payload = *security::v3::get_signed_payload(**response);
    const expected<AuthorizationResponseData> data = AuthorizationResponseData::from_opaque(payload);
    if (!data) {
        return data.error();
    } else if ((*data)->version != Vanetza_Security2_Version_v1) {
        return make_error_code(Error::UnsupportedVersion);
    }
    return make_response<AuthorizationResponse>(
        (*data)->content.choice.authorizationResponse, Vanetza_Security2_AuthorizationResponseCode_ok);
}

} // namespace pki
} // namespace vanetza
