#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerEcRequest.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/asn1_types.hpp>
#include <vanetza/pki/enrolment_request.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/psid_ssp.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/psid_ssp.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <utility>

namespace vanetza
{
namespace pki
{

namespace
{

class InnerEcRequest : public asn1::asn1c_oer_wrapper<asn1::InnerEcRequest>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<asn1::InnerEcRequest>;

    InnerEcRequest() : wrapper(asn1::asn1_type_traits<asn1::InnerEcRequest>::descriptor())
    {
        m_struct->certificateFormat = Vanetza_Security2_CertificateFormat_ts103097v131;
    }

    void set_its_id(const std::string& id)
    {
        asn1::assign(m_struct->itsId, create_byte_view(id));
    }

    // false for an unsupported or malformed key
    bool set_verification_key(const security::PublicKey& pubkey)
    {
        return security::v3::assign(m_struct->publicKeys.verificationKey, pubkey);
    }

    void add_permission(const security::PsidSsp& perm)
    {
        if (m_struct->requestedSubjectAttributes.appPermissions == nullptr) {
            m_struct->requestedSubjectAttributes.appPermissions =
                asn1::allocate<asn1::SequenceOfPsidSsp>();
        }
        security::v3::append(*m_struct->requestedSubjectAttributes.appPermissions, perm);
    }
};

} // namespace

expected<ByteBuffer> build_signed_enrolment_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const EnrolmentRequestParameters& params)
{
    if (params.its_id.empty()) {
        return make_error_code(Error::InvalidRequest);
    }

    // 1. InnerEcRequest
    InnerEcRequest inner;
    inner.set_its_id(params.its_id);
    if (!inner.set_verification_key(params.verification_key)) {
        return make_error_code(Error::InvalidRequest);
    }
    inner.add_permission(security::PsidSsp { aid::SCR, { 0x01, 0xC0 } });
    asn1::asn1c_error error;
    const ByteBuffer inner_encoded = inner.encode(error);
    if (error || !inner.validate()) {
        return make_error_code(Error::InvalidRequest);
    }

    // 2. InnerEcRequestSignedForPop wrapped in EtsiTs102941Data, its proof of possession is self-signed
    MgmtData pop_data;
    pop_data->version = Vanetza_Security2_Version_v1;
    pop_data->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_enrolmentRequest;
    expected<security::v3::SignedData> pop = create_signed(
        security, crypto, params.pop_signer_key, nullptr, create_byte_view(inner_encoded), params.generation_time);
    if (!pop) {
        return pop.error();
    }
    // both are EtsiTs103097Data, thus the request takes over the signed content
    std::swap(pop_data->content.choice.enrolmentRequest, **pop);
    const ByteBuffer pop_encoded = pop_data.encode(error);
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }

    // 3. outer signed data: self-signed for an initial enrolment or by the current EC for a re-enrolment
    const expected<security::v3::SignedData> outer = create_signed(security, crypto, params.outer_signer_key,
        params.outer_signer_certificate, create_byte_view(pop_encoded), params.generation_time);
    if (!outer) {
        return outer.error();
    }
    ByteBuffer encoded = outer->encode(error);
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }
    return encoded;
}

expected<EncryptedRequest> build_enrolment_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const EnrolmentRequestParameters& params,
    const security::v3::CertificateView& ea_certificate)
{
    const expected<ByteBuffer> signed_request = build_signed_enrolment_request(security, crypto, params);
    if (!signed_request) {
        return signed_request.error();
    }
    const expected<security::Aes128Key> key = security.generate_aes_key();
    if (!key) {
        return key.error();
    }
    expected<security::v3::EncryptedData> message =
        security::v3::encrypt_for_recipient(security, crypto, *key, ea_certificate, create_byte_view(*signed_request));
    if (!message) {
        return message.error();
    }
    return EncryptedRequest { std::move(*message), *key };
}

} // namespace pki
} // namespace vanetza
