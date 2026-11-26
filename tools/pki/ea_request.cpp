#include "ea_request.hpp"
#include "certificate.hpp"
#include "encrypted_request.hpp"
#include "exception.hpp"
#include "hashed_id8.hpp"
#include "psid_ssp.hpp"
#include "security_module.hpp"
#include "sha.hpp"
#include "time.hpp"
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(InnerEcRequest.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <stdexcept>
#include <utility>

namespace vanetza
{
namespace pki
{

namespace
{

class InnerEcRequest : public asn1::asn1c_oer_wrapper<Vanetza_Security2_InnerEcRequest_t>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<Vanetza_Security2_InnerEcRequest_t>;

    InnerEcRequest() : wrapper(asn_DEF_Vanetza_Security2_InnerEcRequest)
    {
        m_struct->certificateFormat = Vanetza_Security2_CertificateFormat_ts103097v131;
    }

    void set_its_id(const std::string& id)
    {
        if (OCTET_STRING_fromBuf(&m_struct->itsId, id.data(), id.size()) != 0) {
            throw std::runtime_error("setting ITS ID failed");
        }
    }

    void set_verification_key(const PublicKey& pubkey)
    {
        if (!security::v3::assign(m_struct->publicKeys.verificationKey, pubkey)) {
            throw std::invalid_argument("unsupported or malformed verification key");
        }
    }

    void add_permission(const PsidSsp& perm)
    {
        if (m_struct->requestedSubjectAttributes.appPermissions == nullptr) {
            m_struct->requestedSubjectAttributes.appPermissions =
                asn1::allocate<Vanetza_Security2_SequenceOfPsidSsp_t>();
        }

        auto psid_ssp = asn1::allocate<Vanetza_Security2_PsidSsp_t>();
        psid_ssp->psid = perm.psid;
        if (!perm.ssp.empty()) {
            psid_ssp->ssp = asn1::allocate<Vanetza_Security2_ServiceSpecificPermissions_t>();
            psid_ssp->ssp->present = Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp;
            asn1::assign(psid_ssp->ssp->choice.bitmapSsp, perm.ssp);
        }

        auto* perms = m_struct->requestedSubjectAttributes.appPermissions;
        if (asn_sequence_add(perms, psid_ssp) != 0) {
            throw std::runtime_error("adding app permission to InnerEcRequest failed");
        }
    }
};

} // namespace

ByteBuffer build_signed_enrolment_request(
    SecurityModule& security, CryptoProvider& crypto, const EnrolmentRequestParameters& params)
{
    if (params.its_id.empty()) {
        throw std::invalid_argument("EnrolmentRequest: its_id must not be empty");
    }

    // 1. InnerEcRequest
    InnerEcRequest inner;
    inner.set_its_id(params.its_id);
    inner.set_verification_key(params.verification_key);
    inner.add_permission(PsidSsp { aid::SCR, { 0x01, 0xC0 } });
    if (!inner.validate()) {
        throw std::runtime_error("EnrolmentRequest: constructed InnerEcRequest is invalid");
    }

    // 2. InnerEcRequestSignedForPop wrapped in EtsiTs102941Data
    MgmtData pop_data;
    pop_data->version = Vanetza_Security2_Version_v1;
    pop_data->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_enrolmentRequest;
    // Inner PoP is always signer = self (TS 102 941 §6.2.3.2.1)
    security::v3::SignedData pop = value_or_throw(create_signed(security, crypto, params.pop_signer_key, nullptr,
        create_byte_view(inner.encode()), current_time()), "signing proof of possession failed");
    // both are EtsiTs103097Data, thus the request takes over the signed content
    std::swap(pop_data->content.choice.enrolmentRequest, *pop);

    // 3. Outer EtsiTs103097Data-Signed: signer = self for initial enrolment or
    //    signer = digest(outer_signer_certificate) for a re-keying renewal.
    const security::v3::SignedData outer = value_or_throw(create_signed(security, crypto, params.outer_signer_key,
        params.outer_signer_certificate, create_byte_view(pop_data.encode()), current_time()),
        "signing request failed");
    return outer.encode();
}

EncryptedRequest build_enrolment_request(SecurityModule& security, CryptoProvider& crypto,
    const EnrolmentRequestParameters& params, const Certificate& ea_certificate)
{
    PublicKey ea_enckey = value_or_throw<DecodingFailure>(ea_certificate.get_public_encryption_key(),
        "EnrolmentRequest: EA certificate has no encryption key");

    ByteBuffer signed_request = build_signed_enrolment_request(security, crypto, params);

    boost::optional<Sha256Hash> ea_cert_sha256 = security::v3::calculate_recipient_hash(crypto, ea_certificate);
    boost::optional<HashedId8> ea_hid8 = ea_certificate.calculate_digest(crypto);
    if (!ea_cert_sha256 || !ea_hid8) {
        throw DecodingFailure("EnrolmentRequest: EA certificate has no canonical encoding");
    }
    security::Aes128Key key = value_or_throw(security.generate_aes_key(), "AES key generation failed");
    EncryptedSymmetricKey encrypted_key = value_or_throw(security.encrypt_key(ea_enckey, key, *ea_cert_sha256),
        "key encryption failed");
    EncryptedRequest request { security::v3::EncryptedData {}, key };
    throw_if_error(request.message.encrypt(crypto, request.key, signed_request), "encryption failed");
    throw_if_error(request.message.add_certificate_recipient(*ea_hid8, encrypted_key), "adding EA recipient failed");

    return request;
}

} // namespace pki
} // namespace vanetza
