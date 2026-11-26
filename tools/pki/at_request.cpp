#include "at_request.hpp"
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
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(SharedAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(ValidityPeriod.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/hmac.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <memory>
#include <stdexcept>
#include <utility>

namespace vanetza
{
namespace pki
{

namespace
{

void add_app_permissions(Vanetza_Security2_CertificateSubjectAttributes_t& csa, const std::list<PsidSsp>& permissions)
{
    csa.appPermissions = asn1::allocate<Vanetza_Security2_SequenceOfPsidSsp_t>();
    for (const auto& perm : permissions) {
        auto* psid_ssp = asn1::allocate<Vanetza_Security2_PsidSsp_t>();
        psid_ssp->psid = perm.psid;
        if (!perm.ssp.empty()) {
            psid_ssp->ssp = asn1::allocate<Vanetza_Security2_ServiceSpecificPermissions_t>();
            psid_ssp->ssp->present = Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp;
            asn1::assign(psid_ssp->ssp->choice.bitmapSsp, perm.ssp);
        }
        if (asn_sequence_add(csa.appPermissions, psid_ssp) != 0) {
            throw std::runtime_error("adding app permission to InnerAtRequest failed");
        }
    }
}

// Encrypt `plaintext` to `recipient_certificate` using a fresh AES key
// and populate `dest` (an EtsiTs103097Data-Encrypted value member of a parent
// struct) in place. Precondition: `dest` is zero-initialised.
void encrypt_into(DataEncrypted_t& dest, SecurityModule& security,
    CryptoProvider& crypto, const ByteBuffer& plaintext, const Certificate& recipient_certificate)
{
    PublicKey enc_key = value_or_throw<DecodingFailure>(recipient_certificate.get_public_encryption_key(),
        "recipient certificate has no encryption key");
    boost::optional<Sha256Hash> recipient_hash = security::v3::calculate_recipient_hash(crypto, recipient_certificate);
    boost::optional<HashedId8> recipient_digest = recipient_certificate.calculate_digest(crypto);
    if (!recipient_hash || !recipient_digest) {
        throw DecodingFailure("recipient certificate has no canonical encoding");
    }
    security::Aes128Key key = value_or_throw(security.generate_aes_key(), "AES key generation failed");
    EncryptedSymmetricKey encrypted_key = value_or_throw(security.encrypt_key(enc_key, key, *recipient_hash),
        "key encryption failed");

    security::v3::EncryptedData encrypted;
    throw_if_error(encrypted.encrypt(crypto, key, plaintext), "encryption failed");
    throw_if_error(encrypted.add_certificate_recipient(*recipient_digest, encrypted_key), "adding recipient failed");
    // both are EtsiTs103097Data, thus dest takes over the encrypted content
    std::swap(dest, *encrypted);
}

void validate(const AuthorizationRequestParameters& p)
{
    if (!p.ec) {
        throw std::invalid_argument("AuthorizationRequest: ec is required");
    }
    if (!p.ea_certificate) {
        throw std::invalid_argument("AuthorizationRequest: ea_certificate is required");
    }
    if (!p.aa_certificate) {
        throw std::invalid_argument("AuthorizationRequest: aa_certificate is required");
    }
    if (p.permissions.empty()) {
        throw std::invalid_argument("AuthorizationRequest: at least one permission must be requested");
    }
}

} // namespace

ByteBuffer build_signed_authorization_request(
    SecurityModule& security, CryptoProvider& crypto, const AuthorizationRequestParameters& params)
{
    validate(params);

    // Outer EtsiTs102941Data{authorizationRequest = InnerAtRequest}.
    // We populate the InnerAtRequest fields in place inside the wrapper.
    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    mgmt->version = Vanetza_Security2_Version_v1;
    mgmt->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationRequest;
    Vanetza_Security2_InnerAtRequest_t& iar = mgmt->content.choice.authorizationRequest;

    // 1. Public keys carried in the request
    // verificationKey is required and will be the new AT's verification key
    if (!security::v3::assign(iar.publicKeys.verificationKey, params.verification_key)) {
        throw std::invalid_argument("unsupported or malformed verification key");
    }
    // encryptionKey is optional for future encrypted communication
    if (params.at_encryption_key) {
        iar.publicKeys.encryptionKey = asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
        if (!security::v3::assign(*iar.publicKeys.encryptionKey, *params.at_encryption_key)) {
            throw std::invalid_argument("unsupported or malformed encryption key");
        }
    }

    // 2. Random 32-byte hmacKey
    security::HmacKey hmac_key = value_or_throw(security.generate_hmac_key(), "HMAC key generation failed");
    auto hmac_key_view = create_byte_view(hmac_key.octets);
    asn1::assign(iar.hmacKey, hmac_key_view);

    // 3. SharedAtRequest
    Vanetza_Security2_SharedAtRequest_t& sar = iar.sharedAtRequest;
    HashedId8 ea_hid8 = value_or_throw<DecodingFailure>(params.ea_certificate->calculate_digest(crypto),
        "AuthorizationRequest: EA certificate has no canonical encoding");
    OCTET_STRING_fromBuf(&sar.eaId, reinterpret_cast<const char*>(ea_hid8.octets.data()), ea_hid8.octets.size());
    sar.certificateFormat = Vanetza_Security2_CertificateFormat_ts103097v131;
    add_app_permissions(sar.requestedSubjectAttributes, params.permissions);
    if (params.validity_period) {
        sar.requestedSubjectAttributes.validityPeriod = asn1::allocate<Vanetza_Security2_ValidityPeriod_t>();
        auto* vp = sar.requestedSubjectAttributes.validityPeriod;
        vp->start = security::v3::convert_time32(params.validity_period->start);
        vp->duration.present = Vanetza_Security2_Duration_PR_hours;
        vp->duration.choice.hours = params.validity_period->duration.count();
    }

    // 4. keyTag = first 16 bytes of HMAC-SHA256(hmacKey, verifyKey [|| encKey])
    ByteBuffer hmac_input =
        asn1::encode_oer(asn_DEF_Vanetza_Security2_PublicVerificationKey, &iar.publicKeys.verificationKey);
    if (iar.publicKeys.encryptionKey) {
        ByteBuffer enc_oer =
            asn1::encode_oer(asn_DEF_Vanetza_Security2_PublicEncryptionKey, iar.publicKeys.encryptionKey);
        hmac_input.insert(hmac_input.end(), enc_oer.begin(), enc_oer.end());
    }
    security::Sha256Hmac hmac =
        value_or_throw(crypto.calculate_hmac_sha256(hmac_key_view, create_byte_view(hmac_input)),
            "HMAC calculation failed");
    const security::KeyTag key_tag(hmac);
    asn1::assign(sar.keyTag, create_byte_view(key_tag.octets));

    // 5. EC proof: external-payload signed data over SharedAtRequest, signed by EC.
    ByteBuffer sar_encoded = asn1::encode_oer(asn_DEF_Vanetza_Security2_SharedAtRequest, &sar);
    const security::v3::SignedData ec_signed = value_or_throw(create_external_signed(security, crypto, params.ec_key,
        params.ec, create_byte_view(sar_encoded), current_time()), "signing EC proof failed");
    ByteBuffer ec_signed_encoded = ec_signed.encode();

    // 6. Encrypt the EC proof to the EA → encryptedEcSignature
    iar.ecSignature.present = Vanetza_Security2_EcSignature_PR_encryptedEcSignature;
    encrypt_into(
        iar.ecSignature.choice.encryptedEcSignature, security, crypto, ec_signed_encoded, *params.ea_certificate);

    if (!mgmt.validate()) {
        throw std::runtime_error("AuthorizationRequest: constructed InnerAtRequest is invalid");
    }
    ByteBuffer mgmt_encoded = mgmt.encode();

    if (!params.include_pop) {
        return mgmt_encoded;
    }

    // 7. POP wrap: EtsiTs103097Data-Signed (signer = self) signed with the new AT verification key
    const security::v3::SignedData pop_signed = value_or_throw(
        create_signed(security, crypto, params.pop_signer_key, nullptr, create_byte_view(mgmt_encoded), current_time()),
        "signing proof of possession failed");
    return pop_signed.encode();
}

EncryptedRequest build_authorization_request(
    SecurityModule& security, CryptoProvider& crypto, const AuthorizationRequestParameters& params)
{
    validate(params);

    ByteBuffer plaintext = build_signed_authorization_request(security, crypto, params);

    PublicKey aa_enc_key = value_or_throw<DecodingFailure>(params.aa_certificate->get_public_encryption_key(),
        "AuthorizationRequest: AA certificate has no encryption key");
    boost::optional<Sha256Hash> aa_hash = security::v3::calculate_recipient_hash(crypto, *params.aa_certificate);
    boost::optional<HashedId8> aa_hid8 = params.aa_certificate->calculate_digest(crypto);
    if (!aa_hash || !aa_hid8) {
        throw DecodingFailure("AuthorizationRequest: AA certificate has no canonical encoding");
    }
    security::Aes128Key key = value_or_throw(security.generate_aes_key(), "AES key generation failed");
    EncryptedSymmetricKey encrypted_key = value_or_throw(security.encrypt_key(aa_enc_key, key, *aa_hash),
        "key encryption failed");

    EncryptedRequest request { security::v3::EncryptedData {}, key };
    throw_if_error(request.message.encrypt(crypto, request.key, plaintext), "encryption failed");
    throw_if_error(request.message.add_certificate_recipient(*aa_hid8, encrypted_key), "adding AA recipient failed");
    return request;
}

} // namespace pki
} // namespace vanetza
