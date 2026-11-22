#include "at_request.hpp"
#include "asn1.hpp"
#include "certificate.hpp"
#include "encrypted_data.hpp"
#include "exception.hpp"
#include "hashed_id8.hpp"
#include "psid_ssp.hpp"
#include "security_module.hpp"
#include "sha.hpp"
#include "signed_builder.hpp"
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(SharedAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(ValidityPeriod.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/hmac.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <memory>
#include <stdexcept>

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
            copy(perm.ssp, psid_ssp->ssp->choice.bitmapSsp);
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
    boost::optional<PublicKey> enc_key = recipient_certificate.get_public_encryption_key();
    if (!enc_key) {
        throw DecodingFailure("recipient certificate has no encryption key");
    }
    boost::optional<Sha256Hash> recipient_hash = calculate_recipient_hash(crypto, recipient_certificate);
    boost::optional<HashedId8> recipient_digest = recipient_certificate.calculate_digest(crypto);
    if (!recipient_hash || !recipient_digest) {
        throw DecodingFailure("recipient certificate has no canonical encoding");
    }
    expected<security::Aes128Key> key = security.generate_aes_key();
    if (!key) {
        throw std::runtime_error("AES key generation failed: " + key.error().message());
    }
    expected<EncryptedSymmetricKey> encrypted_key = security.encrypt_key(*enc_key, *key, *recipient_hash);
    if (!encrypted_key) {
        throw std::runtime_error("key encryption failed: " + encrypted_key.error().message());
    }

    EncryptedData::init(dest);
    EncryptedData::set_aes_ccm_ciphertext(dest, crypto, *key, plaintext);
    EncryptedData::append_recipient_info(dest, *encrypted_key, *recipient_digest);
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
    if (!set_verification_key(iar.publicKeys.verificationKey, params.verification_key)) {
        throw std::invalid_argument("unsupported or malformed verification key");
    }
    // encryptionKey is optional for future encrypted communication
    if (params.at_encryption_key) {
        iar.publicKeys.encryptionKey = asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
        if (!set_encryption_key(*iar.publicKeys.encryptionKey, *params.at_encryption_key)) {
            throw std::invalid_argument("unsupported or malformed encryption key");
        }
    }

    // 2. Random 32-byte hmacKey
    expected<security::HmacKey> hmac_key = security.generate_hmac_key();
    if (!hmac_key) {
        throw std::runtime_error("HMAC key generation failed: " + hmac_key.error().message());
    }
    auto hmac_key_view = create_byte_view(hmac_key->octets);
    asn1::assign(iar.hmacKey, hmac_key_view);

    // 3. SharedAtRequest
    Vanetza_Security2_SharedAtRequest_t& sar = iar.sharedAtRequest;
    boost::optional<HashedId8> ea_hid8 = params.ea_certificate->calculate_digest(crypto);
    if (!ea_hid8) {
        throw DecodingFailure("AuthorizationRequest: EA certificate has no canonical encoding");
    }
    OCTET_STRING_fromBuf(&sar.eaId, reinterpret_cast<const char*>(ea_hid8->octets.data()), ea_hid8->octets.size());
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
    expected<security::Sha256Hmac> hmac = crypto.calculate_hmac_sha256(hmac_key_view, create_byte_view(hmac_input));
    if (!hmac) {
        throw std::runtime_error("HMAC calculation failed: " + hmac.error().message());
    }
    const security::KeyTag key_tag(*hmac);
    asn1::assign(sar.keyTag, create_byte_view(key_tag.octets));

    // 5. EC proof: external-payload signed data over SharedAtRequest, signed by EC.
    ByteBuffer sar_encoded = asn1::encode_oer(asn_DEF_Vanetza_Security2_SharedAtRequest, &sar);
    SignedData ec_signed =
        create_external_signed(sar_encoded, security, crypto, params.ec_key, params.hash_algo, params.ec);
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
    SignedData pop_signed =
        create_signed(mgmt_encoded, security, crypto, params.pop_signer_key, params.hash_algo, nullptr);
    return pop_signed.encode();
}

EncryptedRequest build_authorization_request(
    SecurityModule& security, CryptoProvider& crypto, const AuthorizationRequestParameters& params)
{
    validate(params);

    ByteBuffer plaintext = build_signed_authorization_request(security, crypto, params);

    boost::optional<PublicKey> aa_enc_key = params.aa_certificate->get_public_encryption_key();
    if (!aa_enc_key) {
        throw DecodingFailure("AuthorizationRequest: AA certificate has no encryption key");
    }
    boost::optional<Sha256Hash> aa_hash = calculate_recipient_hash(crypto, *params.aa_certificate);
    boost::optional<HashedId8> aa_hid8 = params.aa_certificate->calculate_digest(crypto);
    if (!aa_hash || !aa_hid8) {
        throw DecodingFailure("AuthorizationRequest: AA certificate has no canonical encoding");
    }
    expected<security::Aes128Key> key = security.generate_aes_key();
    if (!key) {
        throw std::runtime_error("AES key generation failed: " + key.error().message());
    }
    expected<EncryptedSymmetricKey> encrypted_key = security.encrypt_key(*aa_enc_key, *key, *aa_hash);
    if (!encrypted_key) {
        throw std::runtime_error("key encryption failed: " + encrypted_key.error().message());
    }

    EncryptedRequest request { EncryptedData {}, *key };
    request.message.generate_ciphertext(crypto, request.key, plaintext);
    request.message.add_recipient_info(*aa_hid8, *encrypted_key);
    return request;
}

} // namespace pki
} // namespace vanetza
