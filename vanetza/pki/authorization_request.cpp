#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(SharedAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(ValidityPeriod.h)
#include <vanetza/pki/authorization_request.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/hmac.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/psid_ssp.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <utility>

namespace vanetza
{
namespace pki
{

namespace
{

using AuthorizationData = asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t>;

bool is_complete(const AuthorizationRequestParameters& p)
{
    return p.ec && p.ea_certificate && p.aa_certificate && !p.permissions.empty();
}

// keyTag: leftmost octets of HMAC-SHA256(hmacKey, verification key [|| encryption key])
std::error_code set_key_tag(Vanetza_Security2_InnerAtRequest_t& request, security::CryptoProvider& crypto,
    const security::HmacKey& hmac_key)
{
    asn1::asn1c_error error;
    ByteBuffer input = asn1::encode_oer(
        asn_DEF_Vanetza_Security2_PublicVerificationKey, &request.publicKeys.verificationKey, error);
    if (!error && request.publicKeys.encryptionKey) {
        const ByteBuffer encryption_key = asn1::encode_oer(
            asn_DEF_Vanetza_Security2_PublicEncryptionKey, request.publicKeys.encryptionKey, error);
        input.insert(input.end(), encryption_key.begin(), encryption_key.end());
    }
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }
    const expected<security::Sha256Hmac> hmac =
        crypto.calculate_hmac_sha256(create_byte_view(hmac_key.octets), create_byte_view(input));
    if (!hmac) {
        return hmac.error();
    }
    const security::KeyTag key_tag(*hmac);
    asn1::assign(request.sharedAtRequest.keyTag, create_byte_view(key_tag.octets));
    return {};
}

} // namespace

expected<ByteBuffer> build_signed_authorization_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const AuthorizationRequestParameters& params)
{
    if (!is_complete(params)) {
        return make_error_code(Error::InvalidRequest);
    }

    AuthorizationData mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    mgmt->version = Vanetza_Security2_Version_v1;
    mgmt->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationRequest;
    Vanetza_Security2_InnerAtRequest_t& iar = mgmt->content.choice.authorizationRequest;

    // 1. public keys of the new AT
    if (!security::v3::assign(iar.publicKeys.verificationKey, params.verification_key)) {
        return make_error_code(Error::InvalidRequest);
    } else if (params.at_encryption_key) {
        iar.publicKeys.encryptionKey = asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
        if (!security::v3::assign(*iar.publicKeys.encryptionKey, *params.at_encryption_key)) {
            return make_error_code(Error::InvalidRequest);
        }
    }

    // 2. fresh hmacKey
    const expected<security::HmacKey> hmac_key = security.generate_hmac_key();
    if (!hmac_key) {
        return hmac_key.error();
    }
    asn1::assign(iar.hmacKey, create_byte_view(hmac_key->octets));

    // 3. SharedAtRequest
    Vanetza_Security2_SharedAtRequest_t& sar = iar.sharedAtRequest;
    const boost::optional<security::HashedId8> ea_id = params.ea_certificate->calculate_digest(crypto);
    if (!ea_id) {
        return make_error_code(Error::MissingDigest);
    }
    asn1::assign(sar.eaId, ea_id->octets);
    sar.certificateFormat = Vanetza_Security2_CertificateFormat_ts103097v131;
    sar.requestedSubjectAttributes.appPermissions = asn1::allocate<Vanetza_Security2_SequenceOfPsidSsp_t>();
    security::v3::assign(*sar.requestedSubjectAttributes.appPermissions, params.permissions);
    if (params.validity_period) {
        sar.requestedSubjectAttributes.validityPeriod = asn1::allocate<Vanetza_Security2_ValidityPeriod_t>();
        Vanetza_Security2_ValidityPeriod_t& validity = *sar.requestedSubjectAttributes.validityPeriod;
        validity.start = security::v3::convert_time32(params.validity_period->start);
        validity.duration.present = Vanetza_Security2_Duration_PR_hours;
        validity.duration.choice.hours = params.validity_period->duration.count();
    }

    // 4. keyTag binding the requested keys to hmacKey
    std::error_code failure = set_key_tag(iar, crypto, *hmac_key);
    if (failure) {
        return failure;
    }

    // 5. EC proof: signed data covering SharedAtRequest by its hash, signed by the EC
    asn1::asn1c_error error;
    const ByteBuffer sar_encoded = asn1::encode_oer(asn_DEF_Vanetza_Security2_SharedAtRequest, &sar, error);
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }
    const expected<security::v3::SignedData> ec_signed = create_external_signed(
        security, crypto, params.ec_key, params.ec, create_byte_view(sar_encoded), params.generation_time);
    if (!ec_signed) {
        return ec_signed.error();
    }
    const ByteBuffer ec_signed_encoded = ec_signed->encode(error);
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }

    // 6. EC proof encrypted for the EA as encryptedEcSignature
    const expected<security::Aes128Key> ec_proof_key = security.generate_aes_key();
    if (!ec_proof_key) {
        return ec_proof_key.error();
    }
    expected<security::v3::EncryptedData> ec_proof = security::v3::encrypt_for_recipient(
        security, crypto, *ec_proof_key, *params.ea_certificate, create_byte_view(ec_signed_encoded));
    if (!ec_proof) {
        return ec_proof.error();
    }
    iar.ecSignature.present = Vanetza_Security2_EcSignature_PR_encryptedEcSignature;
    // both are EtsiTs103097Data, thus the request takes over the encrypted content
    std::swap(iar.ecSignature.choice.encryptedEcSignature, **ec_proof);

    const ByteBuffer mgmt_encoded = mgmt.encode(error);
    if (error || !mgmt.validate()) {
        return make_error_code(Error::InvalidRequest);
    } else if (!params.include_pop) {
        return mgmt_encoded;
    }

    // 7. proof of possession: self-signed by the new AT's verification key
    const expected<security::v3::SignedData> pop = create_signed(
        security, crypto, params.pop_signer_key, nullptr, create_byte_view(mgmt_encoded), params.generation_time);
    if (!pop) {
        return pop.error();
    }
    ByteBuffer encoded = pop->encode(error);
    if (error) {
        return make_error_code(Error::InvalidRequest);
    }
    return encoded;
}

expected<EncryptedRequest> build_authorization_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const AuthorizationRequestParameters& params)
{
    const expected<ByteBuffer> plaintext = build_signed_authorization_request(security, crypto, params);
    if (!plaintext) {
        return plaintext.error();
    }
    const expected<security::Aes128Key> key = security.generate_aes_key();
    if (!key) {
        return key.error();
    }
    expected<security::v3::EncryptedData> message = security::v3::encrypt_for_recipient(
        security, crypto, *key, *params.aa_certificate, create_byte_view(*plaintext));
    if (!message) {
        return message.error();
    }
    return EncryptedRequest { std::move(*message), *key };
}

} // namespace pki
} // namespace vanetza
