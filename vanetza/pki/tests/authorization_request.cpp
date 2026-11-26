#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtRequest.h)
#include VANETZA_ASN1_SECURITY_HEADER(SharedAtRequest.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/authorization_request.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/tests/recover_key.hpp>
#include <vanetza/security/hmac.hpp>
#include <vanetza/security/psid_ssp.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <gtest/gtest.h>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::EcKeyPair;
using security::compress;
using security::HashedId8;
using security::KeyReference;
using security::KeyType;
using security::PrivateKey;
using security::PsidSsp;
using security::PublicKey;
using security::SecurityModule;
using security::Signature;
using security::test_public_key;
using security::v3::Certificate;

using security::v3::calculate_message_hash;
using security::v3::from_asn1;

class AuthorizationRequestTest : public ::testing::Test
{
protected:
    AuthorizationRequestTest()
    {
        // EA / AA need both verification and encryption keys; EC needs only verification.
        const EcKeyPair ea_encryption = test_key_pair(KeyType::NistP256, 1);
        m_ea_encryption_key = ea_encryption.private_key;
        const PublicKey ea_encrypt = compress(ea_encryption.public_key);
        security::v3::TestCertificateParameters ea_parameters;
        ea_parameters.encryption_key = &ea_encrypt;
        m_ea = security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256, 0)), ea_parameters);

        const EcKeyPair aa_encryption = test_key_pair(KeyType::NistP256, 3);
        m_aa_encryption_key = aa_encryption.private_key;
        const PublicKey aa_encrypt = compress(aa_encryption.public_key);
        security::v3::TestCertificateParameters aa_parameters;
        aa_parameters.encryption_key = &aa_encrypt;
        m_aa = security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256, 2)), aa_parameters);

        m_ec_key = m_security->create_signing_key(KeyType::NistP256).value();
        m_ec = security::v3::make_test_certificate(m_security->public_key(m_ec_key).value());
    }

    AuthorizationRequestParameters make_params()
    {
        AuthorizationRequestParameters p;
        p.ec = &m_ec;
        p.ec_key = m_ec_key;
        p.ea_certificate = &m_ea;
        p.aa_certificate = &m_aa;
        p.pop_signer_key = m_security->create_signing_key(KeyType::NistP256).value();
        p.verification_key = m_security->public_key(p.pop_signer_key).value();
        p.permissions = { PsidSsp { aid::CA, { 0x01, 0x00, 0x00 } } };
        return p;
    }

    // Decode `bytes` as an EtsiTs102941Data, transparently unwrapping a POP
    // EtsiTs103097Data-Signed envelope when present (the default for AT
    // requests; TS 102 941 §6.2.3.3.1).
    bool decode_inner_management_data(const ByteBuffer& bytes,
        asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t>& mgmt) const
    {
        const expected<security::v3::SignedData> pop = security::v3::SignedData::decode(bytes);
        if (pop) {
            const auto* sd = security::v3::get_signed_data(**pop);
            const auto& payload = sd->tbsData->payload->data->content->choice.unsecuredData;
            return mgmt.decode(payload.buf, payload.size);
        }
        return mgmt.decode(bytes.data(), bytes.size());
    }


    std::unique_ptr<SecurityModule> m_security = security::create_test_security_module();
    std::unique_ptr<CryptoProvider> m_crypto = security::create_test_crypto_provider();
    PrivateKey m_ea_encryption_key;
    Certificate m_ea;
    PrivateKey m_aa_encryption_key;
    Certificate m_aa;
    Certificate m_ec;
    KeyReference m_ec_key;
};

// Empty permission list violates CertificateSubjectAttributes invariants and
// makes the request meaningless.
TEST_F(AuthorizationRequestTest, rejects_empty_permissions)
{
    auto params = make_params();
    params.permissions.clear();
    EXPECT_EQ(Error::InvalidRequest, build_signed_authorization_request(*m_security, *m_crypto, params).error());
}

// Required certificates: ec, ea, aa
TEST_F(AuthorizationRequestTest, rejects_missing_certificates)
{
    auto without_ec = make_params();
    without_ec.ec = nullptr;
    EXPECT_EQ(Error::InvalidRequest, build_signed_authorization_request(*m_security, *m_crypto, without_ec).error());

    auto without_ea = make_params();
    without_ea.ea_certificate = nullptr;
    EXPECT_EQ(Error::InvalidRequest, build_signed_authorization_request(*m_security, *m_crypto, without_ea).error());

    auto without_aa = make_params();
    without_aa.aa_certificate = nullptr;
    EXPECT_EQ(Error::InvalidRequest, build_authorization_request(*m_security, *m_crypto, without_aa).error());
}

// With include_pop = true (default), the bytes returned are an
// EtsiTs103097Data-Signed envelope (signer = self) carrying the
// EtsiTs102941Data{authorizationRequest} as unsecuredData payload, and the
// signature verifies under the new AT verification key.
// (TS 102 941 §6.2.3.3.1 AuthorizationRequestMessageWithPop.)
TEST_F(AuthorizationRequestTest, default_includes_pop_signed_envelope)
{
    auto params = make_params();
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    const security::v3::SignedData pop = security::v3::SignedData::decode(encoded).value();
    ASSERT_EQ(Vanetza_Security2_Ieee1609Dot2Content_PR_signedData, pop->content->present);
    const auto& sd = *pop->content->choice.signedData;
    EXPECT_EQ(Vanetza_Security2_SignerIdentifier_PR_self, sd.signer.present);
    EXPECT_EQ(aid::SCR, sd.tbsData->headerInfo.psid);

    // Signature verifies under the verification key (signer = self → empty signer cert)
    const security::SomeHash digest = calculate_message_hash(*m_crypto, sd, nullptr).value();
    EXPECT_TRUE(
        security::verify_hash(*m_crypto, digest, from_asn1(sd.signature).value(), params.verification_key).value());
}

// TS 103 097 §5.2: brainpoolP384r1 keys sign with SHA-384
TEST_F(AuthorizationRequestTest, brainpool_p384_keys_sign_with_sha384)
{
    m_ec_key = m_security->create_signing_key(KeyType::BrainpoolP384r1).value();
    m_ec = security::v3::make_test_certificate(m_security->public_key(m_ec_key).value());
    auto params = make_params();
    params.pop_signer_key = m_security->create_signing_key(KeyType::BrainpoolP384r1).value();
    params.verification_key = m_security->public_key(params.pop_signer_key).value();
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    const security::v3::SignedData pop = security::v3::SignedData::decode(encoded).value();
    const auto& sd = *pop->content->choice.signedData;
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha384, sd.hashId);
    const security::SomeHash digest = calculate_message_hash(*m_crypto, sd, nullptr).value();
    EXPECT_TRUE(
        security::verify_hash(*m_crypto, digest, from_asn1(sd.signature).value(), params.verification_key).value());
}

// With include_pop = false, the bytes returned are the bare EtsiTs102941Data
// (AuthorizationRequestMessage variant — no POP envelope).
TEST_F(AuthorizationRequestTest, opt_out_of_pop_returns_bare_management_data)
{
    auto params = make_params();
    params.include_pop = false;
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(mgmt.decode(encoded.data(), encoded.size()));
    EXPECT_EQ(Vanetza_Security2_Version_v1, mgmt->version);
    EXPECT_EQ(Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationRequest, mgmt->content.present);
}

// SharedAtRequest fields per TS 102 941 §6.2.3.3.1: eaId = HashedId8(EA),
// keyTag (16 bytes), certificateFormat = ts103097v131. With no AT
// encryption key, keyTag = first 16 bytes of HMAC-SHA256(hmacKey, verifyKey).
TEST_F(AuthorizationRequestTest, shared_at_request_fields_match_spec)
{
    auto params = make_params();
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(decode_inner_management_data(encoded, mgmt));
    const auto& iar = mgmt->content.choice.authorizationRequest;
    const auto& sar = iar.sharedAtRequest;

    HashedId8 ea_hid8 = m_ea.calculate_digest(*m_crypto).value();
    EXPECT_TRUE(sar.eaId == ea_hid8);
    EXPECT_EQ(Vanetza_Security2_CertificateFormat_ts103097v131, sar.certificateFormat);
    EXPECT_EQ(16, sar.keyTag.size);

    // Default params have no at_encryption_key; encryptionKey must be absent
    // and keyTag is HMAC over verifyKey only.
    EXPECT_EQ(nullptr, iar.publicKeys.encryptionKey);

    ByteBuffer verify_oer =
        asn1::encode_oer(asn_DEF_Vanetza_Security2_PublicVerificationKey, &iar.publicKeys.verificationKey);
    ByteBuffer hmac_key(iar.hmacKey.buf, iar.hmacKey.buf + iar.hmacKey.size);
    EXPECT_EQ(32, hmac_key.size());
    const security::KeyTag expected_tag(
        m_crypto->calculate_hmac_sha256(create_byte_view(hmac_key), create_byte_view(verify_oer)).value());
    EXPECT_EQ(create_byte_view(expected_tag.octets), asn1::create_byte_view(sar.keyTag));

    ASSERT_NE(nullptr, sar.requestedSubjectAttributes.appPermissions);
    ASSERT_EQ(1, sar.requestedSubjectAttributes.appPermissions->list.count);
    EXPECT_EQ(static_cast<long>(aid::CA), sar.requestedSubjectAttributes.appPermissions->list.array[0]->psid);
}

// When at_encryption_key is provided, it appears in publicKeys and is folded
// into the keyTag HMAC input (verifyKey || encKey).
TEST_F(AuthorizationRequestTest, optional_at_encryption_key_extends_keytag)
{
    auto params = make_params();
    params.at_encryption_key = compress(test_public_key(KeyType::BrainpoolP256r1));
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(decode_inner_management_data(encoded, mgmt));
    const auto& iar = mgmt->content.choice.authorizationRequest;

    ASSERT_NE(nullptr, iar.publicKeys.encryptionKey);

    ByteBuffer verify_oer =
        asn1::encode_oer(asn_DEF_Vanetza_Security2_PublicVerificationKey, &iar.publicKeys.verificationKey);
    ByteBuffer enc_oer = asn1::encode_oer(asn_DEF_Vanetza_Security2_PublicEncryptionKey, iar.publicKeys.encryptionKey);
    ByteBuffer combined;
    combined.insert(combined.end(), verify_oer.begin(), verify_oer.end());
    combined.insert(combined.end(), enc_oer.begin(), enc_oer.end());
    ByteBuffer hmac_key(iar.hmacKey.buf, iar.hmacKey.buf + iar.hmacKey.size);
    const security::KeyTag expected_tag(
        m_crypto->calculate_hmac_sha256(create_byte_view(hmac_key), create_byte_view(combined)).value());
    EXPECT_EQ(create_byte_view(expected_tag.octets), asn1::create_byte_view(iar.sharedAtRequest.keyTag));
}

#if defined VANETZA_WITH_OPENSSL
// ecSignature is the privacy-preserving `encryptedEcSignature` variant; the
// inner ciphertext is addressed to the EA (recipientId = HashedId8(EA)) and decryptable by it.
TEST_F(AuthorizationRequestTest, ec_signature_is_encrypted_to_ea)
{
    auto params = make_params();
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(decode_inner_management_data(encoded, mgmt));
    const auto& iar = mgmt->content.choice.authorizationRequest;
    ASSERT_EQ(Vanetza_Security2_EcSignature_PR_encryptedEcSignature, iar.ecSignature.present);

    const auto& enc_sig = iar.ecSignature.choice.encryptedEcSignature;
    ASSERT_EQ(Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData, enc_sig.content->present);
    const auto& recipients = enc_sig.content->choice.encryptedData.recipients;
    ASSERT_GE(recipients.list.count, 1);

    HashedId8 ea_hid8 = m_ea.calculate_digest(*m_crypto).value();
    const auto* recip = recipients.list.array[0];
    ASSERT_EQ(Vanetza_Security2_RecipientInfo_PR_certRecipInfo, recip->present);
    EXPECT_TRUE(recip->choice.certRecipInfo.recipientId == ea_hid8);
    EXPECT_NO_THROW(recover_key(*m_crypto, enc_sig, m_ea_encryption_key, m_ea));
}
#endif // VANETZA_WITH_OPENSSL

// By default no validityPeriod hint is sent (TS 102 941 §6.2.3.3.1: optional).
// The AA picks the validity unilaterally.
TEST_F(AuthorizationRequestTest, default_omits_validity_period_hint)
{
    auto params = make_params();
    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(decode_inner_management_data(encoded, mgmt));
    const auto& sar = mgmt->content.choice.authorizationRequest.sharedAtRequest;
    EXPECT_EQ(nullptr, sar.requestedSubjectAttributes.validityPeriod);
}

// When `validity_period` is set, the SharedAtRequest carries a validityPeriod
// hint with the requested start (encoded as IEEE 1609.2 Time32) and duration
// (hours variant). Per CP §7.2.1, duration ≤ 1 week.
TEST_F(AuthorizationRequestTest, validity_period_hint_propagates_to_shared_at_request)
{
    auto params = make_params();
    Clock::time_point start = Clock::time_point { std::chrono::hours(24 * 7) }; // arbitrary t > epoch
    ValidityPeriodHint hint;
    hint.start = start;
    hint.duration = std::chrono::hours(168);
    params.validity_period = hint;

    ByteBuffer encoded = build_signed_authorization_request(*m_security, *m_crypto, params).value();

    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t> mgmt(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data);
    ASSERT_TRUE(decode_inner_management_data(encoded, mgmt));
    const auto& sar = mgmt->content.choice.authorizationRequest.sharedAtRequest;
    ASSERT_NE(nullptr, sar.requestedSubjectAttributes.validityPeriod);

    EXPECT_EQ(security::v3::convert_time32(start), sar.requestedSubjectAttributes.validityPeriod->start);
    ASSERT_EQ(Vanetza_Security2_Duration_PR_hours, sar.requestedSubjectAttributes.validityPeriod->duration.present);
    EXPECT_EQ(168u, sar.requestedSubjectAttributes.validityPeriod->duration.choice.hours);
}

// build_authorization_request returns an EncryptedData addressed to the AA.
TEST_F(AuthorizationRequestTest, outer_encrypted_to_aa)
{
    auto params = make_params();
    EncryptedRequest request = build_authorization_request(*m_security, *m_crypto, params).value();

    ASSERT_EQ(Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData, request.message->content->present);
    const auto& recipients = request.message->content->choice.encryptedData.recipients;
    ASSERT_GE(recipients.list.count, 1);

    HashedId8 aa_hid8 = m_aa.calculate_digest(*m_crypto).value();
    const auto* recip = recipients.list.array[0];
    ASSERT_EQ(Vanetza_Security2_RecipientInfo_PR_certRecipInfo, recip->present);
    EXPECT_TRUE(recip->choice.certRecipInfo.recipientId == aa_hid8);
}

#if defined VANETZA_WITH_OPENSSL
// The AA recovers the request's key to encrypt its response with (TS 102 941 §6.2.3.3.2).
TEST_F(AuthorizationRequestTest, request_key_is_encrypted_for_aa)
{
    EncryptedRequest request = build_authorization_request(*m_security, *m_crypto, make_params()).value();
    EXPECT_EQ(request.key, recover_key(*m_crypto, *request.message, m_aa_encryption_key, m_aa));
}
#endif // VANETZA_WITH_OPENSSL

} // namespace pki
} // namespace vanetza
