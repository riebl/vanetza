#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <gtest/gtest.h>
#include <cstring>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::KeyReference;
using security::KeyType;
using security::PublicKey;
using security::v3::Certificate;
using security::v3::calculate_message_hash;
using security::v3::get_signed_data;
using security::v3::SignedData;
using security::v3::verify_signature;

class SignedBuilderTest : public ::testing::Test
{
protected:
    std::unique_ptr<security::SecurityModule> m_security = security::create_test_security_module();
    std::unique_ptr<security::CryptoProvider> m_crypto = security::create_test_crypto_provider();
    const Clock::time_point m_now = Clock::at("2026-11-26 12:00");
    const ByteBuffer m_payload { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE };
};

// TS 102 941 messages are signed for SCR at their generation time
TEST_F(SignedBuilderTest, signed_payload_for_scr_verifies)
{
    const KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    const Certificate cert = security::v3::make_test_certificate(m_security->public_key(key).value());

    const SignedData data =
        create_signed(*m_security, *m_crypto, key, &cert, create_byte_view(m_payload), m_now).value();
    const Vanetza_Security2_SignedData_t& sd = *get_signed_data(*data);
    EXPECT_EQ(aid::SCR, sd.tbsData->headerInfo.psid);
    ASSERT_NE(nullptr, sd.tbsData->headerInfo.generationTime);
    std::uint64_t generation_time = 0;
    ASSERT_EQ(0, asn_INTEGER2uint64(sd.tbsData->headerInfo.generationTime, &generation_time));
    EXPECT_EQ(security::v3::convert_time64(m_now), generation_time);
    EXPECT_EQ(Vanetza_Security2_SignerIdentifier_PR_digest, sd.signer.present);
    EXPECT_TRUE(sd.signer.choice.digest == cert.calculate_digest(*m_crypto));
    EXPECT_TRUE(verify_signature(*m_crypto, sd, cert).value());
}

// proof of possession is self-signed
TEST_F(SignedBuilderTest, signed_payload_without_certificate_is_self_signed)
{
    const KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    const SignedData data =
        create_signed(*m_security, *m_crypto, key, nullptr, create_byte_view(m_payload), m_now).value();
    EXPECT_EQ(Vanetza_Security2_SignerIdentifier_PR_self, get_signed_data(*data)->signer.present);
}

// IEEE 1609.2 clause 6.4.3: signer is hashed in canonical form, i.e. with compressed verification key
TEST_F(SignedBuilderTest, signer_hash_of_canonical_certificate)
{
    const PublicKey key = security::test_public_key(KeyType::NistP256);
    const Certificate uncompressed = security::v3::make_test_certificate(key);
    const Certificate canonical = security::v3::make_test_certificate(security::compress(key));
    ASSERT_FALSE(uncompressed.is_canonical());
    ASSERT_TRUE(canonical.is_canonical());

    const KeyReference signing_key = m_security->create_signing_key(KeyType::NistP256).value();
    const SignedData data =
        create_signed(*m_security, *m_crypto, signing_key, &uncompressed, create_byte_view(m_payload), m_now).value();
    const Vanetza_Security2_SignedData_t& sd = *get_signed_data(*data);

    const auto digest = calculate_message_hash(*m_crypto, sd, &uncompressed);
    ASSERT_TRUE(digest);
    EXPECT_TRUE(calculate_message_hash(*m_crypto, sd, &canonical) == digest);
    EXPECT_FALSE(calculate_message_hash(*m_crypto, sd, nullptr) == digest);
}

// IEEE 1609.2 clause 5.3.1.2.2: the hash algorithm is bound to the signing key's curve
TEST_F(SignedBuilderTest, hash_follows_curve_of_signing_key)
{
    const std::pair<KeyType, long> expectations[] = {
        { KeyType::NistP256, Vanetza_Security2_HashAlgorithm_sha256 },
        { KeyType::BrainpoolP256r1, Vanetza_Security2_HashAlgorithm_sha256 },
        { KeyType::BrainpoolP384r1, Vanetza_Security2_HashAlgorithm_sha384 },
    };
    for (const auto& expectation : expectations) {
        SCOPED_TRACE(security::key_type_name(expectation.first));
        const KeyReference key = m_security->create_signing_key(expectation.first).value();
        const Certificate cert = security::v3::make_test_certificate(m_security->public_key(key).value());

        const SignedData data =
            create_signed(*m_security, *m_crypto, key, &cert, create_byte_view(m_payload), m_now).value();
        const Vanetza_Security2_SignedData_t& sd = *get_signed_data(*data);
        EXPECT_EQ(expectation.second, sd.hashId);
        EXPECT_TRUE(verify_signature(*m_crypto, sd, cert).value());
    }
}

// TS 102 941 §6.2.3.3.1: the EC proof covers an external payload by its hash
TEST_F(SignedBuilderTest, external_signed_carries_payload_hash_and_verifies)
{
    const KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    const Certificate cert = security::v3::make_test_certificate(m_security->public_key(key).value());

    const SignedData data =
        create_external_signed(*m_security, *m_crypto, key, &cert, create_byte_view(m_payload), m_now).value();
    const Vanetza_Security2_SignedData_t& sd = *get_signed_data(*data);
    EXPECT_EQ(nullptr, sd.tbsData->payload->data);
    const Vanetza_Security2_HashedData_t* ext_hash = sd.tbsData->payload->extDataHash;
    ASSERT_NE(nullptr, ext_hash);
    ASSERT_EQ(Vanetza_Security2_HashedData_PR_sha256HashedData, ext_hash->present);
    const security::Sha256Hash expected = m_crypto->calculate_sha256_hash(m_payload.data(), m_payload.size());
    ASSERT_EQ(32, ext_hash->choice.sha256HashedData.size);
    EXPECT_EQ(0, std::memcmp(ext_hash->choice.sha256HashedData.buf, expected.octets.data(), 32));
    EXPECT_EQ(aid::SCR, sd.tbsData->headerInfo.psid);
    EXPECT_TRUE(verify_signature(*m_crypto, sd, cert).value());
}

// external payload hash follows the signing key's curve like the signature
TEST_F(SignedBuilderTest, external_signed_with_brainpool_p384_key_hashes_payload_with_sha384)
{
    const KeyReference key = m_security->create_signing_key(KeyType::BrainpoolP384r1).value();
    const Certificate cert = security::v3::make_test_certificate(m_security->public_key(key).value());

    const SignedData data =
        create_external_signed(*m_security, *m_crypto, key, &cert, create_byte_view(m_payload), m_now).value();
    const Vanetza_Security2_SignedData_t& sd = *get_signed_data(*data);
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha384, sd.hashId);
    const Vanetza_Security2_HashedData_t* ext_hash = sd.tbsData->payload->extDataHash;
    ASSERT_NE(nullptr, ext_hash);
    ASSERT_EQ(Vanetza_Security2_HashedData_PR_sha384HashedData, ext_hash->present);
    const security::Sha384Hash expected = m_crypto->calculate_sha384_hash(m_payload.data(), m_payload.size());
    ASSERT_EQ(48, ext_hash->choice.sha384HashedData.size);
    EXPECT_EQ(0, std::memcmp(ext_hash->choice.sha384HashedData.buf, expected.octets.data(), 48));
    EXPECT_TRUE(verify_signature(*m_crypto, sd, cert).value());
}

// unusable key of a received certificate invalidates the signed data instead of failing validation
TEST_F(SignedBuilderTest, signed_data_is_invalid_for_certificate_with_unusable_key)
{
    PublicKey unusable;
    unusable.type = KeyType::NistP256;
    unusable.compression = security::KeyCompression::Y0; // canonical certificates have compressed keys
    unusable.x.assign(32, 0xFF); // exceeds field prime
    const Certificate cert = security::v3::make_test_certificate(unusable);

    const KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    const SignedData data =
        create_external_signed(*m_security, *m_crypto, key, &cert, create_byte_view(m_payload), m_now).value();
    EXPECT_FALSE(verify_signature(*m_crypto, *get_signed_data(*data), cert).value_or(false));
}

// errors of the security module pass through
TEST_F(SignedBuilderTest, unusable_signing_key_is_reported)
{
    KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    key.data.pop_back();
    EXPECT_EQ(security::SecurityModuleError::InvalidKeyReference,
        create_signed(*m_security, *m_crypto, key, nullptr, create_byte_view(m_payload), m_now).error());
    EXPECT_EQ(security::SecurityModuleError::InvalidKeyReference,
        create_external_signed(*m_security, *m_crypto, key, nullptr, create_byte_view(m_payload), m_now).error());
}

} // namespace pki
} // namespace vanetza
