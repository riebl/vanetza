#include "signed_builder.hpp"
#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "sha.hpp"
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/tests/stub_certificate.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <gtest/gtest.h>
#include <cstring>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::v3::calculate_message_hash;
using security::v3::from_asn1;
using security::v3::verify_signature;

class SignedBuilderTest : public ::testing::Test
{
protected:
    std::unique_ptr<SecurityModule> m_security = security::create_test_security_module();
    std::unique_ptr<CryptoProvider> m_crypto = security::create_test_crypto_provider();
};

// create_external_signed produces an EtsiTs103097Data-SignedExternalPayload
// envelope whose SignedData:
//   - tbsData.payload.extDataHash is set (not data)
//   - extDataHash carries SHA-256(external_payload) when hash_algo is SHA256
//   - signer = digest(cert) when a cert is provided
//   - signature verifies against the cert's verification key
TEST_F(SignedBuilderTest, external_signed_carries_payload_hash_and_verifies)
{
    KeyReference ec_key = m_security->create_signing_key(KeyType::NistP256).value();
    Certificate ec_cert = build_stub_certificate(m_security->public_key(ec_key).value());
    ByteBuffer payload { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE };

    SignedData envelope =
        create_external_signed(payload, *m_security, *m_crypto, ec_key, HashAlgorithm::SHA256, &ec_cert);
    ASSERT_EQ(Vanetza_Security2_Ieee1609Dot2Content_PR_signedData, envelope->content->present);
    Vanetza_Security2_SignedData_t* sd = envelope->content->choice.signedData;
    ASSERT_NE(nullptr, sd);

    // payload.extDataHash present, payload.data absent
    ASSERT_NE(nullptr, sd->tbsData);
    ASSERT_NE(nullptr, sd->tbsData->payload);
    ASSERT_NE(nullptr, sd->tbsData->payload->extDataHash);
    EXPECT_EQ(nullptr, sd->tbsData->payload->data);
    ASSERT_EQ(Vanetza_Security2_HashedData_PR_sha256HashedData, sd->tbsData->payload->extDataHash->present);

    // hash equals SHA-256(payload)
    Sha256Hash expected = m_crypto->calculate_sha256_hash(payload.data(), payload.size());
    const auto& hash_oct = sd->tbsData->payload->extDataHash->choice.sha256HashedData;
    ASSERT_EQ(32, hash_oct.size);
    EXPECT_EQ(0, std::memcmp(hash_oct.buf, expected.octets.data(), 32));

    // signer = digest, matches HashedId8(ec_cert)
    ASSERT_EQ(Vanetza_Security2_SignerIdentifier_PR_digest, sd->signer.present);
    HashedId8 ec_hid8 = ec_cert.calculate_digest(*m_crypto).value();
    EXPECT_TRUE(sd->signer.choice.digest == ec_hid8);

    // signature verifies against ec_cert's verification key
    const security::SomeHash digest = calculate_message_hash(*m_crypto, *sd, &ec_cert).value();
    EXPECT_TRUE(security::verify_hash(
        *m_crypto, digest, from_asn1(sd->signature).value(), m_security->public_key(ec_key).value()).value());
}

// IEEE 1609.2 clause 6.4.3: signer is hashed in canonical form, i.e. with compressed verification key
TEST_F(SignedBuilderTest, signer_hash_of_canonical_certificate)
{
    const PublicKey key = test_public_key(KeyType::NistP256);
    Certificate uncompressed = build_stub_certificate(key);
    Certificate canonical = build_stub_certificate(compress(key));
    ASSERT_FALSE(uncompressed.is_canonical());
    ASSERT_TRUE(canonical.is_canonical());

    KeyReference signing_key = m_security->create_signing_key(KeyType::NistP256).value();
    SignedData envelope = create_signed(ByteBuffer { 0xCA, 0xFE }, *m_security, *m_crypto, signing_key,
        HashAlgorithm::SHA256, &uncompressed);
    const Vanetza_Security2_SignedData_t& sd = *envelope->content->choice.signedData;

    const auto digest = calculate_message_hash(*m_crypto, sd, &uncompressed);
    ASSERT_TRUE(digest);
    EXPECT_TRUE(calculate_message_hash(*m_crypto, sd, &canonical) == digest);
    EXPECT_FALSE(calculate_message_hash(*m_crypto, sd, nullptr) == digest);
}

// TS 103 097 §5.2: unspecified hash algorithm follows the signing key's curve
TEST_F(SignedBuilderTest, unspecified_hash_follows_curve_of_signing_key)
{
    const std::pair<KeyType, long> expectations[] = {
        { KeyType::NistP256, Vanetza_Security2_HashAlgorithm_sha256 },
        { KeyType::BrainpoolP256r1, Vanetza_Security2_HashAlgorithm_sha256 },
        { KeyType::BrainpoolP384r1, Vanetza_Security2_HashAlgorithm_sha384 },
    };
    for (const auto& [key_type, hash_id] : expectations) {
        SCOPED_TRACE(key_type_name(key_type));
        KeyReference key = m_security->create_signing_key(key_type).value();
        Certificate cert = build_stub_certificate(m_security->public_key(key).value());

        SignedData envelope =
            create_signed(ByteBuffer { 0xCA, 0xFE }, *m_security, *m_crypto, key, HashAlgorithm::Unspecified, &cert);
        const auto& sd = *envelope->content->choice.signedData;
        EXPECT_EQ(hash_id, sd.hashId);
        EXPECT_TRUE(verify_signature(*m_crypto, sd, cert).value());
    }
}

// SHA-384 signatures carry their external payload hash as sha384HashedData
TEST_F(SignedBuilderTest, external_signed_with_brainpool_p384_key_hashes_payload_with_sha384)
{
    KeyReference ec_key = m_security->create_signing_key(KeyType::BrainpoolP384r1).value();
    Certificate ec_cert = build_stub_certificate(m_security->public_key(ec_key).value());
    ByteBuffer payload { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE };

    SignedData envelope =
        create_external_signed(payload, *m_security, *m_crypto, ec_key, HashAlgorithm::Unspecified, &ec_cert);
    const auto& sd = *envelope->content->choice.signedData;
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha384, sd.hashId);

    const auto* ext_hash = sd.tbsData->payload->extDataHash;
    ASSERT_NE(nullptr, ext_hash);
    ASSERT_EQ(Vanetza_Security2_HashedData_PR_sha384HashedData, ext_hash->present);
    Sha384Hash expected = m_crypto->calculate_sha384_hash(payload.data(), payload.size());
    ASSERT_EQ(48, ext_hash->choice.sha384HashedData.size);
    EXPECT_EQ(0, std::memcmp(ext_hash->choice.sha384HashedData.buf, expected.octets.data(), 48));
    EXPECT_TRUE(verify_signature(*m_crypto, sd, ec_cert).value());
}

// explicitly requested hash algorithm takes precedence over the signing key's curve
TEST_F(SignedBuilderTest, requested_hash_algorithm_overrides_curve)
{
    KeyReference key = m_security->create_signing_key(KeyType::NistP256).value();
    SignedData envelope =
        create_external_signed(ByteBuffer { 0xCA, 0xFE }, *m_security, *m_crypto, key, HashAlgorithm::SHA384, nullptr);
    const auto& sd = *envelope->content->choice.signedData;
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha384, sd.hashId);
    EXPECT_EQ(Vanetza_Security2_HashedData_PR_sha384HashedData, sd.tbsData->payload->extDataHash->present);
}

// unusable key of a received certificate invalidates the signed data instead of failing validation
TEST_F(SignedBuilderTest, signed_data_is_invalid_for_certificate_with_unusable_key)
{
    PublicKey unusable;
    unusable.type = KeyType::NistP256;
    unusable.compression = KeyCompression::Y0; // canonical certificates have compressed keys
    unusable.x.assign(32, 0xFF); // exceeds field prime
    Certificate cert = build_stub_certificate(unusable);

    KeyReference ec_key = m_security->create_signing_key(KeyType::NistP256).value();
    SignedData envelope =
        create_external_signed(ByteBuffer { 0xCA, 0xFE }, *m_security, *m_crypto, ec_key, HashAlgorithm::SHA256, &cert);
    ASSERT_EQ(Vanetza_Security2_Ieee1609Dot2Content_PR_signedData, envelope->content->present);
    EXPECT_FALSE(verify_signature(*m_crypto, *envelope->content->choice.signedData, cert).value_or(false));
}

} // namespace pki
} // namespace vanetza
