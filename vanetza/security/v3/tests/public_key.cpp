#include <gtest/gtest.h>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(PublicEncryptionKey.h)
#include VANETZA_ASN1_SECURITY_HEADER(PublicVerificationKey.h)
#include <vanetza/asn1/type_traits.hpp>
#include <vanetza/security/v3/public_key.hpp>

using namespace vanetza;
using namespace vanetza::security;

namespace
{

PublicKey make_key(KeyType type, KeyCompression compression, std::size_t length)
{
    PublicKey key;
    key.type = type;
    key.compression = compression;
    key.x = ByteBuffer(length, 0x11);
    if (compression == KeyCompression::NoCompression) {
        key.y = ByteBuffer(length, 0x22);
    }
    return key;
}

} // namespace

TEST(PublicKeyV3, curve_point_is_left_padded)
{
    v3::asn1::EccP256CurvePoint point {};
    EXPECT_TRUE(v3::assign(point, make_key(KeyType::NistP256, KeyCompression::Y1, 31)));
    ASSERT_EQ(Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1, point.present);
    ByteBuffer expected(32, 0x11);
    expected.front() = 0x00;
    EXPECT_EQ(expected, asn1::to_byte_buffer(point.choice.compressed_y_1));
    asn1::reset(point);
}

TEST(PublicKeyV3, curve_point_rejects_exceeding_coordinates)
{
    v3::asn1::EccP384CurvePoint point {};
    EXPECT_FALSE(v3::assign(point, make_key(KeyType::BrainpoolP384r1, KeyCompression::NoCompression, 49)));
    asn1::reset(point);
}

TEST(PublicKeyV3, verification_key_by_key_type)
{
    v3::asn1::PublicVerificationKey verification_key {};
    EXPECT_TRUE(v3::assign(verification_key, make_key(KeyType::BrainpoolP384r1, KeyCompression::NoCompression, 48)));
    ASSERT_EQ(Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1, verification_key.present);
    const auto& point = verification_key.choice.ecdsaBrainpoolP384r1;
    ASSERT_EQ(Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384, point.present);
    EXPECT_EQ(ByteBuffer(48, 0x11), asn1::to_byte_buffer(point.choice.uncompressedP384.x));
    EXPECT_EQ(ByteBuffer(48, 0x22), asn1::to_byte_buffer(point.choice.uncompressedP384.y));
    asn1::reset(verification_key);

    EXPECT_FALSE(v3::assign(verification_key, make_key(KeyType::Unspecified, KeyCompression::Y0, 32)));
}

TEST(PublicKeyV3, encryption_key_by_key_type)
{
    v3::asn1::PublicEncryptionKey encryption_key {};
    EXPECT_TRUE(v3::assign(encryption_key, make_key(KeyType::NistP256, KeyCompression::Y0, 32)));
    EXPECT_EQ(Vanetza_Security2_SymmAlgorithm_aes128Ccm, encryption_key.supportedSymmAlg);
    EXPECT_EQ(Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256, encryption_key.publicKey.present);
    asn1::reset(encryption_key);

    // IEEE 1609.2 encryption keys are 256 bit curves only
    EXPECT_FALSE(v3::assign(encryption_key, make_key(KeyType::BrainpoolP384r1, KeyCompression::Y0, 48)));
}
