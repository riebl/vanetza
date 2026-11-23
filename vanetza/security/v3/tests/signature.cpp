#include <gtest/gtest.h>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Signature.h)
#include <vanetza/asn1/type_traits.hpp>
#include <vanetza/security/v3/signature.hpp>

using namespace vanetza;
using namespace vanetza::security;

TEST(SignatureV3, signature_from_asn1)
{
    v3::asn1::Signature asn {};
    asn.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
    asn.choice.ecdsaNistP256Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
    asn1::assign(asn.choice.ecdsaNistP256Signature.rSig.choice.x_only, ByteBuffer(32, 0x01));
    asn1::assign(asn.choice.ecdsaNistP256Signature.sSig, ByteBuffer(32, 0x02));

    const boost::optional<Signature> signature = v3::from_asn1(asn);
    asn1::reset(asn);
    ASSERT_TRUE(signature);
    EXPECT_EQ(KeyType::NistP256, signature->type);
    EXPECT_EQ(ByteBuffer(32, 0x01), signature->r);
    EXPECT_EQ(ByteBuffer(32, 0x02), signature->s);
}

TEST(SignatureV3, signature_from_asn1_takes_x_of_uncompressed_r)
{
    v3::asn1::Signature asn {};
    asn.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature;
    auto& r = asn.choice.ecdsaBrainpoolP384r1Signature.rSig;
    r.present = Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384;
    asn1::assign(r.choice.uncompressedP384.x, ByteBuffer(48, 0x03));
    asn1::assign(r.choice.uncompressedP384.y, ByteBuffer(48, 0x04));
    asn1::assign(asn.choice.ecdsaBrainpoolP384r1Signature.sSig, ByteBuffer(48, 0x05));

    const boost::optional<Signature> signature = v3::from_asn1(asn);
    asn1::reset(asn);
    ASSERT_TRUE(signature);
    EXPECT_EQ(KeyType::BrainpoolP384r1, signature->type);
    EXPECT_EQ(ByteBuffer(48, 0x03), signature->r);
    EXPECT_EQ(ByteBuffer(48, 0x05), signature->s);
}

TEST(SignatureV3, signature_from_asn1_of_unknown_type_is_none)
{
    v3::asn1::Signature asn {};
    asn.present = Vanetza_Security2_Signature_PR_NOTHING;
    EXPECT_FALSE(v3::from_asn1(asn));
}
