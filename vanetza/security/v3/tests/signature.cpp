#include <gtest/gtest.h>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Signature.h)
#include <vanetza/asn1/type_traits.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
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

class CertificateSignatureV3 : public ::testing::Test
{
protected:
    // signs subject by key, issuer is nullptr for a self-signed certificate
    void sign(v3::Certificate& subject, const v3::Certificate* issuer, const KeyReference& key)
    {
        const SomeHash digest = v3::calculate_certificate_hash(*crypto, HashAlgorithm::SHA256, subject, issuer).value();
        const Signature signature = module->sign(octets(digest), key).value();
        EcdsaSignature ecdsa;
        ecdsa.R = X_Coordinate_Only { signature.r };
        ecdsa.s = signature.s;
        subject.set_signature(ecdsa);
    }

    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    const Clock::time_point now = Clock::at("2026-11-24 12:00");
    const KeyReference aa_key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate aa = v3::make_authorization_authority(module->public_key(aa_key).value(), now);
};

TEST_F(CertificateSignatureV3, issued_certificate_is_verified)
{
    const KeyReference ticket_key = module->create_signing_key(KeyType::NistP256).value();
    v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(ticket_key).value(), now);
    sign(ticket, &aa, aa_key);
    EXPECT_TRUE(v3::verify_certificate_signature(*crypto, ticket, &aa).value());
}

TEST_F(CertificateSignatureV3, certificate_of_other_issuer_is_not_verified)
{
    const KeyReference other_key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate other = v3::make_authorization_authority(module->public_key(other_key).value(), now);
    v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(aa_key).value(), now);
    sign(ticket, &aa, aa_key);
    EXPECT_FALSE(v3::verify_certificate_signature(*crypto, ticket, &other).value());
}

TEST_F(CertificateSignatureV3, self_signed_certificate_is_verified)
{
    v3::Certificate root = v3::make_authorization_authority(module->public_key(aa_key).value(), now);
    sign(root, nullptr, aa_key);
    EXPECT_TRUE(v3::verify_certificate_signature(*crypto, root, nullptr).value());
    // a self-signed signature covers an empty signer input, not the certificate itself as issuer
    EXPECT_FALSE(v3::verify_certificate_signature(*crypto, root, &root).value());
}

TEST_F(CertificateSignatureV3, unsigned_certificate_is_missing_signature)
{
    const expected<bool> verified = v3::verify_certificate_signature(*crypto, aa, nullptr);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::CertificateSignatureError::MissingSignature, verified.error());
}
