#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/signer_identifier.hpp>

using namespace vanetza;
using namespace vanetza::security;

class SignerIdentifierV3 : public ::testing::Test
{
protected:
    void TearDown() override
    {
        asn1::reset(data);
    }

    // adds an empty certificate to the signer identifier's certificate sequence
    const v3::asn1::Certificate* add_certificate()
    {
        data.signer.present = Vanetza_Security2_SignerIdentifier_PR_certificate;
        auto certificate = asn1::allocate<Vanetza_Security2_Certificate_t>();
        ASN_SEQUENCE_ADD(&data.signer.choice.certificate, certificate);
        return certificate;
    }

    v3::asn1::SignedData data {};
};

TEST_F(SignerIdentifierV3, signer_identifier_digest)
{
    data.signer.present = Vanetza_Security2_SignerIdentifier_PR_digest;
    asn1::assign(data.signer.choice.digest, ByteBuffer(8, 0x01));
    const boost::optional<v3::SignerIdentifier> signer = v3::signer_identifier(data);
    ASSERT_TRUE(signer);
    const v3::asn1::HashedId8* const* digest = boost::get<const v3::asn1::HashedId8*>(&*signer);
    ASSERT_NE(nullptr, digest);
    EXPECT_EQ(&data.signer.choice.digest, *digest);
}

TEST_F(SignerIdentifierV3, signer_identifier_single_certificate)
{
    const v3::asn1::Certificate* certificate = add_certificate();
    const boost::optional<v3::SignerIdentifier> signer = v3::signer_identifier(data);
    ASSERT_TRUE(signer);
    const v3::asn1::Certificate* const* included = boost::get<const v3::asn1::Certificate*>(&*signer);
    ASSERT_NE(nullptr, included);
    EXPECT_EQ(certificate, *included);
}

// TS 103 097 clause 5.2: exactly one certificate
TEST_F(SignerIdentifierV3, signer_identifier_of_other_certificate_count_is_none)
{
    data.signer.present = Vanetza_Security2_SignerIdentifier_PR_certificate;
    EXPECT_FALSE(v3::signer_identifier(data));
    add_certificate();
    add_certificate();
    EXPECT_FALSE(v3::signer_identifier(data));
}

TEST_F(SignerIdentifierV3, signer_identifier_self)
{
    data.signer.present = Vanetza_Security2_SignerIdentifier_PR_self;
    const boost::optional<v3::SignerIdentifier> signer = v3::signer_identifier(data);
    ASSERT_TRUE(signer);
    EXPECT_NE(nullptr, boost::get<v3::SelfSigned>(&*signer));
}

TEST_F(SignerIdentifierV3, signer_identifier_of_unknown_choice_is_none)
{
    data.signer.present = Vanetza_Security2_SignerIdentifier_PR_NOTHING;
    EXPECT_FALSE(v3::signer_identifier(data));
}
