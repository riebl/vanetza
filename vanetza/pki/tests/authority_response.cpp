#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtResponse.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerEcResponse.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/authority_response.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <gtest/gtest.h>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::KeyReference;
using security::KeyType;
using security::v3::Certificate;

namespace
{

// inner InnerEcResponse or InnerAtResponse of a response
template<typename Inner>
void fill_inner(Inner& inner, long code, bool with_certificate)
{
    inner.responseCode = code;
    asn1::assign(inner.requestHash, ByteBuffer(16, 0xAB));
    if (with_certificate) {
        const Certificate certificate =
            security::v3::make_test_certificate(security::compress(security::test_public_key(KeyType::NistP256)));
        // the certificate member's shim struct shares the layout of EtsiTs103097Certificate
        inner.certificate = static_cast<decltype(inner.certificate)>(
            asn1::copy(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, certificate.content()));
    }
}

} // namespace

class AuthorityResponseTest : public ::testing::Test
{
protected:
    AuthorityResponseTest() :
        m_authority_key(m_security->create_signing_key(KeyType::NistP256).value()),
        m_authority(security::v3::make_test_certificate(m_security->public_key(m_authority_key).value()))
    {
    }

    ByteBuffer enrolment_data(long code = Vanetza_Security2_EnrolmentResponseCode_ok, bool with_certificate = true,
        long version = Vanetza_Security2_Version_v1)
    {
        MgmtData data;
        data->version = version;
        data->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_enrolmentResponse;
        fill_inner(data->content.choice.enrolmentResponse, code, with_certificate);
        return data.encode();
    }

    ByteBuffer authorization_data(long code = Vanetza_Security2_AuthorizationResponseCode_ok,
        bool with_certificate = true)
    {
        MgmtData data;
        data->version = Vanetza_Security2_Version_v1;
        data->content.present =
            Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationResponse;
        fill_inner(data->content.choice.authorizationResponse, code, with_certificate);
        return data.encode();
    }

    // response signed by the authority like TS 102 941 demands
    security::v3::SignedData sign(const ByteBuffer& data, const Certificate* signer)
    {
        return create_signed(*m_security, *m_crypto, m_authority_key, signer, create_byte_view(data), m_now).value();
    }

    expected<EnrolmentResponse> parse_enrolment(const ByteBuffer& response)
    {
        return parse_enrolment_response(*m_crypto, create_byte_view(response), m_authority);
    }

    std::unique_ptr<security::SecurityModule> m_security = security::create_test_security_module();
    std::unique_ptr<security::CryptoProvider> m_crypto = security::create_test_crypto_provider();
    const Clock::time_point m_now = Clock::at("2026-11-26 12:00");
    KeyReference m_authority_key;
    Certificate m_authority;
};

TEST_F(AuthorityResponseTest, enrolment_response_with_certificate)
{
    const expected<EnrolmentResponse> response = parse_enrolment(sign(enrolment_data(), &m_authority).encode());
    ASSERT_TRUE(response.has_value());
    EXPECT_EQ(Vanetza_Security2_EnrolmentResponseCode_ok, response->code);
    RequestHash request_hash;
    request_hash.octets.fill(0xAB);
    EXPECT_EQ(request_hash, response->request_hash);
    EXPECT_TRUE(response->certificate.has_value());
}

TEST_F(AuthorityResponseTest, authorization_response_with_certificate)
{
    const ByteBuffer signed_response = sign(authorization_data(), &m_authority).encode();
    const expected<AuthorizationResponse> response =
        parse_authorization_response(*m_crypto, create_byte_view(signed_response), m_authority);
    ASSERT_TRUE(response.has_value());
    EXPECT_EQ(Vanetza_Security2_AuthorizationResponseCode_ok, response->code);
    EXPECT_TRUE(response->certificate.has_value());
}

// a rejection is no failure of parsing, the caller decides how to act on its code
TEST_F(AuthorityResponseTest, rejections_are_parsed)
{
    const expected<EnrolmentResponse> enrolment = parse_enrolment(
        sign(enrolment_data(Vanetza_Security2_EnrolmentResponseCode_deniedpermissions, false), &m_authority).encode());
    ASSERT_TRUE(enrolment.has_value());
    EXPECT_EQ(Vanetza_Security2_EnrolmentResponseCode_deniedpermissions, enrolment->code);
    EXPECT_FALSE(enrolment->certificate.has_value());

    const ByteBuffer signed_response =
        sign(authorization_data(Vanetza_Security2_AuthorizationResponseCode_deniedpermissions, false), &m_authority)
            .encode();
    const expected<AuthorizationResponse> authorization =
        parse_authorization_response(*m_crypto, create_byte_view(signed_response), m_authority);
    ASSERT_TRUE(authorization.has_value());
    EXPECT_EQ(Vanetza_Security2_AuthorizationResponseCode_deniedpermissions, authorization->code);
}

TEST_F(AuthorityResponseTest, ok_without_certificate_is_rejected)
{
    EXPECT_EQ(Error::MissingCertificate, parse_enrolment(
        sign(enrolment_data(Vanetza_Security2_EnrolmentResponseCode_ok, false), &m_authority).encode()).error());
    const ByteBuffer signed_response =
        sign(authorization_data(Vanetza_Security2_AuthorizationResponseCode_ok, false), &m_authority).encode();
    EXPECT_EQ(Error::MissingCertificate,
        parse_authorization_response(*m_crypto, create_byte_view(signed_response), m_authority).error());
}

TEST_F(AuthorityResponseTest, undecodable_or_unsigned_response_is_rejected)
{
    EXPECT_EQ(Error::DecodingFailure, parse_enrolment(ByteBuffer(16, 0xFF)).error());

    security::v3::SecuredMessage unsecured;
    unsecured->protocolVersion = 3;
    unsecured->content = asn1::allocate<security::v3::asn1::Ieee1609Dot2Content>();
    unsecured->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    asn1::assign(unsecured->content->choice.unsecuredData, enrolment_data());
    EXPECT_EQ(Error::DecodingFailure, parse_enrolment(unsecured.encode()).error());
}

// TS 102 941 §6.2.3.2.2: the authority signs by its certificate's digest
TEST_F(AuthorityResponseTest, other_signer_is_rejected)
{
    EXPECT_EQ(Error::UnexpectedSigner, parse_enrolment(sign(enrolment_data(), nullptr).encode()).error());

    const KeyReference other_key = m_security->create_signing_key(KeyType::NistP256).value();
    const Certificate other = security::v3::make_test_certificate(m_security->public_key(other_key).value());
    const ByteBuffer data = enrolment_data();
    const security::v3::SignedData by_other =
        create_signed(*m_security, *m_crypto, other_key, &other, create_byte_view(data), m_now).value();
    EXPECT_EQ(Error::UnexpectedSigner, parse_enrolment(by_other.encode()).error());
}

TEST_F(AuthorityResponseTest, other_psid_is_rejected)
{
    security::v3::SignedData response = sign(enrolment_data(), &m_authority);
    response.set_its_aid(aid::CA);
    ASSERT_FALSE(response.sign(*m_security, *m_crypto, m_authority_key, &m_authority));
    EXPECT_EQ(Error::UnexpectedContent, parse_enrolment(response.encode()).error());
}

TEST_F(AuthorityResponseTest, invalid_signature_is_rejected)
{
    security::v3::SignedData response = sign(enrolment_data(), &m_authority);
    auto& s = security::v3::get_signed_data(*response)->signature.choice.ecdsaNistP256Signature.sSig;
    s.buf[0] ^= 0xFF;
    EXPECT_EQ(Error::InvalidSignature, parse_enrolment(response.encode()).error());
}

TEST_F(AuthorityResponseTest, other_version_is_rejected)
{
    const ByteBuffer data = enrolment_data(Vanetza_Security2_EnrolmentResponseCode_ok, true, 2);
    EXPECT_EQ(Error::UnsupportedVersion, parse_enrolment(sign(data, &m_authority).encode()).error());
}

} // namespace pki
} // namespace vanetza
