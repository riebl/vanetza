#include "at_response.hpp"
#include "certificate.hpp"
#include "exception.hpp"
#include "hashed_id8.hpp"
#include "keys.hpp"
#include "sha.hpp"
#include "time.hpp"
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(AuthorizationResponseCode.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(Ieee1609Dot2Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(InnerAtResponse.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include VANETZA_ASN1_SECURITY_HEADER(Time64.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/tests/stub_certificate.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <gtest/gtest.h>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::v3::calculate_message_hash;
namespace
{

constexpr std::uint8_t protocol_version = 3;

// Builder for a decrypted authorization response. Defaults produce a valid
// response with code=ok and a synthetic AT certificate. Knobs flip individual
// invariants for negative tests.
struct AtResponseBuilder
{
    SecurityModule* security;
    CryptoProvider* crypto;
    const Certificate* aa_cert;
    const KeyReference* aa_signing_key;

    Vanetza_Security2_AuthorizationResponseCode_t code = Vanetza_Security2_AuthorizationResponseCode_ok;
    bool include_certificate = true;
    boost::optional<long> psid_override;
    boost::optional<HashedId8> signer_digest_override;

    ByteBuffer build() const
    {
        // Inner: EtsiTs102941Data { authorizationResponse { InnerAtResponse } }
        MgmtData inner;
        inner->version = Vanetza_Security2_Version_v1;
        inner->content.present = Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationResponse;
        auto& at_resp = inner->content.choice.authorizationResponse;

        uint8_t req_hash[16];
        std::fill(std::begin(req_hash), std::end(req_hash), 0xCD);
        OCTET_STRING_fromBuf(&at_resp.requestHash, reinterpret_cast<char*>(req_hash), 16);
        at_resp.responseCode = code;
        if (include_certificate) {
            PublicKey dummy_key = compress(test_public_key(KeyType::NistP256));
            Certificate dummy_at = build_stub_certificate(dummy_key);
            ByteBuffer encoded_at = dummy_at.encode();
            void* decoded = nullptr;
            EXPECT_TRUE(asn1::decode_oer(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, &decoded, encoded_at));
            at_resp.certificate = static_cast<Vanetza_Security2_EtsiTs103097Certificate*>(decoded);
        }
        EXPECT_TRUE(inner.validate());
        ByteBuffer inner_encoded = inner.encode();

        // Outer: EtsiTs103097Data { signedData (signer=digest(AA)) }
        asn1::asn1c_oer_wrapper<Vanetza_Security2_Ieee1609Dot2Data_t> outer(asn_DEF_Vanetza_Security2_Ieee1609Dot2Data);
        outer->protocolVersion = protocol_version;
        outer->content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
        outer->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
        outer->content->choice.signedData = asn1::allocate<Vanetza_Security2_SignedData_t>();
        auto& sd = *outer->content->choice.signedData;
        sd.hashId = Vanetza_Security2_HashAlgorithm_sha256;

        sd.signer.present = Vanetza_Security2_SignerIdentifier_PR_digest;
        HashedId8 aa_hid8 = signer_digest_override.value_or(aa_cert->calculate_digest(*crypto).value());
        OCTET_STRING_fromBuf(&sd.signer.choice.digest, reinterpret_cast<const char*>(aa_hid8.octets.data()), 8);

        sd.tbsData = asn1::allocate<Vanetza_Security2_ToBeSignedData_t>();
        sd.tbsData->headerInfo.psid = psid_override.value_or(aid::SCR);
        sd.tbsData->headerInfo.generationTime = asn1::allocate<Vanetza_Security2_Time64_t>();
        asn_uint642INTEGER(sd.tbsData->headerInfo.generationTime, security::v3::convert_time64(current_time()));

        sd.tbsData->payload = asn1::allocate<Vanetza_Security2_SignedDataPayload_t>();
        auto* sdp = sd.tbsData->payload;
        sdp->data = asn1::allocate<Vanetza_Security2_EtsiTs103097Data_t>();
        sdp->data->protocolVersion = protocol_version;
        sdp->data->content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
        sdp->data->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
        asn1::assign(sdp->data->content->choice.unsecuredData, inner_encoded);

        const security::SomeHash digest = calculate_message_hash(*crypto, sd, aa_cert).value();
        auto signature = security->sign(octets(digest), *aa_signing_key);
        EXPECT_TRUE(static_cast<bool>(signature));

        sd.signature.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
        auto& ecdsa = sd.signature.choice.ecdsaNistP256Signature;
        ecdsa.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
        EXPECT_TRUE(asn1::assign_left_padded(ecdsa.rSig.choice.x_only, create_byte_view(signature->r), 32));
        EXPECT_TRUE(asn1::assign_left_padded(ecdsa.sSig, create_byte_view(signature->s), 32));

        return outer.encode();
    }
};

} // namespace

class AuthorizationResponseTest : public ::testing::Test
{
protected:
    AuthorizationResponseTest() :
        m_aa_key(m_security->create_signing_key(KeyType::NistP256).value()),
        m_aa_certificate(build_stub_certificate(m_security->public_key(m_aa_key).value()))
    {
    }

    AtResponseBuilder builder()
    {
        return AtResponseBuilder { m_security.get(), m_crypto.get(), &m_aa_certificate, &m_aa_key };
    }

    std::unique_ptr<SecurityModule> m_security = security::create_test_security_module();
    std::unique_ptr<CryptoProvider> m_crypto = security::create_test_crypto_provider();
    KeyReference m_aa_key;
    Certificate m_aa_certificate;
};

TEST_F(AuthorizationResponseTest, happy_path_returns_code_ok_and_certificate)
{
    ByteBuffer payload = builder().build();
    AuthorizationResponse resp = parse_authorization_response(*m_crypto, payload, m_aa_certificate);
    EXPECT_EQ(Vanetza_Security2_AuthorizationResponseCode_ok, resp.code);
    ASSERT_TRUE(resp.certificate.has_value());
    EXPECT_EQ(16u, resp.request_hash.size());
}

TEST_F(AuthorizationResponseTest, rejects_signer_digest_mismatch)
{
    AtResponseBuilder b = builder();
    HashedId8 other;
    other = { 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22 };
    b.signer_digest_override = other;
    ByteBuffer payload = b.build();
    EXPECT_THROW(parse_authorization_response(*m_crypto, payload, m_aa_certificate), VerificationFailure);
}

TEST_F(AuthorizationResponseTest, rejects_wrong_psid)
{
    AtResponseBuilder b = builder();
    b.psid_override = 0x20; // arbitrary non-SCR
    ByteBuffer payload = b.build();
    EXPECT_THROW(parse_authorization_response(*m_crypto, payload, m_aa_certificate), DecodingFailure);
}

TEST_F(AuthorizationResponseTest, non_ok_code_returns_without_throwing)
{
    AtResponseBuilder b = builder();
    b.code = Vanetza_Security2_AuthorizationResponseCode_deniedpermissions;
    b.include_certificate = false;
    ByteBuffer payload = b.build();
    AuthorizationResponse resp = parse_authorization_response(*m_crypto, payload, m_aa_certificate);
    EXPECT_EQ(Vanetza_Security2_AuthorizationResponseCode_deniedpermissions, resp.code);
    EXPECT_FALSE(resp.certificate.has_value());
}

TEST_F(AuthorizationResponseTest, rejects_ok_without_certificate)
{
    AtResponseBuilder b = builder();
    b.code = Vanetza_Security2_AuthorizationResponseCode_ok;
    b.include_certificate = false;
    ByteBuffer payload = b.build();
    EXPECT_THROW(parse_authorization_response(*m_crypto, payload, m_aa_certificate), DecodingFailure);
}

} // namespace pki
} // namespace vanetza
