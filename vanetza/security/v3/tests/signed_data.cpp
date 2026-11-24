#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <vanetza/security/v3/signed_data.hpp>

using namespace vanetza;
using namespace vanetza::security;

TEST(SignedDataV3, content_accessors)
{
    v3::SecuredMessage none;
    EXPECT_EQ(nullptr, v3::get_signed_data(*none));
    EXPECT_EQ(nullptr, v3::get_unsecured_data(*none));

    v3::SecuredMessage unsecured;
    unsecured->content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
    unsecured->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    EXPECT_EQ(nullptr, v3::get_signed_data(*unsecured));
    EXPECT_EQ(&unsecured->content->choice.unsecuredData, v3::get_unsecured_data(*unsecured));

    v3::SecuredMessage signed_message = v3::SecuredMessage::with_signed_data();
    EXPECT_EQ(signed_message->content->choice.signedData, v3::get_signed_data(*signed_message));
    EXPECT_EQ(nullptr, v3::get_unsecured_data(*signed_message));
}

TEST(SignedDataV3, hash_algorithm)
{
    v3::SecuredMessage message = v3::SecuredMessage::with_signed_data();
    const v3::asn1::SignedData& data = *v3::get_signed_data(*message);
    message.set_hash_id(HashAlgorithm::SHA384);
    EXPECT_EQ(HashAlgorithm::SHA384, v3::hash_algorithm(data));
    message.set_hash_id(HashAlgorithm::SHA256);
    EXPECT_EQ(HashAlgorithm::SHA256, v3::hash_algorithm(data));
    message->content->choice.signedData->hashId = 42;
    EXPECT_EQ(HashAlgorithm::Unspecified, v3::hash_algorithm(data));
}

TEST(SignedDataV3, signed_payload)
{
    v3::SecuredMessage message = v3::SecuredMessage::with_signed_data();
    message.set_payload(ByteBuffer { 0x01, 0x02, 0x03 });
    const v3::asn1::Opaque* payload = v3::get_signed_payload(*message);
    ASSERT_NE(nullptr, payload);
    EXPECT_EQ(payload, v3::get_signed_payload(*v3::get_signed_data(*message)));
    EXPECT_EQ(ByteBuffer({ 0x01, 0x02, 0x03 }), ByteBuffer(payload->buf, payload->buf + payload->size));

    v3::SecuredMessage unsecured;
    EXPECT_EQ(nullptr, v3::get_signed_payload(*unsecured));

    // external payload is only referenced by its hash
    v3::SecuredMessage external = v3::SecuredMessage::with_signed_data_hash();
    EXPECT_EQ(nullptr, v3::get_signed_payload(*external));
}

TEST(SignedDataV3, set_hash_algorithm)
{
    v3::SecuredMessage message = v3::SecuredMessage::with_signed_data();
    v3::asn1::SignedData& data = *message->content->choice.signedData;
    EXPECT_TRUE(v3::set_hash_algorithm(data, HashAlgorithm::SHA384));
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha384, data.hashId);
    EXPECT_TRUE(v3::set_hash_algorithm(data, HashAlgorithm::SHA256));
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha256, data.hashId);
    EXPECT_FALSE(v3::set_hash_algorithm(data, HashAlgorithm::Unspecified));
    EXPECT_EQ(Vanetza_Security2_HashAlgorithm_sha256, data.hashId);
}

class SignedDataSignatureV3 : public ::testing::Test
{
protected:
    // message signed by key, its signer identifier is signer
    v3::SecuredMessage sign_message(const v3::Certificate& signer, const KeyReference& key)
    {
        v3::SecuredMessage message = v3::SecuredMessage::with_signed_data();
        message.set_hash_id(HashAlgorithm::SHA256);
        message.set_generation_time(0);
        message.set_payload(ByteBuffer { 0x01, 0x02, 0x03 });
        message.set_signer_identifier(signer);
        const boost::optional<SomeHash> digest =
            v3::calculate_message_hash(*crypto, *v3::get_signed_data(*message), &signer);
        EXPECT_TRUE(digest);
        if (digest) {
            const expected<Signature> signature = module->sign(octets(*digest), key);
            EXPECT_TRUE(signature.has_value());
            if (signature.has_value()) {
                message.set_signature(*signature);
            }
        }
        return message;
    }

    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    const Clock::time_point now = Clock::at("2026-11-23 12:00");
};

TEST_F(SignedDataSignatureV3, verify_signature)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(key).value(), now);
    const v3::SecuredMessage message = sign_message(ticket, key);
    EXPECT_TRUE(v3::verify_signature(*crypto, *v3::get_signed_data(*message), ticket).value());
}

TEST_F(SignedDataSignatureV3, signature_of_other_key_is_not_verified)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const KeyReference other_key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(key).value(), now);
    const v3::Certificate other = v3::make_authorization_ticket(module->public_key(other_key).value(), now);
    const v3::SecuredMessage message = sign_message(ticket, key);
    EXPECT_FALSE(v3::verify_signature(*crypto, *v3::get_signed_data(*message), other).value());
}

TEST_F(SignedDataSignatureV3, unknown_hash_algorithm_is_unsupported)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(key).value(), now);
    v3::SecuredMessage message = sign_message(ticket, key);
    message->content->choice.signedData->hashId = 42;
    const expected<bool> verified = v3::verify_signature(*crypto, *v3::get_signed_data(*message), ticket);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::SignedDataError::UnsupportedHashAlgorithm, verified.error());
}

TEST_F(SignedDataSignatureV3, missing_signature_is_unsupported)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_authorization_ticket(module->public_key(key).value(), now);
    v3::SecuredMessage unsigned_message = v3::SecuredMessage::with_signed_data();
    unsigned_message.set_hash_id(HashAlgorithm::SHA256);
    const expected<bool> verified = v3::verify_signature(*crypto, *v3::get_signed_data(*unsigned_message), ticket);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::SignedDataError::UnsupportedSignature, verified.error());
}
