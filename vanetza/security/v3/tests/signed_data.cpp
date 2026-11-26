#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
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
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    const v3::SecuredMessage message = sign_message(ticket, key);
    EXPECT_TRUE(v3::verify_signature(*crypto, *v3::get_signed_data(*message), ticket).value());
}

TEST_F(SignedDataSignatureV3, signature_of_other_key_is_not_verified)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const KeyReference other_key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    const v3::Certificate other = v3::make_test_authorization_ticket(module->public_key(other_key).value(), now);
    const v3::SecuredMessage message = sign_message(ticket, key);
    EXPECT_FALSE(v3::verify_signature(*crypto, *v3::get_signed_data(*message), other).value());
}

TEST_F(SignedDataSignatureV3, unknown_hash_algorithm_is_unsupported)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    v3::SecuredMessage message = sign_message(ticket, key);
    message->content->choice.signedData->hashId = 42;
    const expected<bool> verified = v3::verify_signature(*crypto, *v3::get_signed_data(*message), ticket);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::SignedDataError::UnsupportedHashAlgorithm, verified.error());
}

TEST_F(SignedDataSignatureV3, hash_algorithm_of_other_curve_is_unsupported)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    v3::SecuredMessage message = sign_message(ticket, key);
    message.set_hash_id(HashAlgorithm::SHA384);
    const expected<bool> verified = v3::verify_signature(*crypto, *v3::get_signed_data(*message), ticket);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::SignedDataError::UnsupportedHashAlgorithm, verified.error());
}

TEST_F(SignedDataSignatureV3, missing_signature_is_unsupported)
{
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    v3::SecuredMessage unsigned_message = v3::SecuredMessage::with_signed_data();
    unsigned_message.set_hash_id(HashAlgorithm::SHA256);
    const expected<bool> verified = v3::verify_signature(*crypto, *v3::get_signed_data(*unsigned_message), ticket);
    ASSERT_FALSE(verified.has_value());
    EXPECT_EQ(v3::SignedDataError::UnsupportedSignature, verified.error());
}

class SignedDataBuilderV3 : public SignedDataSignatureV3
{
protected:
    const KeyReference key = module->create_signing_key(KeyType::NistP256).value();
    const v3::Certificate ticket = v3::make_test_authorization_ticket(module->public_key(key).value(), now);
    const ByteBuffer payload { 0x01, 0x02, 0x03 };
};

TEST_F(SignedDataBuilderV3, signs_inline_payload_by_digest_signer)
{
    v3::SignedData data;
    data.set_payload(payload);
    data.set_its_aid(aid::SCR);
    data.set_generation_time(now);
    EXPECT_SUCCESS(data.sign(*module, *crypto, key, &ticket));

    EXPECT_TRUE(data.is_signed());
    const v3::asn1::SignedData& signed_data = *v3::get_signed_data(*data);
    EXPECT_EQ(Vanetza_Security2_SignerIdentifier_PR_digest, signed_data.signer.present);
    EXPECT_TRUE(signed_data.signer.choice.digest == ticket.calculate_digest(*crypto));
    EXPECT_EQ(aid::SCR, signed_data.tbsData->headerInfo.psid);
    const v3::asn1::Opaque* signed_payload = v3::get_signed_payload(signed_data);
    ASSERT_NE(nullptr, signed_payload);
    EXPECT_EQ(payload, asn1::to_byte_buffer(*signed_payload));
    EXPECT_TRUE(v3::verify_signature(*crypto, signed_data, ticket).value());
}

TEST_F(SignedDataBuilderV3, self_signed_data_has_self_signer)
{
    v3::SignedData data;
    data.set_payload(payload);
    EXPECT_SUCCESS(data.sign(*module, *crypto, key, nullptr));
    EXPECT_EQ(Vanetza_Security2_SignerIdentifier_PR_self, v3::get_signed_data(*data)->signer.present);
}

TEST_F(SignedDataBuilderV3, external_payload_hash_replaces_inline_payload)
{
    const KeyReference p384_key = module->create_signing_key(KeyType::BrainpoolP384r1).value();
    const v3::Certificate p384_ticket = v3::make_test_authorization_ticket(module->public_key(p384_key).value(), now);
    v3::SignedData data;
    data.set_payload(payload);
    const Sha384Hash hash = crypto->calculate_sha384_hash(payload.data(), payload.size());
    data.set_external_payload_hash(hash);
    EXPECT_SUCCESS(data.sign(*module, *crypto, p384_key, &p384_ticket));

    const v3::asn1::SignedData& signed_data = *v3::get_signed_data(*data);
    EXPECT_EQ(nullptr, v3::get_signed_payload(signed_data));
    const v3::asn1::HashedData* ext_hash = signed_data.tbsData->payload->extDataHash;
    ASSERT_NE(nullptr, ext_hash);
    EXPECT_EQ(Vanetza_Security2_HashedData_PR_sha384HashedData, ext_hash->present);
    EXPECT_EQ(create_byte_view(hash.octets), asn1::create_byte_view(ext_hash->choice.sha384HashedData));
    EXPECT_EQ(HashAlgorithm::SHA384, v3::hash_algorithm(signed_data));
    EXPECT_TRUE(v3::verify_signature(*crypto, signed_data, p384_ticket).value());
}

TEST_F(SignedDataBuilderV3, hash_algorithm_follows_key)
{
    const KeyReference p384_key = module->create_signing_key(KeyType::BrainpoolP384r1).value();
    v3::SignedData data;
    data.set_payload(payload);
    EXPECT_SUCCESS(data.sign(*module, *crypto, key, nullptr));
    EXPECT_EQ(HashAlgorithm::SHA256, v3::hash_algorithm(*v3::get_signed_data(*data)));
    EXPECT_SUCCESS(data.sign(*module, *crypto, p384_key, nullptr));
    EXPECT_EQ(HashAlgorithm::SHA384, v3::hash_algorithm(*v3::get_signed_data(*data)));
}

TEST_F(SignedDataBuilderV3, signing_errors)
{
    v3::SignedData data;
    data.set_payload(payload);
    KeyReference unknown_key = key;
    unknown_key.data.pop_back();
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, data.sign(*module, *crypto, unknown_key, nullptr));
}

TEST_F(SignedDataBuilderV3, decode_keeps_signed_data_only)
{
    v3::SignedData data;
    data.set_payload(payload);
    EXPECT_SUCCESS(data.sign(*module, *crypto, key, &ticket));
    const expected<v3::SignedData> decoded = v3::SignedData::decode(data.encode());
    ASSERT_TRUE(decoded.has_value());
    EXPECT_TRUE(v3::verify_signature(*crypto, *v3::get_signed_data(**decoded), ticket).value());

    v3::SecuredMessage unsecured;
    unsecured->protocolVersion = 3;
    unsecured->content = asn1::allocate<v3::asn1::Ieee1609Dot2Content>();
    unsecured->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    EXPECT_EQ(v3::SignedDataError::MalformedData, v3::SignedData::decode(unsecured.encode()).error());
    EXPECT_EQ(v3::SignedDataError::MalformedData, v3::SignedData::decode(ByteBuffer { 0x03, 0xff }).error());
}
