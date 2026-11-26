#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(RecipientInfo.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(PublicEncryptionKey.h)
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/aes.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/encrypted_symmetric_key.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/encrypted_data.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;

namespace
{

class EncryptedDataV3 : public ::testing::Test
{
protected:
    // data encrypted by key and addressed to holders of key, e.g. the requester of a PKI response
    v3::EncryptedData encrypt_for_psk(const ByteBuffer& plaintext)
    {
        v3::EncryptedData data;
        EXPECT_SUCCESS(data.encrypt(*crypto, key, plaintext));
        auto recipient = asn1::allocate<v3::asn1::RecipientInfo>();
        recipient->present = Vanetza_Security2_RecipientInfo_PR_pskRecipInfo;
        asn1::assign(recipient->choice.pskRecipInfo, v3::psk_recipient_id(*crypto, key).octets);
        ASN_SEQUENCE_ADD(&data->content->choice.encryptedData.recipients.list, recipient);
        return data;
    }

    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    const Aes128Key key {{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f }};
    const ByteBuffer plaintext { 0x01, 0x23, 0x45, 0x67, 0x89 };
};

} // namespace

TEST_F(EncryptedDataV3, is_encrypted_data)
{
    v3::EncryptedData data;
    EXPECT_TRUE(data.is_encrypted());
    EXPECT_EQ(3, data.protocol_version());
}

TEST_F(EncryptedDataV3, decrypts_by_referenced_psk)
{
    EXPECT_EQ(plaintext, encrypt_for_psk(plaintext).decrypt(*crypto, key).value());
}

TEST_F(EncryptedDataV3, decrypts_after_encoding)
{
    const expected<v3::EncryptedData> decoded = v3::EncryptedData::decode(encrypt_for_psk(plaintext).encode());
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(plaintext, decoded->decrypt(*crypto, key).value());
}

TEST_F(EncryptedDataV3, decode_rejects_other_content)
{
    v3::SecuredMessage unsecured;
    unsecured->protocolVersion = 3;
    unsecured->content = asn1::allocate<v3::asn1::Ieee1609Dot2Content>();
    unsecured->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    EXPECT_EQ(v3::EncryptedDataError::MalformedData, v3::EncryptedData::decode(unsecured.encode()).error());
    EXPECT_EQ(v3::EncryptedDataError::MalformedData,
        v3::EncryptedData::decode(ByteBuffer { 0x03, 0xff }).error());
}

TEST_F(EncryptedDataV3, rejects_missing_ciphertext)
{
    v3::EncryptedData data;
    EXPECT_EQ(v3::EncryptedDataError::MissingCiphertext, data.decrypt(*crypto, key).error());
}

TEST_F(EncryptedDataV3, rejects_unreferenced_psk)
{
    v3::EncryptedData data = encrypt_for_psk(plaintext);
    data->content->choice.encryptedData.recipients.list.array[0]->choice.pskRecipInfo.buf[0] ^= 0x01;
    EXPECT_EQ(v3::EncryptedDataError::MissingPskRecipient, data.decrypt(*crypto, key).error());
}

TEST_F(EncryptedDataV3, rejects_tampered_ciphertext)
{
    v3::EncryptedData data = encrypt_for_psk(plaintext);
    data->content->choice.encryptedData.ciphertext.choice.aes128ccm.ccmCiphertext.buf[0] ^= 0x01;
    EXPECT_FALSE(data.decrypt(*crypto, key).has_value());
}

TEST_F(EncryptedDataV3, adds_certificate_recipient)
{
    EncryptedSymmetricKey encrypted_key;
    encrypted_key.public_key = test_public_key(KeyType::NistP256);
    const HashedId8 certificate { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

    v3::EncryptedData data;
    EXPECT_SUCCESS(data.add_certificate_recipient(certificate, encrypted_key));
    const auto& recipients = data->content->choice.encryptedData.recipients.list;
    ASSERT_EQ(1, recipients.count);
    EXPECT_EQ(Vanetza_Security2_RecipientInfo_PR_certRecipInfo, recipients.array[0]->present);
}

TEST_F(EncryptedDataV3, rejects_unsupported_recipient_key)
{
    EncryptedSymmetricKey encrypted_key;
    encrypted_key.public_key = test_public_key(KeyType::BrainpoolP384r1);

    v3::EncryptedData data;
    EXPECT_EQ(v3::EncryptedDataError::UnsupportedRecipientKey,
        data.add_certificate_recipient(HashedId8 {}, encrypted_key));
    EXPECT_EQ(0, data->content->choice.encryptedData.recipients.list.count);
}

// IEEE 1609.2 clause 5.3.5: P1 is the SHA-256 of the recipient certificate in canonical form
TEST_F(EncryptedDataV3, recipient_hash_of_canonical_certificate)
{
    const PublicKey key = test_public_key(KeyType::NistP256);
    const v3::Certificate canonical = v3::make_test_authorization_ticket(compress(key), Clock::time_point {});
    v3::Certificate uncompressed = canonical;
    ASSERT_TRUE(v3::assign(uncompressed->toBeSigned.verifyKeyIndicator.choice.verificationKey, key));
    ASSERT_FALSE(uncompressed.is_canonical());

    const ByteBuffer encoded = canonical.encode();
    const Sha256Hash expected = crypto->calculate_sha256_hash(encoded.data(), encoded.size());
    EXPECT_TRUE(v3::calculate_recipient_hash(*crypto, uncompressed) == expected);
    EXPECT_TRUE(v3::calculate_recipient_hash(*crypto, canonical) == expected);
}

TEST_F(EncryptedDataV3, psk_recipient_id_is_digest_of_encoded_key)
{
    // AES-128 example key of FIPS 197 (Appendix A.1)
    const Aes128Key fips_key {{
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    }};
    // low-order octets of SHA-256 over the key's COER encoding as SymmetricEncryptionKey, i.e. 0x80 || key
    const HashedId8 expected { 0x56, 0x44, 0x80, 0xde, 0x22, 0xaf, 0xf3, 0x63 };
    EXPECT_EQ(expected, v3::psk_recipient_id(*crypto, fips_key));
}

class EncryptedDataRecipientV3 : public EncryptedDataV3
{
protected:
    // certificate of a recipient with the given encryption key, none if absent
    v3::Certificate recipient(const PublicKey* encryption_key)
    {
        v3::Certificate certificate =
            v3::make_test_authorization_ticket(compress(test_public_key(KeyType::NistP256)), Clock::time_point {});
        if (encryption_key) {
            certificate->toBeSigned.encryptionKey = asn1::allocate<v3::asn1::PublicEncryptionKey>();
            EXPECT_TRUE(v3::assign(*certificate->toBeSigned.encryptionKey, *encryption_key));
        }
        return certificate;
    }

    std::unique_ptr<SecurityModule> security = create_test_security_module();
};

TEST_F(EncryptedDataRecipientV3, encrypts_for_recipient_certificate)
{
    const PublicKey encryption_key = compress(test_public_key(KeyType::NistP256, 1));
    const v3::Certificate certificate = recipient(&encryption_key);
    const expected<v3::EncryptedData> data =
        v3::encrypt_for_recipient(*security, *crypto, key, certificate, create_byte_view(plaintext));
    ASSERT_TRUE(data.has_value());

    EXPECT_TRUE(data->is_encrypted());
    const auto& encrypted = (*data)->content->choice.encryptedData;
    EXPECT_EQ(Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm, encrypted.ciphertext.present);
    ASSERT_EQ(1, encrypted.recipients.list.count);
    const v3::asn1::RecipientInfo& info = *encrypted.recipients.list.array[0];
    ASSERT_EQ(Vanetza_Security2_RecipientInfo_PR_certRecipInfo, info.present);
    EXPECT_TRUE(info.choice.certRecipInfo.recipientId == certificate.calculate_digest(*crypto));
    EXPECT_EQ(Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesNistP256, info.choice.certRecipInfo.encKey.present);
}

TEST_F(EncryptedDataRecipientV3, rejects_recipient_without_encryption_key)
{
    EXPECT_EQ(v3::EncryptedDataError::MissingRecipientKey,
        v3::encrypt_for_recipient(*security, *crypto, key, recipient(nullptr), create_byte_view(plaintext)).error());
}
