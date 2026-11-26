#pragma once

#include <vanetza/pki/tests/openssl_ecdh.hpp>

#if defined VANETZA_WITH_OPENSSL

#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/asn1_types.hpp>
#include <vanetza/security/aes.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/ecies.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/encrypted_data.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <algorithm>
#include <stdexcept>

namespace vanetza
{
namespace pki
{

/**
 * Recover the AES key of encrypted data like its recipient
 *
 * The recipient derives the ECIES shared secret from its private encryption key and the data's ephemeral key,
 * and recovers the AES key from it with the IEEE-validated security::encrypt_key.
 * \param data encrypted data addressed to the recipient's certificate
 * \param recipient_key private encryption key of the recipient
 * \param recipient_certificate certificate of the recipient
 * \return AES key of data
 * \throws std::runtime_error unless the AES key is encrypted for the recipient and decrypts the data's ciphertext
 */
inline security::Aes128Key recover_key(security::CryptoProvider& crypto,
    const DataEncrypted_t& data, const security::PrivateKey& recipient_key,
    const security::v3::CertificateView& recipient_certificate)
{
    if (!data.content || data.content->present != Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData) {
        throw std::runtime_error("data is not encrypted");
    }
    const auto& encrypted_data = data.content->choice.encryptedData;
    const auto& recipients = encrypted_data.recipients;
    if (recipients.list.count != 1 ||
        recipients.list.array[0]->present != Vanetza_Security2_RecipientInfo_PR_certRecipInfo) {
        throw std::runtime_error("data is not addressed to a single certificate");
    }
    const auto& recipient = recipients.list.array[0]->choice.certRecipInfo;
    if (recipient.recipientId != recipient_certificate.calculate_digest(crypto)) {
        throw std::runtime_error("data is addressed to another certificate");
    }

    const asn1::EciesP256EncryptedKey* encrypted_key = nullptr;
    if (recipient.encKey.present == Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesNistP256) {
        encrypted_key = &recipient.encKey.choice.eciesNistP256;
    } else if (recipient.encKey.present == Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesBrainpoolP256r1) {
        encrypted_key = &recipient.encKey.choice.eciesBrainpoolP256r1;
    } else {
        throw std::runtime_error("data has unsupported encrypted key");
    }

    security::PublicKey ephemeral;
    ephemeral.type = recipient_key.type;
    if (encrypted_key->v.present == Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0) {
        ephemeral.compression = security::KeyCompression::Y0;
        ephemeral.x = asn1::to_byte_buffer(encrypted_key->v.choice.compressed_y_0);
    } else if (encrypted_key->v.present == Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1) {
        ephemeral.compression = security::KeyCompression::Y1;
        ephemeral.x = asn1::to_byte_buffer(encrypted_key->v.choice.compressed_y_1);
    } else {
        throw std::runtime_error("data has uncompressed ephemeral key");
    }

    // equals the sender's shared secret from its ephemeral private key and the recipient's public key
    const ByteBuffer shared_secret = ecdh_shared_secret(recipient_key, ephemeral);

    // encrypting an all-zero key reveals the key encryption mask
    const security::Sha256Hash info = security::v3::calculate_recipient_hash(crypto, recipient_certificate).value();
    const security::EncryptedSymmetricKey mask =
        security::encrypt_key(crypto, ephemeral, create_byte_view(shared_secret), security::Aes128Key {}, info).value();
    if (encrypted_key->c.size != mask.wrapped_key.size()) {
        throw std::runtime_error("data has encrypted key of unexpected length");
    }
    security::Aes128Key key;
    for (std::size_t i = 0; i < key.octets.size(); ++i) {
        key.octets[i] = encrypted_key->c.buf[i] ^ mask.wrapped_key[i];
    }

    // authentication tag matches only if the key has been encrypted for the recipient
    const security::EncryptedSymmetricKey expected =
        security::encrypt_key(crypto, ephemeral, create_byte_view(shared_secret), key, info).value();
    if (asn1::create_byte_view(encrypted_key->t) != create_byte_view(expected.authentication_tag.octets)) {
        throw std::runtime_error("data's key is not encrypted for the recipient");
    }

    if (encrypted_data.ciphertext.present != Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm) {
        throw std::runtime_error("data lacks AES-CCM ciphertext");
    }
    const auto& aes_ccm = encrypted_data.ciphertext.choice.aes128ccm;
    security::AesCcmCiphertext ciphertext;
    if (aes_ccm.nonce.size != ciphertext.nonce.size()) {
        throw std::runtime_error("data has AES-CCM nonce of unexpected length");
    }
    std::copy_n(aes_ccm.nonce.buf, ciphertext.nonce.size(), ciphertext.nonce.begin());
    ciphertext.ciphertext = asn1::to_byte_buffer(aes_ccm.ccmCiphertext);
    if (!crypto.decrypt_aes_ccm(key, ciphertext)) {
        throw std::runtime_error("data is not decryptable with its encrypted key");
    }
    return key;
}

} // namespace pki
} // namespace vanetza

#endif // VANETZA_WITH_OPENSSL
