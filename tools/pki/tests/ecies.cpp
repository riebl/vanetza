#include "encrypted_data.hpp"
#include "keys.hpp"
#include "openssl_ecdh.hpp"
#include <vanetza/common/hexstring.hpp>
#include <vanetza/pki/tests/stub_certificate.hpp>
#include <vanetza/security/ecies.hpp>
#include <vanetza/security/tests/printer.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <gtest/gtest.h>

using vanetza::ByteBuffer;
using vanetza::create_byte_view;
using vanetza::expected;
using vanetza::security::Aes128Key;
using vanetza::security::EncryptedSymmetricKey;
using vanetza::security::Sha256Hash;
using namespace vanetza::pki;

TEST(Ecies, key_encryption_with_compressed_y1_key)
{
    // a curve point's x-coordinate also belongs to a curve point with odd y, i.e. it is a valid compressed-y-1 key
    PublicKey compressed = compress(test_public_key(KeyType::NistP256));
    compressed.compression = KeyCompression::Y1;

    std::unique_ptr<SecurityModule> security = vanetza::security::create_test_security_module();
    Sha256Hash info {};
    Aes128Key key {};
    EXPECT_TRUE(security->encrypt_key(compressed, key, info).has_value());
}

// IEEE 1609.2 clause 5.3.5: P1 is the SHA-256 of the recipient certificate in canonical form
TEST(Ecies, recipient_hash_of_canonical_certificate)
{
    const PublicKey key = test_public_key(KeyType::NistP256);
    const Certificate uncompressed = build_stub_certificate(key);
    const Certificate canonical = build_stub_certificate(compress(key));
    ASSERT_FALSE(uncompressed.is_canonical());

    std::unique_ptr<CryptoProvider> crypto = vanetza::security::create_test_crypto_provider();
    const ByteBuffer encoded = canonical.encode();
    const Sha256Hash expected = crypto->calculate_sha256_hash(encoded.data(), encoded.size());
    EXPECT_TRUE(calculate_recipient_hash(*crypto, uncompressed) == expected);
    EXPECT_TRUE(calculate_recipient_hash(*crypto, canonical) == expected);
}

#if defined VANETZA_WITH_OPENSSL

namespace
{

// The recipient derives the shared secret from its private key and the ephemeral public key. The module's wrapped key
// and tag match those of the IEEE-validated security::encrypt_key only if the module used the recipient's public key.
void expect_key_encrypted_for(const PrivateKey& recipient, const PublicKey& recipient_key)
{
    const Aes128Key key {{
        0x91, 0x69, 0x15, 0x5B, 0x08, 0xB0, 0x76, 0x74,
        0xCB, 0xAD, 0xF7, 0x5F, 0xB4, 0x6A, 0x7B, 0x0D
    }};
    const Sha256Hash info { 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef };
    std::unique_ptr<SecurityModule> security = vanetza::security::create_test_security_module();
    expected<EncryptedSymmetricKey> encrypted = security->encrypt_key(recipient_key, key, info);
    ASSERT_TRUE(encrypted.has_value());

    const PublicKey& ephemeral = encrypted->public_key;
    const ByteBuffer shared_secret = ecdh_shared_secret(recipient, ephemeral);
    std::unique_ptr<CryptoProvider> crypto = vanetza::security::create_test_crypto_provider();
    const EncryptedSymmetricKey reference =
        vanetza::security::encrypt_key(*crypto, ephemeral, create_byte_view(shared_secret), key, info).value();
    EXPECT_EQ(reference.wrapped_key, encrypted->wrapped_key);
    EXPECT_EQ(reference.authentication_tag, encrypted->authentication_tag);
}

} // namespace

TEST(Ecies, key_encryption_for_compressed_recipient_key)
{
    for (KeyType type : { KeyType::NistP256, KeyType::BrainpoolP256r1 }) {
        SCOPED_TRACE(type);
        const EcKeyPair recipient = test_key_pair(type);
        expect_key_encrypted_for(recipient.private_key, compress(recipient.public_key));
    }
}

TEST(Ecies, key_encryption_for_uncompressed_recipient_key)
{
    for (KeyType type : { KeyType::NistP256, KeyType::BrainpoolP256r1 }) {
        SCOPED_TRACE(type);
        const EcKeyPair recipient = test_key_pair(type);
        expect_key_encrypted_for(recipient.private_key, recipient.public_key);
    }
}

// x-coordinate as big-endian integer without its leading zero octet, e.g. from OpenSSL's BN_bn2bin
TEST(Ecies, key_encryption_for_recipient_key_with_short_x)
{
    // smallest NIST P-256 private key whose public key's x-coordinate starts with a zero octet
    PrivateKey recipient;
    recipient.type = KeyType::NistP256;
    recipient.key = ByteBuffer(30, 0x00);
    recipient.key.push_back(0x01);
    recipient.key.push_back(0x7B);

    // public key computed by OpenSSL, y is even
    PublicKey recipient_key;
    recipient_key.type = KeyType::NistP256;
    recipient_key.compression = KeyCompression::Y0;
    recipient_key.x = vanetza::parse_hexstring("005543894AF3D00ED7D740ABDBD75C96B06877B787DB5F70EEA78B90A8D7C00A").value();
    recipient_key.x.erase(recipient_key.x.begin());
    expect_key_encrypted_for(recipient, recipient_key);
}

#endif // VANETZA_WITH_OPENSSL
