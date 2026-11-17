#include <vanetza/security/persistence/private_key.hpp>
#include <vanetza/security/persistence/tests/temporary_file.hpp>
#include <vanetza/security/tests/serialization.hpp>
#include <gtest/gtest.h>
#include <filesystem>
#include <string>
#include <system_error>

using namespace vanetza;
using namespace vanetza::security;
using namespace vanetza::security::persistence;

namespace
{

// NIST P-256 key pair of scalar 0x11...11, written by OpenSSL as SEC 1 ECPrivateKey
EcKeyPair nist_p256_key_pair()
{
    PublicKey public_key;
    public_key.type = KeyType::NistP256;
    public_key.compression = KeyCompression::NoCompression;
    public_key.x = buffer_from_hexstring("0217E617F0B6443928278F96999E69A23A4F2C152BDF6D6CDF66E5B80282D4ED");
    public_key.y = buffer_from_hexstring("194A7DEBCB97712D2DDA3CA85AA8765A56F45FC758599652F2897C65306E5794");
    return EcKeyPair { PrivateKey { KeyType::NistP256, ByteBuffer(32, 0x11) }, public_key };
}

const std::string nist_p256_sec1_pem =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIBERERERERERERERERERERERERERERERERERERERERERoAoGCCqGSM49\n"
    "AwEHoUQDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dx\n"
    "LS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==\n"
    "-----END EC PRIVATE KEY-----\n";

} // namespace

class PrivateKeyFileTest : public TemporaryFileTest
{
};

TEST_F(PrivateKeyFileTest, load_reverses_save)
{
    const EcKeyPair keys = nist_p256_key_pair();
    ASSERT_FALSE(save_private_key_pem(path, keys));

    expected<EcKeyPair> loaded = load_private_key_pem(path);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message();
    EXPECT_EQ(keys.private_key.type, loaded->private_key.type);
    EXPECT_EQ(keys.private_key.key, loaded->private_key.key);
    EXPECT_EQ(encode_ec_point(keys.public_key), encode_ec_point(loaded->public_key));
}

TEST_F(PrivateKeyFileTest, saved_file_is_pkcs8_accessible_by_owner_only)
{
    ASSERT_FALSE(save_private_key_pem(path, nist_p256_key_pair()));
    const ByteBuffer content = read();
    EXPECT_EQ(0u, std::string(content.begin(), content.end()).find("-----BEGIN PRIVATE KEY-----"));
    const auto owner_only = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
    EXPECT_EQ(owner_only, std::filesystem::status(path).permissions());
}

TEST_F(PrivateKeyFileTest, load_reads_sec1_ec_private_key)
{
    write(nist_p256_sec1_pem);
    expected<EcKeyPair> loaded = load_private_key_pem(path);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message();
    EXPECT_EQ(ByteBuffer(32, 0x11), loaded->private_key.key);
}

TEST_F(PrivateKeyFileTest, loading_other_content_is_malformed_content)
{
    write("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n");
    EXPECT_EQ(PersistenceError::MalformedContent, load_private_key_pem(path).error());

    write("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
    EXPECT_EQ(PersistenceError::MalformedContent, load_private_key_pem(path).error());
}

TEST_F(PrivateKeyFileTest, loading_missing_file_is_no_such_file)
{
    EXPECT_EQ(std::errc::no_such_file_or_directory, load_private_key_pem(missing_path).error());
}

TEST_F(PrivateKeyFileTest, saving_malformed_keys_is_invalid_argument)
{
    EcKeyPair keys = nist_p256_key_pair();
    keys.public_key.type = KeyType::BrainpoolP256r1;
    EXPECT_EQ(std::errc::invalid_argument, save_private_key_pem(path, keys));
}
