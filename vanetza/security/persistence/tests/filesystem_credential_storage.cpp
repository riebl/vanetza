#include <vanetza/security/credential_storage.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <vanetza/security/persistence/filesystem_credential_storage.hpp>
#include <vanetza/security/persistence/private_key.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <gtest/gtest.h>
#include <fstream>
#include <set>
#include <vector>

using namespace vanetza::security::persistence;
using vanetza::security::CredentialStorage;
using vanetza::security::EcKeyPair;
using vanetza::security::KeyCompression;
using vanetza::security::KeyType;
using vanetza::security::PrivateKey;
using vanetza::security::PublicKey;

// storage reports a key not being stored by KeyNotFound
static bool is_not_found(const vanetza::expected<PrivateKey>& fetched)
{
    return !fetched && fetched.error() == vanetza::security::SecurityModuleError::KeyNotFound;
}

static const std::string privKeyPem =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIHlpKyVDNCQ2x5IFeBelQyyvANI8iTFIoCTfNARm1LVxoAoGCCqGSM49\n"
    "AwEHoUQDQgAEvfkk5CcwIqP29fGu9n6kXmojUpV2xUlnM2BwJMoYmiVU7lF9p7tu\n"
    "+KUbGlhPaYLN0UZ13KQTmi3gV3aLolyXUw==\n"
    "-----END EC PRIVATE KEY-----";

static const vanetza::ByteBuffer privKeyRaw = {
    0x18, 0xab, 0x8e, 0xcd, 0xf6, 0x5f, 0xb8, 0x06,
    0x3b, 0x24, 0xe5, 0xd6, 0x77, 0xf9, 0x47, 0x6a,
    0xd6, 0xef, 0x7b, 0x54, 0x0b, 0x8f, 0x2a, 0x15,
    0xe0, 0x09, 0x7c, 0x23, 0xe9, 0xf2, 0x73, 0x11
};

static const vanetza::ByteBuffer pubKeyRawX = {
    0x54, 0x80, 0xd4, 0x56, 0x9e, 0x50, 0x4d, 0x8e,
    0x1a, 0x14, 0xcc, 0x0e, 0xd7, 0xea, 0xd0, 0xcf,
    0x13, 0x49, 0xb8, 0x84, 0xa9, 0xb7, 0x9b, 0xe5,
    0x2f, 0x4a, 0x4c, 0xe1, 0x62, 0xa3, 0x75, 0xe4
};

static const vanetza::ByteBuffer pubKeyRawY = {
    0x95, 0x01, 0x22, 0x47, 0xb5, 0x7a, 0x32, 0xc0,
    0xd9, 0x3c, 0x61, 0x00, 0xd7, 0xe6, 0x7e, 0xe9,
    0x24, 0xe1, 0x40, 0x84, 0x77, 0x12, 0x7e, 0xa6,
    0x9f, 0x23, 0x7b, 0xda, 0x40, 0xd9, 0x09, 0x32
};

class FilesystemCredentialStorageTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root = vanetza::security::persistence::create_unique_test_directory("pki_unit_test_credentials");
    }

    void TearDown() override
    {
        std::filesystem::remove_all(root);
    }

    std::filesystem::path root;
};

TEST_F(FilesystemCredentialStorageTest, store_and_fetch)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    PublicKey pub;
    pub.type = KeyType::BrainpoolP256r1;
    pub.compression = KeyCompression::NoCompression;
    pub.x = pubKeyRawX;
    pub.y = pubKeyRawY;

    PrivateKey priv;
    priv.key = privKeyRaw;
    priv.type = KeyType::BrainpoolP256r1;

    const std::string filename = "025480D4569E504D8E1A14CC0ED7EAD0CF1349B884A9B79BE52F4A4CE162A375E4.pem";
    std::filesystem::remove(root / filename);
    EXPECT_FALSE(std::filesystem::is_regular_file(root / filename));
    EXPECT_TRUE(is_not_found(storage.fetch(pub)));
    ASSERT_FALSE(storage.store(pub, priv));
    vanetza::expected<PrivateKey> fetched = storage.fetch(pub);
    ASSERT_TRUE(fetched);
    EXPECT_EQ(priv.type, fetched->type);
    EXPECT_EQ(priv.key, fetched->key);
    EXPECT_TRUE(std::filesystem::is_regular_file(root / filename));
}

namespace
{

class ScalarCollector : public CredentialStorage::Visitor
{
public:
    void visit(const PrivateKey& key) override
    {
        scalars.insert(key.key);
    }

    std::set<vanetza::ByteBuffer> scalars;
};

} // namespace

TEST_F(FilesystemCredentialStorageTest, visit_yields_stored_private_keys_only)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    const EcKeyPair p256 = test_key_pair(KeyType::NistP256);
    const EcKeyPair bp384 = test_key_pair(KeyType::BrainpoolP384r1);
    ASSERT_FALSE(storage.store(p256.public_key, p256.private_key));
    ASSERT_FALSE(storage.store(bp384.public_key, bp384.private_key));

    // decoys that must not be visited
    std::ofstream(root / "030000000000000000000000000000000000000000000000000000000000000000.pem").put('x'); // no key
    std::ofstream(root / "ignore.txt").put('x'); // wrong extension
    std::ofstream(root / "garbage.pem").put('x'); // wrong stem format
    std::ofstream(root / "025480D4569E504D8E1A14CC0ED7EAD0CF1349B884A9B79BE52F4A4CE162A375.pem")
        .put('x'); // 64 chars (one short)
    std::filesystem::create_directory(root / "subdir");

    ScalarCollector collector;
    ASSERT_EQ(std::error_code(), storage.visit(collector));
    EXPECT_EQ((std::set<vanetza::ByteBuffer> { p256.private_key.key, bp384.private_key.key }), collector.scalars);
}

TEST_F(FilesystemCredentialStorageTest, visit_on_empty_directory)
{
    std::filesystem::create_directories(root);
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    ScalarCollector collector;
    ASSERT_EQ(std::error_code(), storage.visit(collector));
    EXPECT_TRUE(collector.scalars.empty());
}

TEST_F(FilesystemCredentialStorageTest, discard_of_unknown_key_is_not_found)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    const EcKeyPair keys = test_key_pair(KeyType::NistP256);
    const PublicKey& pub = keys.public_key;
    ASSERT_FALSE(storage.store(pub, keys.private_key));

    EXPECT_FALSE(storage.discard(pub));
    EXPECT_TRUE(is_not_found(storage.fetch(pub)));
    EXPECT_EQ(vanetza::security::SecurityModuleError::KeyNotFound, storage.discard(pub));
}

TEST_F(FilesystemCredentialStorageTest, unreadable_key_file_is_error)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    const PublicKey pub = test_public_key(KeyType::NistP256);
    std::ofstream(root / (vanetza::security::canonical_hexstring(pub) + ".pem")) << "no PEM content";

    vanetza::expected<PrivateKey> fetched = storage.fetch(pub);
    ASSERT_TRUE(fetched.has_error());
    EXPECT_FALSE(is_not_found(fetched));
}

TEST_F(FilesystemCredentialStorageTest, key_file_of_other_key_type_is_malformed_content)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    const PublicKey p256 = test_public_key(KeyType::NistP256);
    ASSERT_FALSE(vanetza::security::persistence::save_private_key_pem(
        root / (vanetza::security::canonical_hexstring(p256) + ".pem"), test_key_pair(KeyType::BrainpoolP256r1)));

    vanetza::expected<PrivateKey> fetched = storage.fetch(p256);
    ASSERT_TRUE(fetched.has_error());
    EXPECT_EQ(vanetza::security::persistence::PersistenceError::MalformedContent, fetched.error());
}

TEST_F(FilesystemCredentialStorageTest, malformed_public_key_is_invalid_argument)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    PublicKey truncated = test_public_key(KeyType::NistP256);
    truncated.x.pop_back();
    EXPECT_EQ(std::errc::invalid_argument, storage.store(truncated, test_key_pair(KeyType::NistP256).private_key));
}

TEST_F(FilesystemCredentialStorageTest, fetch_keeps_leading_zeros)
{
    FilesystemCredentialStorage storage = FilesystemCredentialStorage::open(root).value();
    for (KeyType type : { KeyType::NistP256, KeyType::BrainpoolP256r1, KeyType::BrainpoolP384r1 }) {
        const std::size_t width = vanetza::security::key_length(type);
        PrivateKey priv { type, vanetza::ByteBuffer(width, 0x00) };
        priv.key.back() = 0x01; // scalar 1
        PrivateKey leading_zero { type, vanetza::ByteBuffer(width, 0x5a) };
        leading_zero.key.front() = 0x00;

        // the storage keeps a private key as given, it does not check its public key
        const PublicKey pub = test_public_key(type);
        for (const PrivateKey& key : { priv, leading_zero }) {
            ASSERT_FALSE(storage.store(pub, key));
            vanetza::expected<PrivateKey> fetched = storage.fetch(pub);
            ASSERT_TRUE(fetched);
            EXPECT_EQ(key.type, fetched->type);
            EXPECT_EQ(key.key, fetched->key);
        }
    }
}
