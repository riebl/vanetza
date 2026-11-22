#include <vanetza/security/memory_credential_storage.hpp>
#include <gtest/gtest.h>
#include <functional>
#include <set>
#include <stdexcept>
#include <string>

using vanetza::ByteBuffer;
using vanetza::expected;
using namespace vanetza::security;

namespace
{

PublicKey make_public_key(std::uint8_t x, KeyCompression compression)
{
    PublicKey key;
    key.type = KeyType::NistP256;
    key.compression = compression;
    key.x.assign(32, x);
    return key;
}

PrivateKey make_private_key(std::uint8_t scalar)
{
    return PrivateKey { KeyType::NistP256, ByteBuffer(32, scalar) };
}

// storage reports a key not being stored by KeyNotFound
bool is_not_found(const expected<PrivateKey>& fetched)
{
    return !fetched && fetched.error() == SecurityModuleError::KeyNotFound;
}

class ScalarCollector : public CredentialStorage::Visitor
{
public:
    void visit(const PrivateKey& key) override { scalars.insert(key.key); }

    std::set<ByteBuffer> scalars;
};

class ModifyingVisitor : public CredentialStorage::Visitor
{
public:
    explicit ModifyingVisitor(std::function<void()> modify) : m_modify(std::move(modify)) {}

    void visit(const PrivateKey&) override { m_modify(); }

private:
    std::function<void()> m_modify;
};

} // namespace

class MemoryCredentialStorageTest : public ::testing::Test
{
protected:
    MemoryCredentialStorage storage;
    const PublicKey pub_a = make_public_key(0x11, KeyCompression::Y0);
    const PrivateKey priv_a = make_private_key(0xA1);
    const PublicKey pub_b = make_public_key(0x22, KeyCompression::Y1);
    const PrivateKey priv_b = make_private_key(0xB2);
};

TEST_F(MemoryCredentialStorageTest, fetches_stored_private_keys)
{
    ASSERT_FALSE(storage.store(pub_a, priv_a));
    ASSERT_FALSE(storage.store(pub_b, priv_b));

    expected<PrivateKey> fetched_a = storage.fetch(pub_a);
    ASSERT_TRUE(fetched_a);
    EXPECT_EQ(priv_a.type, fetched_a->type);
    EXPECT_EQ(priv_a.key, fetched_a->key);

    expected<PrivateKey> fetched_b = storage.fetch(pub_b);
    ASSERT_TRUE(fetched_b);
    EXPECT_EQ(priv_b.key, fetched_b->key);
}

TEST_F(MemoryCredentialStorageTest, fetch_of_unknown_key_is_not_found)
{
    ASSERT_FALSE(storage.store(pub_a, priv_a));
    EXPECT_TRUE(is_not_found(storage.fetch(pub_b)));
}

TEST_F(MemoryCredentialStorageTest, fetch_ignores_compression_form_of_public_key)
{
    PublicKey uncompressed = make_public_key(0x33, KeyCompression::NoCompression);
    uncompressed.y.assign(32, 0x44); // even y matches Y0
    ASSERT_FALSE(storage.store(uncompressed, priv_a));

    expected<PrivateKey> fetched = storage.fetch(make_public_key(0x33, KeyCompression::Y0));
    ASSERT_TRUE(fetched);
    EXPECT_EQ(priv_a.key, fetched->key);
}

TEST_F(MemoryCredentialStorageTest, malformed_public_key_is_invalid_argument)
{
    PublicKey truncated = make_public_key(0x11, KeyCompression::Y0);
    truncated.x.pop_back();
    EXPECT_EQ(std::errc::invalid_argument, storage.store(truncated, priv_a));

    // malformed keys must not share a stored credential
    PublicKey uncompressed_without_y = make_public_key(0x22, KeyCompression::NoCompression);
    EXPECT_TRUE(is_not_found(storage.fetch(uncompressed_without_y)));
}

TEST_F(MemoryCredentialStorageTest, discard_of_unknown_key_is_not_found)
{
    ASSERT_FALSE(storage.store(pub_a, priv_a));
    ASSERT_FALSE(storage.store(pub_b, priv_b));

    EXPECT_FALSE(storage.discard(pub_a));
    EXPECT_TRUE(is_not_found(storage.fetch(pub_a)));
    EXPECT_TRUE(storage.fetch(pub_b));
    EXPECT_EQ(SecurityModuleError::KeyNotFound, storage.discard(pub_a));
}

TEST_F(MemoryCredentialStorageTest, visit_yields_stored_private_keys)
{
    ASSERT_FALSE(storage.store(pub_a, priv_a));
    ASSERT_FALSE(storage.store(pub_b, priv_b));

    ScalarCollector collector;
    ASSERT_EQ(std::error_code(), storage.visit(collector));
    EXPECT_EQ((std::set<ByteBuffer> { priv_a.key, priv_b.key }), collector.scalars);
}

TEST_F(MemoryCredentialStorageTest, modifying_while_visiting_is_logic_error)
{
    ASSERT_FALSE(storage.store(pub_a, priv_a));

    ModifyingVisitor storing([this]() { storage.store(pub_b, priv_b); });
    EXPECT_THROW(storage.visit(storing), std::logic_error);

    ModifyingVisitor discarding([this]() { EXPECT_FALSE(storage.discard(pub_b)); });
    EXPECT_THROW(storage.visit(discarding), std::logic_error);
}
