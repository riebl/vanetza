#include <gtest/gtest.h>
#include <vanetza/security/scoped_key_pair.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <memory>

using vanetza::expected;
using namespace vanetza::security;

class ScopedKeyPairTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        key = security->create_signing_key(KeyType::NistP256).value();
        public_key = security->public_key(key).value();
    }

    std::unique_ptr<SecurityModule> security = create_test_security_module();
    KeyReference key;
    PublicKey public_key;
};

TEST_F(ScopedKeyPairTest, key_is_discarded_at_end_of_scope)
{
    auto scoped = std::make_unique<ScopedKeyPair>(*security, key);
    scoped.reset();
    expected<KeyReference> found = security->find_signing_key(public_key);
    ASSERT_TRUE(found.has_error());
    EXPECT_EQ(SecurityModuleError::KeyNotFound, found.error());
}

TEST_F(ScopedKeyPairTest, committed_key_is_kept)
{
    auto scoped = std::make_unique<ScopedKeyPair>(*security, key);
    EXPECT_EQ(key.data, scoped->reference().data);
    scoped->commit();
    scoped.reset();
    EXPECT_TRUE(security->find_signing_key(public_key).has_value());
}
