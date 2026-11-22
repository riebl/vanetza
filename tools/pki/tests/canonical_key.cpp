#include "canonical_key.hpp"
#include "exception.hpp"
#include <vanetza/pki/tests/stub_station_configuration.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/signing_key_export.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <gtest/gtest.h>
#include <memory>

using namespace vanetza::pki;
using vanetza::security::canonical_hexstring;

class CanonicalKeyTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        cfg.security = vanetza::security::create_test_security_module();
        cfg.station = std::make_shared<StubStationConfiguration>();
    }

    bool held_by_module(const PublicKey& key)
    {
        return cfg.security->find_signing_key(key).has_value();
    }

    std::string station_key_hex()
    {
        auto key = cfg.station->get_canonical_key();
        return key ? canonical_hexstring(*key) : std::string();
    }

    MainConfig cfg;
};

TEST_F(CanonicalKeyTest, created_key_is_held_by_module_and_station)
{
    const PublicKey key = create_canonical_key(cfg, KeyType::NistP256, false);
    EXPECT_EQ(KeyType::NistP256, key.type);
    EXPECT_TRUE(held_by_module(key));
    EXPECT_EQ(canonical_hexstring(key), station_key_hex());
}

TEST_F(CanonicalKeyTest, creation_refuses_replacement_unless_forced)
{
    const PublicKey first = create_canonical_key(cfg, KeyType::BrainpoolP256r1, false);
    EXPECT_THROW(create_canonical_key(cfg, KeyType::BrainpoolP256r1, false), UsageError);
    EXPECT_EQ(canonical_hexstring(first), station_key_hex());

    const PublicKey second = create_canonical_key(cfg, KeyType::BrainpoolP256r1, true);
    EXPECT_EQ(canonical_hexstring(second), station_key_hex());
    EXPECT_TRUE(held_by_module(first)) << "replaced canonical key stays in module";
    EXPECT_TRUE(held_by_module(second));
}

TEST_F(CanonicalKeyTest, imported_key_is_held_by_module_and_station)
{
    const EcKeyPair keys = test_key_pair(KeyType::BrainpoolP384r1);
    const PublicKey key = import_canonical_key(cfg, keys, false);
    EXPECT_EQ(canonical_hexstring(keys.public_key), canonical_hexstring(key));
    EXPECT_TRUE(held_by_module(key));
    EXPECT_EQ(canonical_hexstring(key), station_key_hex());
}

TEST_F(CanonicalKeyTest, importing_current_canonical_key_again_is_no_replacement)
{
    const EcKeyPair keys = test_key_pair(KeyType::NistP256);
    const PublicKey key = import_canonical_key(cfg, keys, false);
    EXPECT_NO_THROW(import_canonical_key(cfg, keys, false));
    EXPECT_TRUE(held_by_module(key));
    EXPECT_EQ(canonical_hexstring(key), station_key_hex());
}

TEST_F(CanonicalKeyTest, importing_restores_lost_canonical_private_key)
{
    const EcKeyPair keys = test_key_pair(KeyType::NistP256);
    const PublicKey key = import_canonical_key(cfg, keys, false);
    ASSERT_TRUE(cfg.security->discard_key(cfg.security->find_signing_key(key).value()));

    import_canonical_key(cfg, keys, false);
    EXPECT_TRUE(held_by_module(key));
}

TEST_F(CanonicalKeyTest, importing_other_key_refuses_replacement_unless_forced)
{
    const PublicKey first = create_canonical_key(cfg, KeyType::NistP256, false);
    const EcKeyPair other = test_key_pair(KeyType::NistP256, 1);
    EXPECT_THROW(import_canonical_key(cfg, other, false), UsageError);
    EXPECT_EQ(canonical_hexstring(first), station_key_hex());
    EXPECT_FALSE(held_by_module(other.public_key));

    const PublicKey second = import_canonical_key(cfg, other, true);
    EXPECT_EQ(canonical_hexstring(second), station_key_hex());
    EXPECT_TRUE(held_by_module(first)) << "replaced canonical key stays in module";
}

TEST_F(CanonicalKeyTest, imported_public_key_has_to_belong_to_private_key)
{
    EcKeyPair mismatch = test_key_pair(KeyType::NistP256, 2);
    mismatch.public_key = test_public_key(KeyType::NistP256, 3);

    EXPECT_THROW(import_canonical_key(cfg, mismatch, false), UsageError);
    EXPECT_FALSE(cfg.station->get_canonical_key());
    EXPECT_FALSE(held_by_module(test_public_key(KeyType::NistP256, 2))) << "imported key is discarded again";
}

TEST_F(CanonicalKeyTest, found_private_key_belongs_to_canonical_key)
{
    const PublicKey key = create_canonical_key(cfg, KeyType::NistP256, false);
    const KeyReference reference = find_canonical_private_key(cfg);
    EXPECT_EQ(canonical_hexstring(key), canonical_hexstring(cfg.security->public_key(reference).value()));
}

TEST_F(CanonicalKeyTest, lost_private_key_is_restorable_by_importing_module)
{
    EXPECT_THROW(find_canonical_private_key(cfg), UsageError);

    const PublicKey key = create_canonical_key(cfg, KeyType::NistP256, false);
    ASSERT_TRUE(cfg.security->discard_key(cfg.security->find_signing_key(key).value()));
    try {
        find_canonical_private_key(cfg);
        FAIL() << "lost canonical private key is found";
    } catch (const UsageError& e) {
        EXPECT_NE(std::string::npos, e.remedy().find("pki key import"));
        EXPECT_NE(std::string::npos, e.remedy().find("pki key generate --force"));
    }
}

TEST_F(CanonicalKeyTest, exported_key_is_canonical_private_key)
{
    if (!can_export_keys(cfg)) {
        GTEST_SKIP() << "security module cannot export keys";
    }
    const EcKeyPair keys = test_key_pair(KeyType::BrainpoolP256r1);
    import_canonical_key(cfg, keys, false);

    const PrivateKey exported = export_canonical_private_key(cfg);
    EXPECT_EQ(keys.private_key.type, exported.type);
    EXPECT_EQ(keys.private_key.key, exported.key);
}

TEST_F(CanonicalKeyTest, export_requires_canonical_key_held_by_module)
{
    if (!can_export_keys(cfg)) {
        GTEST_SKIP() << "security module cannot export keys";
    }
    EXPECT_THROW(export_canonical_private_key(cfg), UsageError);

    const PublicKey key = create_canonical_key(cfg, KeyType::NistP256, false);
    ASSERT_TRUE(cfg.security->discard_key(cfg.security->find_signing_key(key).value()));
    EXPECT_THROW(export_canonical_private_key(cfg), UsageError);
}

TEST_F(CanonicalKeyTest, export_feature_of_module_is_reported)
{
    EXPECT_EQ(dynamic_cast<vanetza::security::SigningKeyExport*>(cfg.security.get()) != nullptr, can_export_keys(cfg));
}
