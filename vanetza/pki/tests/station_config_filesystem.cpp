#include <vanetza/pki/station_config_filesystem.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <gtest/gtest.h>
#include <fstream>

using namespace vanetza::pki;
using vanetza::security::KeyType;
using vanetza::security::PublicKey;

class StationConfigurationFilesystemTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root = vanetza::security::persistence::create_unique_test_directory("pki_unit_test_station_config");
    }

    void TearDown() override
    {
        std::filesystem::remove_all(root);
    }

    std::filesystem::path root;
};

TEST_F(StationConfigurationFilesystemTest, canonical_key_is_unset_initially)
{
    StationConfigurationFilesystem station = StationConfigurationFilesystem::open(root).value();
    EXPECT_FALSE(station.get_canonical_key());
}

TEST_F(StationConfigurationFilesystemTest, canonical_key_round_trips_with_key_type)
{
    // compressed keys of NistP256 and BrainpoolP256r1 have equal length, thus the type has to be preserved
    for (KeyType type : { KeyType::NistP256, KeyType::BrainpoolP256r1, KeyType::BrainpoolP384r1 }) {
        SCOPED_TRACE(key_type_name(type));
        const PublicKey key = test_public_key(type);
        EXPECT_FALSE(StationConfigurationFilesystem::open(root).value().set_canonical_key(key));

        auto loaded = StationConfigurationFilesystem::open(root).value().get_canonical_key();
        ASSERT_TRUE(loaded);
        EXPECT_EQ(type, loaded->type);
        EXPECT_EQ(vanetza::security::canonical_hexstring(key), vanetza::security::canonical_hexstring(*loaded));
    }
}

TEST_F(StationConfigurationFilesystemTest, unreadable_canonical_key_is_no_key)
{
    std::ofstream(root / "canonical.key") << "NistP256 0287B2921E751D320F90CAD8BB67161EFD26659A4B3D66BA7CCC2FF4843283C704";
    EXPECT_FALSE(StationConfigurationFilesystem::open(root).value().get_canonical_key());
}
