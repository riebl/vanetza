#include <gtest/gtest.h>
#include <vanetza/security/key_type.hpp>

using namespace vanetza::security;

TEST(KeyType, names_map_to_key_types)
{
    for (const auto& entry : key_types_by_name()) {
        EXPECT_EQ(entry.first, key_type_name(entry.second));
    }
    EXPECT_EQ(KeyType::NistP256, key_types_by_name().at("NistP256"));
}

TEST(KeyType, unspecified_key_type_has_name)
{
    EXPECT_EQ("Unspecified", key_type_name(KeyType::Unspecified));
    EXPECT_EQ(0u, key_types_by_name().count("Unspecified"));
}
