#include <vanetza/security/key_reference.hpp>
#include <gtest/gtest.h>

using vanetza::security::KeyReference;

TEST(KeyReference, references_with_same_data_are_equal)
{
    const KeyReference a { { 0x01, 0x02 } };
    const KeyReference b { { 0x01, 0x02 } };
    EXPECT_TRUE(a == b);
    EXPECT_FALSE(a != b);
}

TEST(KeyReference, references_with_different_data_are_unequal)
{
    const KeyReference a { { 0x01, 0x02 } };
    EXPECT_NE(a, (KeyReference { { 0x01, 0x03 } }));
    EXPECT_NE(a, (KeyReference { { 0x01 } }));
    EXPECT_NE(a, KeyReference {});
}
