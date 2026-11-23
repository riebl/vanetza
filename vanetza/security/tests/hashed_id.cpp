#include <gtest/gtest.h>
#include <vanetza/security/hashed_id.hpp>

using namespace vanetza::security;

namespace
{

const HashedId8 hid8 { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };

} // namespace

TEST(HashedId, from_hexstring)
{
    EXPECT_TRUE(HashedId8::from_hexstring("0123456789ABCDEF") == hid8);
    EXPECT_TRUE(HashedId8::from_hexstring("0123456789abcdef") == hid8);
    EXPECT_FALSE(HashedId8::from_hexstring("0123456789ABCD"));
    EXPECT_FALSE(HashedId8::from_hexstring("0123456789ABCDEF00"));
    EXPECT_FALSE(HashedId8::from_hexstring("0123456789ABCDEG"));
    EXPECT_FALSE(HashedId8::from_hexstring(""));
}

TEST(HashedId, to_string)
{
    EXPECT_EQ("0123456789abcdef", to_string(hid8));
    EXPECT_EQ("abcdef", to_string(truncate(hid8)));
}

TEST(HashedId, truncate)
{
    const HashedId3 expected { 0xab, 0xcd, 0xef };
    EXPECT_EQ(expected, truncate(hid8));
}
