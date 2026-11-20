#include <gtest/gtest.h>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/v3/asn1_conversions.hpp>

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

TEST(HashedId, create_from_octet_string)
{
    OCTET_STRING_t octets {};
    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()), hid8.octets.size()));
    EXPECT_EQ(hid8, create_hashed_id8(octets));

    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()) + 5, 3));
    EXPECT_EQ(truncate(hid8), create_hashed_id3(octets));
    ASN_STRUCT_RESET(asn_DEF_OCTET_STRING, &octets);
}

TEST(HashedId, create_from_octet_string_of_wrong_size)
{
    OCTET_STRING_t octets {};
    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()), 3));
    // programming error: asserted in debug builds, zero-filled otherwise
    const HashedId8 expected { 0x01, 0x23, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00 };
    EXPECT_DEBUG_DEATH(EXPECT_EQ(expected, create_hashed_id8(octets)), "");
    ASN_STRUCT_RESET(asn_DEF_OCTET_STRING, &octets);
}
