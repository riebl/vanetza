#include <gtest/gtest.h>
#include <vanetza/common/hexstring.hpp>

using namespace vanetza;

TEST(HexString, encode_lower_and_upper_case)
{
    const ByteBuffer buffer { 0x00, 0x0f, 0xa5, 0xff };
    EXPECT_EQ("000fa5ff", hexstring_lower(buffer));
    EXPECT_EQ("000FA5FF", hexstring_upper(buffer));
    EXPECT_EQ("", hexstring_lower(ByteBuffer {}));
}

TEST(HexString, encode_pointer_and_array)
{
    const std::uint8_t bytes[] { 0xde, 0xad, 0xbe, 0xef };
    EXPECT_EQ("deadbeef", hexstring_lower(bytes, sizeof(bytes)));
    const std::array<std::uint8_t, 3> array { 0x01, 0x23, 0xab };
    EXPECT_EQ("0123AB", hexstring_upper(array));
}

TEST(HexString, is_valid_accepts_hex_of_any_case)
{
    EXPECT_TRUE(is_valid_hexstring("00"));
    EXPECT_TRUE(is_valid_hexstring("DEADBEEF"));
    EXPECT_TRUE(is_valid_hexstring("deadbeef"));
    EXPECT_TRUE(is_valid_hexstring("0123456789abcdefABCDEF"));
}

TEST(HexString, is_valid_rejects_empty_odd_and_non_hex)
{
    EXPECT_FALSE(is_valid_hexstring(""));
    EXPECT_FALSE(is_valid_hexstring("0"));
    EXPECT_FALSE(is_valid_hexstring("abc"));
    EXPECT_FALSE(is_valid_hexstring("0g"));
    EXPECT_FALSE(is_valid_hexstring("12 34"));
    EXPECT_FALSE(is_valid_hexstring("0x12"));
}

TEST(HexString, parse_decodes_any_case)
{
    const boost::optional<ByteBuffer> octets = parse_hexstring("DEADbeef");
    ASSERT_TRUE(octets);
    EXPECT_EQ((ByteBuffer { 0xde, 0xad, 0xbe, 0xef }), *octets);
    EXPECT_EQ(ByteBuffer {}, parse_hexstring("").value());
}

TEST(HexString, parse_rejects_odd_length_and_non_hex)
{
    EXPECT_FALSE(parse_hexstring("abc"));
    EXPECT_FALSE(parse_hexstring("0g"));
    EXPECT_FALSE(parse_hexstring("0x12"));
}

TEST(HexString, parse_roundtrip)
{
    const ByteBuffer buffer { 0x00, 0x7f, 0x80, 0xff };
    EXPECT_EQ(buffer, parse_hexstring(hexstring_lower(buffer)).value());
    EXPECT_EQ(buffer, parse_hexstring(hexstring_upper(buffer)).value());
}
