#include <gtest/gtest.h>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/asn1/type_traits.hpp>

using namespace vanetza;
using namespace vanetza::asn1;

class OctetString : public ::testing::Test
{
protected:
    void TearDown() override
    {
        reset(octets);
    }

    OCTET_STRING_t octets {};
};

TEST_F(OctetString, to_byte_buffer)
{
    EXPECT_TRUE(to_byte_buffer(octets).empty());
    assign(octets, ByteBuffer { 0x01, 0x02, 0x03 });
    EXPECT_EQ(ByteBuffer({ 0x01, 0x02, 0x03 }), to_byte_buffer(octets));
}

TEST_F(OctetString, to_string)
{
    EXPECT_TRUE(to_string(octets).empty());
    assign(octets, ByteBuffer { 'u', 'r', 'l' });
    EXPECT_EQ("url", to_string(octets));
}

TEST_F(OctetString, assign_left_padded)
{
    const ByteBuffer bytes { 0xAA, 0xBB };
    EXPECT_TRUE(assign_left_padded(octets, create_byte_view(bytes), 4));
    EXPECT_EQ(ByteBuffer({ 0x00, 0x00, 0xAA, 0xBB }), to_byte_buffer(octets));

    EXPECT_TRUE(assign_left_padded(octets, create_byte_view(bytes), 2));
    EXPECT_EQ(bytes, to_byte_buffer(octets));
}

TEST_F(OctetString, assign_left_padded_rejects_exceeding_bytes)
{
    assign(octets, ByteBuffer { 0x01 });
    const ByteBuffer bytes { 0xAA, 0xBB, 0xCC };
    EXPECT_FALSE(assign_left_padded(octets, create_byte_view(bytes), 2));
    EXPECT_EQ(ByteBuffer({ 0x01 }), to_byte_buffer(octets));
}
