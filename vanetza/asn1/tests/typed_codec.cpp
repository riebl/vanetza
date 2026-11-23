#include <gtest/gtest.h>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/asn1/typed_codec.hpp>

using namespace vanetza;
using namespace vanetza::asn1;

static_assert(has_asn1_type_traits<OCTET_STRING_t>::value, "OCTET STRING has a type descriptor");
static_assert(!has_asn1_type_traits<int>::value, "int is no asn1c type");

class TypedCodec : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, "abc", 3));
    }

    void TearDown() override
    {
        reset(octets);
    }

    OCTET_STRING_t octets {};
};

TEST_F(TypedCodec, per_equals_descriptor_codec)
{
    asn1c_error by_type_error;
    asn1c_error by_descriptor_error;
    const ByteBuffer by_type = encode_per(octets, by_type_error);
    const ByteBuffer by_descriptor = encode_per(asn_DEF_OCTET_STRING, &octets, by_descriptor_error);
    ASSERT_FALSE(by_type_error);
    ASSERT_FALSE(by_descriptor_error);
    EXPECT_EQ(by_descriptor, by_type);
    EXPECT_EQ(by_descriptor.size(), size_per(octets, by_type_error));
}

TEST_F(TypedCodec, oer_equals_descriptor_codec)
{
    asn1c_error by_type_error;
    asn1c_error by_descriptor_error;
    const ByteBuffer by_type = encode_oer(octets, by_type_error);
    const ByteBuffer by_descriptor = encode_oer(asn_DEF_OCTET_STRING, &octets, by_descriptor_error);
    ASSERT_FALSE(by_type_error);
    ASSERT_FALSE(by_descriptor_error);
    EXPECT_EQ(by_descriptor, by_type);
    EXPECT_EQ(by_descriptor.size(), size_oer(octets, by_type_error));
}

TEST_F(TypedCodec, xer_equals_descriptor_codec)
{
    asn1c_error by_type_error;
    asn1c_error by_descriptor_error;
    const ByteBuffer by_type = encode_xer(octets, by_type_error);
    const ByteBuffer by_descriptor = encode_xer(asn_DEF_OCTET_STRING, &octets, by_descriptor_error);
    ASSERT_FALSE(by_type_error);
    ASSERT_FALSE(by_descriptor_error);
    EXPECT_EQ(by_descriptor, by_type);
    EXPECT_EQ(by_descriptor.size(), size_xer(octets, by_type_error));
}

TEST_F(TypedCodec, round_trip)
{
    asn1c_error error;
    const ByteBuffer per = encode_per(octets, error);
    ASSERT_FALSE(error);
    const ByteBuffer oer = encode_oer(octets, error);
    ASSERT_FALSE(error);
    const ByteBuffer xer = encode_xer(octets, error);
    ASSERT_FALSE(error);

    OCTET_STRING_t* by_per = nullptr;
    decode_per(&by_per, per.data(), per.size(), error);
    EXPECT_FALSE(error);
    OCTET_STRING_t* by_oer = nullptr;
    decode_oer(&by_oer, oer.data(), oer.size(), error);
    EXPECT_FALSE(error);
    OCTET_STRING_t* by_xer = nullptr;
    decode_xer(&by_xer, xer.data(), xer.size(), error);
    EXPECT_FALSE(error);

    for (OCTET_STRING_t* decoded : { by_per, by_oer, by_xer }) {
        ASSERT_NE(nullptr, decoded);
        EXPECT_EQ(ByteBuffer({ 'a', 'b', 'c' }), ByteBuffer(decoded->buf, decoded->buf + decoded->size));
        vanetza::asn1::free(asn_DEF_OCTET_STRING, decoded);
    }
}
