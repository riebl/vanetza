#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include <vanetza/asn1/support/asn_application.h>
#include <vanetza/asn1/support/oer_decoder.h>
#include VANETZA_ASN1_SECURITY_HEADER(HeaderInfo.h)

// Decoders skip open types of unknown extension additions, i.e. length determinant and contents.

TEST(OerDecoder, open_type_skip_short_length)
{
    const vanetza::ByteBuffer buffer { 0x03, 0xaa, 0xbb, 0xcc, 0xff };
    EXPECT_EQ(4, oer_open_type_skip(buffer.data(), buffer.size()));
}

TEST(OerDecoder, open_type_skip_long_length)
{
    vanetza::ByteBuffer buffer { 0x81, 0x80 };
    buffer.resize(buffer.size() + 0x80, 0xaa);
    EXPECT_EQ(130, oer_open_type_skip(buffer.data(), buffer.size()));
}

TEST(OerDecoder, open_type_skip_empty_contents)
{
    const vanetza::ByteBuffer buffer { 0x00, 0xff };
    EXPECT_EQ(1, oer_open_type_skip(buffer.data(), buffer.size()));
}

TEST(OerDecoder, open_type_skip_incomplete)
{
    const vanetza::ByteBuffer contents { 0x03, 0xaa, 0xbb };
    EXPECT_EQ(0, oer_open_type_skip(contents.data(), contents.size()));
    const vanetza::ByteBuffer length { 0x82, 0x01 };
    EXPECT_EQ(0, oer_open_type_skip(length.data(), length.size()));
    EXPECT_EQ(0, oer_open_type_skip(nullptr, 0));
}

TEST(OerDecoder, open_type_skip_unrepresentable_length)
{
    const vanetza::ByteBuffer buffer { 0x89, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    EXPECT_EQ(-1, oer_open_type_skip(buffer.data(), buffer.size()));
}

TEST(OerDecoder, unknown_extension_is_skipped)
{
    // HeaderInfo with psid 36 and an (artificial) extension addition at index 15
    const vanetza::ByteBuffer buffer {
        0x80, // preamble: extensions present, no optional root components
        0x01, 0x24, // psid
        0x03, 0x00, 0x00, 0x01, // presence bitmap of 16 extension additions
        0x03, 0xaa, 0xbb, 0xcc // open type of unknown extension addition
    };

    void* header = nullptr;
    const asn_dec_rval_t result = oer_decode(nullptr,
        &asn_DEF_Vanetza_Security2_HeaderInfo, &header,
        buffer.data(), buffer.size());
    ASSERT_EQ(RC_OK, result.code);
    EXPECT_EQ(buffer.size(), result.consumed);
    EXPECT_EQ(36, static_cast<Vanetza_Security2_HeaderInfo_t*>(header)->psid);

    // unknown extension additions are not retained
    const vanetza::ByteBuffer reencoded = vanetza::asn1::encode_oer(asn_DEF_Vanetza_Security2_HeaderInfo, header);
    EXPECT_EQ((vanetza::ByteBuffer { 0x00, 0x01, 0x24 }), reencoded);
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_HeaderInfo, header);
}
