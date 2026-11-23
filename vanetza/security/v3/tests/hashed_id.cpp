#include <gtest/gtest.h>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/security/v3/hashed_id.hpp>
#include <array>

using namespace vanetza::security;

namespace
{

const HashedId8 hid8 { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };

// ASN.1 HashedId8 referring to given octets without owning them
Vanetza_Security2_HashedId8_t asn1_view(std::uint8_t* octets, std::size_t size)
{
    Vanetza_Security2_HashedId8_t asn {};
    asn.buf = octets;
    asn.size = size;
    return asn;
}

} // namespace

TEST(HashedIdV3, asn1_equals_identical_octets)
{
    std::array<std::uint8_t, 8> octets { 1, 2, 3, 4, 5, 6, 7, 8 };
    const HashedId8 id { octets };
    const Vanetza_Security2_HashedId8_t asn = asn1_view(octets.data(), octets.size());
    EXPECT_TRUE(asn == id);
    EXPECT_FALSE(asn != id);

    HashedId8 other = id;
    other.octets.back() = 9;
    EXPECT_FALSE(asn == other);
    EXPECT_TRUE(asn != other);
}

TEST(HashedIdV3, asn1_of_other_length_differs)
{
    std::array<std::uint8_t, 8> octets { 1, 2, 3, 4, 5, 6, 7, 8 };
    const HashedId8 id { octets };
    EXPECT_TRUE(asn1_view(octets.data(), 7) != id);
}

TEST(HashedIdV3, asn1_never_equals_missing_digest)
{
    std::array<std::uint8_t, 8> octets { 1, 2, 3, 4, 5, 6, 7, 8 };
    const Vanetza_Security2_HashedId8_t asn = asn1_view(octets.data(), octets.size());
    const boost::optional<HashedId8> missing;
    EXPECT_FALSE(asn == missing);
    EXPECT_TRUE(asn != missing);
    EXPECT_TRUE(asn == boost::optional<HashedId8>(HashedId8 { octets }));
}

TEST(HashedIdV3, create_from_octet_string)
{
    OCTET_STRING_t octets {};
    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()), hid8.octets.size()));
    EXPECT_EQ(hid8, create_hashed_id8(octets));

    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()) + 5, 3));
    EXPECT_EQ(truncate(hid8), create_hashed_id3(octets));
    ASN_STRUCT_RESET(asn_DEF_OCTET_STRING, &octets);
}

TEST(HashedIdV3, create_from_octet_string_of_wrong_size)
{
    OCTET_STRING_t octets {};
    ASSERT_EQ(0, OCTET_STRING_fromBuf(&octets, reinterpret_cast<const char*>(hid8.octets.data()), 3));
    // programming error: asserted in debug builds, zero-filled otherwise
    const HashedId8 expected { 0x01, 0x23, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00 };
    EXPECT_DEBUG_DEATH(EXPECT_EQ(expected, create_hashed_id8(octets)), "");
    ASN_STRUCT_RESET(asn_DEF_OCTET_STRING, &octets);
}
