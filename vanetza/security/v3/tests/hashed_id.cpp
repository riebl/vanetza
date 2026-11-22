#include <gtest/gtest.h>
#include <vanetza/security/v3/hashed_id.hpp>
#include <array>

using namespace vanetza::security;

namespace
{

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
