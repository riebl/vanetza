#include <gtest/gtest.h>
#include <vanetza/pki/request_hash.hpp>
#include <algorithm>

using namespace vanetza;
using namespace vanetza::pki;

namespace
{

security::Sha256Hash request_digest()
{
    security::Sha256Hash digest;
    for (std::size_t i = 0; i < digest.octets.size(); ++i) {
        digest.octets[i] = static_cast<std::uint8_t>(i);
    }
    return digest;
}

} // namespace

// TS 102 941: requestHash is the leftmost 16 octets of the request's SHA-256 hash
TEST(RequestHash, leftmost_octets_of_request_digest)
{
    const security::Sha256Hash digest = request_digest();
    const RequestHash hash = create_request_hash(digest);
    EXPECT_TRUE(std::equal(hash.octets.begin(), hash.octets.end(), digest.octets.begin()));
}

TEST(RequestHash, compares_octets)
{
    const RequestHash hash = create_request_hash(request_digest());
    RequestHash other = hash;
    EXPECT_EQ(hash, other);
    other.octets.back() ^= 0x01;
    EXPECT_NE(hash, other);
}
