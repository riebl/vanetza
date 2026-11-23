#include <gtest/gtest.h>
#include <vanetza/pki/request_hash.hpp>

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
TEST(RequestHash, leftmost_octets_match)
{
    const security::Sha256Hash digest = request_digest();
    const ByteBuffer response_hash(digest.octets.begin(), digest.octets.begin() + 16);
    EXPECT_TRUE(check_request_hash(digest, response_hash));
}

TEST(RequestHash, other_octets_mismatch)
{
    const security::Sha256Hash digest = request_digest();
    ByteBuffer response_hash(digest.octets.begin(), digest.octets.begin() + 16);
    response_hash.back() ^= 0x01;
    EXPECT_FALSE(check_request_hash(digest, response_hash));
}

TEST(RequestHash, other_length_mismatches)
{
    const security::Sha256Hash digest = request_digest();
    EXPECT_FALSE(check_request_hash(digest, ByteBuffer(digest.octets.begin(), digest.octets.begin() + 15)));
    EXPECT_FALSE(check_request_hash(digest, ByteBuffer(digest.octets.begin(), digest.octets.end())));
    EXPECT_FALSE(check_request_hash(digest, ByteBuffer {}));
}
