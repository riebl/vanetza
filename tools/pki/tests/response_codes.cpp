#include "keys.hpp"
#include "response_codes.hpp"
#include <vanetza/pki/tests/stub_certificate.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <gtest/gtest.h>
#include <chrono>

using namespace vanetza::pki;
using vanetza::Clock;

namespace
{

const Clock::time_point now { std::chrono::seconds(1'000'000'000) };

Certificate ec_valid_until(Clock::time_point end)
{
    const PublicKey key = compress(test_public_key(KeyType::NistP256));
    return build_stub_certificate(key, nullptr, end - std::chrono::hours(1), std::chrono::hours(1));
}

} // namespace

TEST(ExpiredEcNote, expired_ec_is_noted_as_possible_cause)
{
    auto note = expired_ec_note(ec_valid_until(now - std::chrono::hours(1)), now);
    ASSERT_TRUE(note);
    EXPECT_NE(std::string::npos, note->find("EC expired"));
    EXPECT_NE(std::string::npos, note->find("pki enrolment initial --force"));
}

TEST(ExpiredEcNote, valid_ec_is_not_noted)
{
    EXPECT_FALSE(expired_ec_note(ec_valid_until(now + std::chrono::hours(1)), now));
    EXPECT_FALSE(expired_ec_note(ec_valid_until(now), now));
}
