#include <vanetza/security/v2/tests/check_basic_elements.hpp>

namespace vanetza
{
namespace security
{
namespace v2
{

void check(const Time64WithStandardDeviation& expected, const Time64WithStandardDeviation& actual)
{
    EXPECT_EQ(expected.time64, actual.time64);
    EXPECT_EQ(expected.log_std_dev, actual.log_std_dev);
}

void check(const IntX& expected, const IntX& actual)
{
    EXPECT_EQ(expected, actual);
}

void check(const HashedId3& expected, const HashedId3& actual)
{
    check(expected.octets, actual.octets);
}

void check(const HashedId8& expected, const HashedId8& actual)
{
    check(expected.octets, actual.octets);
}

} // namespace v2
} // namespace security
} // namespace vanetza
