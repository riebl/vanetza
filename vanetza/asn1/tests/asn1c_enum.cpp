#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_enum.hpp>

using namespace vanetza::asn1;

namespace
{

enum Color { Red = 0, Green = 1 };
using ColorCode = asn1c_enum<Color>;

} // namespace

TEST(Asn1cEnum, compares_with_wrapped_and_generated_enum)
{
    constexpr ColorCode green { Green };
    static_assert(green == ColorCode { Green }, "equal wrappers");
    static_assert(green != ColorCode { Red }, "unequal wrappers");
    static_assert(green == Green && Green == green, "equal to generated enum");
    static_assert(green != Red && Red != green, "unequal to generated enum");
    EXPECT_EQ(Red, ColorCode {}.value);
}
