#include <gtest/gtest.h>
#include <vanetza/di/injected.hpp>
#include <memory>
#include <utility>

using namespace vanetza;

TEST(Injected, empty_injection_holds_nothing)
{
    di::Injected<int> injected;
    EXPECT_FALSE(injected);
    EXPECT_EQ(nullptr, injected.get());
}

TEST(Injected, owned_object_is_accessible)
{
    di::Injected<int> injected { std::make_unique<int>(3) };
    ASSERT_TRUE(injected);
    EXPECT_EQ(3, *injected);
}

TEST(Injected, borrowed_object_is_not_copied)
{
    int existing = 4;
    di::Injected<int> injected { existing };
    EXPECT_EQ(&existing, injected.get());
}

TEST(Injected, moved_injection_keeps_object)
{
    di::Injected<int> injected { std::make_unique<int>(5) };
    int* object = injected.get();
    di::Injected<int> moved { std::move(injected) };
    EXPECT_EQ(object, moved.get());
}
