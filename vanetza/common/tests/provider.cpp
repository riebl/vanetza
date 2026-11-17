#include <gtest/gtest.h>
#include <vanetza/common/provider.hpp>
#include <memory>
#include <string>
#include <type_traits>

using namespace vanetza;

namespace
{

struct Base
{
    virtual ~Base() = default;
};

struct Derived : Base
{
};

auto creates_base = []() { return std::make_unique<Base>(); };
auto creates_derived = []() { return std::make_unique<Derived>(); };
auto creates_int = []() { return 42; };
auto creates_string = []() { return std::make_unique<std::string>(); };
auto creates_shared = []() { return std::make_shared<Base>(); };
auto takes_argument = [](int) { return std::make_unique<Base>(); };

} // namespace

// callables creating a Base without arguments are accepted
static_assert(std::is_constructible<Provider<Base>, decltype(creates_base)>::value, "creator of T is accepted");
static_assert(std::is_constructible<Provider<Base>, decltype(creates_derived)>::value, "creator of derived type is accepted");
static_assert(std::is_convertible<decltype(creates_derived), Provider<Base>>::value, "creator converts implicitly");

// anything else is rejected at overload resolution
static_assert(!std::is_constructible<Provider<Base>, decltype(creates_int)>::value, "creator of no pointer is rejected");
static_assert(!std::is_constructible<Provider<Base>, decltype(creates_string)>::value, "creator of unrelated type is rejected");
static_assert(!std::is_constructible<Provider<Base>, decltype(creates_shared)>::value, "creator of shared ownership is rejected");
static_assert(!std::is_constructible<Provider<Base>, decltype(takes_argument)>::value, "creator with arguments is rejected");
static_assert(!std::is_constructible<Provider<Base>, int>::value, "non-callable is rejected");

TEST(Provider, empty_provider_creates_nothing)
{
    Provider<Base> provider;
    EXPECT_EQ(nullptr, provider.create());
}

TEST(Provider, creator_is_invoked_on_create_only)
{
    unsigned invocations = 0;
    Provider<Base> provider { [&invocations]() {
        ++invocations;
        return std::make_unique<Derived>();
    } };
    EXPECT_EQ(0, invocations);

    EXPECT_NE(nullptr, provider.create());
    EXPECT_NE(nullptr, provider.create());
    EXPECT_EQ(2, invocations);
}

TEST(Provider, copy_shares_creator)
{
    unsigned invocations = 0;
    Provider<Base> provider { [&invocations]() {
        ++invocations;
        return std::make_unique<Base>();
    } };
    Provider<Base> copy { provider }; // non-const lvalue, copy constructor applies

    EXPECT_NE(nullptr, copy.create());
    EXPECT_EQ(1, invocations);
    EXPECT_EQ(nullptr, Provider<Base> { Provider<Base> {} }.create());
}
