#include <gtest/gtest.h>
#include <vanetza/di/factory.hpp>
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
static_assert(std::is_constructible<di::Factory<Base>, decltype(creates_base)>::value, "creator of T is accepted");
static_assert(std::is_constructible<di::Factory<Base>, decltype(creates_derived)>::value, "creator of derived type is accepted");
static_assert(std::is_convertible<decltype(creates_derived), di::Factory<Base>>::value, "creator converts implicitly");

// anything else is rejected at overload resolution
static_assert(!std::is_constructible<di::Factory<Base>, decltype(creates_int)>::value, "creator of no pointer is rejected");
static_assert(!std::is_constructible<di::Factory<Base>, decltype(creates_string)>::value, "creator of unrelated type is rejected");
static_assert(!std::is_constructible<di::Factory<Base>, decltype(creates_shared)>::value, "creator of shared ownership is rejected");
static_assert(!std::is_constructible<di::Factory<Base>, decltype(takes_argument)>::value, "creator with arguments is rejected");
static_assert(!std::is_constructible<di::Factory<Base>, int>::value, "non-callable is rejected");

// creators taking the consumer's arguments
static_assert(std::is_constructible<di::Factory<Base, int>, decltype(takes_argument)>::value, "creator with arguments is accepted");
static_assert(!std::is_constructible<di::Factory<Base, int>, decltype(creates_base)>::value, "creator ignoring arguments is rejected");

TEST(Factory, empty_factory_creates_nothing)
{
    di::Factory<Base> factory;
    EXPECT_FALSE(factory);
    EXPECT_EQ(nullptr, factory.create());
}

TEST(Factory, creator_receives_arguments)
{
    di::Factory<Base, int&> factory { [](int& argument) {
        argument = 42;
        return std::make_unique<Base>();
    } };
    EXPECT_TRUE(factory);

    int argument = 0;
    EXPECT_NE(nullptr, factory.create(argument));
    EXPECT_EQ(42, argument);
}

TEST(Factory, creator_is_invoked_on_create_only)
{
    unsigned invocations = 0;
    di::Factory<Base> factory { [&invocations]() {
        ++invocations;
        return std::make_unique<Derived>();
    } };
    EXPECT_EQ(0, invocations);

    EXPECT_NE(nullptr, factory.create());
    EXPECT_NE(nullptr, factory.create());
    EXPECT_EQ(2, invocations);
}

TEST(Factory, copy_shares_creator)
{
    unsigned invocations = 0;
    di::Factory<Base> factory { [&invocations]() {
        ++invocations;
        return std::make_unique<Base>();
    } };
    di::Factory<Base> copy { factory }; // non-const lvalue, copy constructor applies

    EXPECT_NE(nullptr, copy.create());
    EXPECT_EQ(1, invocations);
    EXPECT_EQ(nullptr, di::Factory<Base> { di::Factory<Base> {} }.create());
}
