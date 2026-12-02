#include <gtest/gtest.h>
#include <vanetza/di/dependency.hpp>
#include <functional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

using namespace vanetza;

namespace
{

struct Base
{
    explicit Base(int value) : value(value) {}
    virtual ~Base() = default;
    int value;
};

struct Derived : Base
{
    using Base::Base;
};

} // namespace

static_assert(std::is_convertible<std::reference_wrapper<Derived>, di::Dependency<Base, int>>::value,
    "instance of derived type binds to base dependency");
static_assert(!std::is_convertible<std::reference_wrapper<std::string>, di::Dependency<Base, int>>::value,
    "instance of unrelated type is rejected");

namespace
{

struct CallableBase : Base
{
    using Base::Base;
    std::unique_ptr<Base> operator()(int value) const { return std::make_unique<Base>(value); }
};

} // namespace

TEST(Dependency, unbound_dependency_resolves_nothing)
{
    di::Dependency<Base, int> dependency;
    EXPECT_FALSE(dependency);
    EXPECT_FALSE(dependency.resolve(1));
}

TEST(Dependency, created_instance_is_owned)
{
    di::Dependency<Base, int> dependency { [](int value) { return std::make_unique<Base>(value + 1); } };
    EXPECT_TRUE(dependency);
    di::Injected<Base> injected = dependency.resolve(1);
    ASSERT_TRUE(injected);
    EXPECT_EQ(2, injected->value);
}

TEST(Dependency, failing_factory_resolves_nothing)
{
    di::Dependency<Base, int> dependency { [](int) { return std::unique_ptr<Base> {}; } };
    EXPECT_FALSE(dependency.resolve(1));
}

TEST(Dependency, existing_instance_is_borrowed)
{
    Derived existing { 3 };
    di::Dependency<Base, int> dependency = std::ref(existing);
    EXPECT_TRUE(dependency);
    EXPECT_EQ(&existing, dependency.resolve(1).get());
}

TEST(Dependency, callable_instance_is_borrowed)
{
    CallableBase existing { 4 };
    di::Dependency<Base, int> dependency = std::ref(existing);
    EXPECT_EQ(&existing, dependency.resolve(1).get());
}

TEST(Dependency, moved_injection_keeps_object)
{
    di::Dependency<Base, int> dependency { [](int value) { return std::make_unique<Base>(value); } };
    di::Injected<Base> injected = dependency.resolve(1);
    Base* object = injected.get();
    di::Injected<Base> moved { std::move(injected) };
    EXPECT_EQ(object, moved.get());
}
