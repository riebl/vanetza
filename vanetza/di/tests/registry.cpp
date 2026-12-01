#include <gtest/gtest.h>
#include <vanetza/di/registry.hpp>
#include <algorithm>
#include <string>
#include <utility>
#include <vector>

using namespace vanetza;

using StringRegistry = di::Registry<std::string>;

StringRegistry::Function make(const std::string& value)
{
    return [value]() { return std::unique_ptr<std::string> { new std::string(value) }; };
}

TEST(Registry, create)
{
    StringRegistry registry;
    EXPECT_TRUE(registry.add("a", make("a")));
    EXPECT_TRUE(registry.add("b", make("b")));
    EXPECT_FALSE(registry.add("a", make("again")));

    ASSERT_NE(nullptr, registry.create("a"));
    EXPECT_EQ("a", *registry.create("a"));
    EXPECT_EQ(nullptr, registry.create("c"));
    EXPECT_EQ(nullptr, registry.create());
}

TEST(Registry, names)
{
    StringRegistry registry;
    EXPECT_TRUE(registry.names().empty());
    registry.add("b", make("b"));
    registry.add("a", make("a"));
    std::vector<std::string> names = registry.names();
    std::sort(names.begin(), names.end());
    EXPECT_EQ((std::vector<std::string> { "a", "b" }), names);
}

TEST(Registry, configure_default)
{
    StringRegistry registry;
    registry.add("a", make("a"));
    registry.add("b", make("b"));

    EXPECT_TRUE(registry.configure_default("b"));
    ASSERT_NE(nullptr, registry.create());
    EXPECT_EQ("b", *registry.create());

    // unknown implementation resets default
    EXPECT_FALSE(registry.configure_default("c"));
    EXPECT_EQ(nullptr, registry.create());
}

TEST(Registry, copy_without_default)
{
    StringRegistry original;
    original.add("a", make("a"));

    StringRegistry copy_constructed(original);
    EXPECT_EQ(nullptr, copy_constructed.create());

    StringRegistry copy_assigned;
    copy_assigned = original;
    EXPECT_EQ(nullptr, copy_assigned.create());
}

TEST(Registry, copy_with_default)
{
    StringRegistry original;
    original.add("a", make("a"));
    original.configure_default("a");

    StringRegistry copy_constructed(original);
    StringRegistry copy_assigned;
    copy_assigned = original;

    // overwrite original's implementations: copies must not be affected
    StringRegistry other;
    other.add("a", make("other"));
    original = other;

    for (StringRegistry* copy : { &copy_constructed, &copy_assigned }) {
        auto created = copy->create();
        ASSERT_NE(nullptr, created);
        EXPECT_EQ("a", *created);
    }
}

TEST(Registry, move_without_default)
{
    StringRegistry original;
    original.add("a", make("a"));

    StringRegistry moved(std::move(original));
    EXPECT_EQ(nullptr, moved.create());
    EXPECT_NE(nullptr, moved.create("a"));
}
