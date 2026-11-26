#include <gtest/gtest.h>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/byte_buffer_convertible.hpp>
#include <array>
#include <memory>
#include <string>

using namespace vanetza;

TEST(ByteView, range_buffer) {
    ByteBuffer buffer = {1, 2, 3, 4, 5, 6, 7, 8};
    byte_view_range view = create_byte_view(buffer);
    ASSERT_EQ(buffer.size(), view.size());
    EXPECT_EQ(1, *view.begin());
    EXPECT_EQ(3, view[2]);
}

TEST(ByteView, default_is_empty) {
    const byte_view_range view;
    EXPECT_EQ(0, view.size());
    EXPECT_EQ(nullptr, view.data());
    EXPECT_TRUE(view.begin() == view.end());
}

TEST(ByteView, range_pointer_length) {
    const std::array<std::uint8_t, 4> octets = {1, 2, 3, 4};
    const byte_view_range view = create_byte_view(octets.data(), 3);
    ASSERT_EQ(3, view.size());
    EXPECT_EQ(octets.data(), view.data());
    EXPECT_EQ(3, view[2]);
    EXPECT_EQ(0, create_byte_view(nullptr, 0).size());
}

TEST(ByteView, range_string) {
    const std::string string = "data";
    const byte_view_range view = create_byte_view(string);
    ASSERT_EQ(4, view.size());
    EXPECT_EQ(reinterpret_cast<const std::uint8_t*>(string.data()), view.data());
    EXPECT_EQ('t', view[2]);
}

TEST(ByteView, compares_contents) {
    const ByteBuffer buffer = {1, 2, 3};
    const ByteBuffer copy = buffer;
    const ByteBuffer other = {1, 2, 4};
    const ByteBuffer prefix = {1, 2};
    EXPECT_EQ(create_byte_view(copy), create_byte_view(buffer));
    EXPECT_NE(create_byte_view(other), create_byte_view(buffer));
    EXPECT_NE(create_byte_view(prefix), create_byte_view(buffer));
}

TEST(ByteView, range_convertible) {
    byte_view_range view = create_byte_view(ByteBuffer());
    {
        std::string buffer = "temporary data";
        ByteBufferConvertible convertible { std::move(buffer) };
        // view should now own a byte buffer copy of original string
        view = create_byte_view(convertible);
    }

    ASSERT_EQ(14, view.size());
    EXPECT_EQ('t', view[0]);
    EXPECT_EQ('y', view[8]);
    EXPECT_EQ('d', view[10]);
}

TEST(ByteView, copy_of_owning_view_owns_its_bytes) {
    const byte_view_range source = create_byte_view(ByteBuffer {1, 2, 3});
    const byte_view_range copy = source;
    EXPECT_NE(source.data(), copy.data());
    EXPECT_EQ(source, copy);

    byte_view_range assigned;
    assigned = source;
    EXPECT_NE(source.data(), assigned.data());
    EXPECT_EQ(source, assigned);
}

TEST(ByteView, copy_of_owning_view_outlives_source) {
    auto source = std::make_unique<byte_view_range>(create_byte_view(ByteBuffer {1, 2, 3}));
    const byte_view_range copy = *source;
    source.reset();
    EXPECT_EQ(create_byte_view(ByteBuffer {1, 2, 3}), copy);
}

TEST(ByteView, copy_of_non_owning_view_is_shallow) {
    const ByteBuffer buffer = {1, 2, 3};
    const byte_view_range source = create_byte_view(buffer);
    const byte_view_range copy = source;
    EXPECT_EQ(buffer.data(), copy.data());
}

TEST(ByteView, copy_of_owning_empty_view_is_empty) {
    const byte_view_range source = create_byte_view(ByteBuffer {});
    const byte_view_range copy = source;
    EXPECT_EQ(0, copy.size());
    EXPECT_EQ(nullptr, copy.data());
}

TEST(ByteView, moved_owning_view_keeps_bytes) {
    byte_view_range source = create_byte_view(ByteBuffer {1, 2, 3});
    const auto* data = source.data();
    const byte_view_range moved = std::move(source);
    EXPECT_EQ(data, moved.data());
    EXPECT_EQ(create_byte_view(ByteBuffer {1, 2, 3}), moved);
}

TEST(ByteView, moved_from_view_is_empty) {
    byte_view_range constructed_from = create_byte_view(ByteBuffer {1, 2, 3});
    const byte_view_range constructed = std::move(constructed_from);
    EXPECT_EQ(0, constructed_from.size());
    EXPECT_EQ(nullptr, constructed_from.data());

    byte_view_range assigned_from = create_byte_view(ByteBuffer {4, 5});
    byte_view_range assigned;
    assigned = std::move(assigned_from);
    EXPECT_EQ(create_byte_view(ByteBuffer {4, 5}), assigned);
    EXPECT_EQ(0, assigned_from.size());
    EXPECT_EQ(nullptr, assigned_from.data());
}

TEST(ByteView, self_assignment_keeps_bytes) {
    byte_view_range view = create_byte_view(ByteBuffer {1, 2, 3});
    byte_view_range& alias = view;
    view = alias;
    EXPECT_EQ(create_byte_view(ByteBuffer {1, 2, 3}), view);
    view = std::move(alias);
    EXPECT_EQ(create_byte_view(ByteBuffer {1, 2, 3}), view);
}
