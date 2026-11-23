#include <gtest/gtest.h>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/byte_buffer_convertible.hpp>
#include <array>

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
