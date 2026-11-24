#pragma once

#include <gtest/gtest.h>
#include <system_error>

namespace vanetza
{

// success if error is empty, otherwise failure naming its category and message
inline ::testing::AssertionResult succeeded(std::error_code error)
{
    if (!error) {
        return ::testing::AssertionSuccess();
    }
    return ::testing::AssertionFailure() << error.category().name() << ": " << error.message();
}

} // namespace vanetza

#define EXPECT_SUCCESS(expression) EXPECT_TRUE(::vanetza::succeeded(expression))
#define ASSERT_SUCCESS(expression) ASSERT_TRUE(::vanetza::succeeded(expression))
