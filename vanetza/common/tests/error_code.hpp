#pragma once

#include <gtest/gtest.h>
#include <vanetza/common/expected.hpp>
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

// success if a value is present, otherwise failure naming the error
template<typename T>
::testing::AssertionResult succeeded(const expected<T>& result)
{
    return result ? ::testing::AssertionSuccess() : succeeded(result.error());
}

} // namespace vanetza

#define EXPECT_SUCCESS(expression) EXPECT_TRUE(::vanetza::succeeded(expression))
#define ASSERT_SUCCESS(expression) ASSERT_TRUE(::vanetza::succeeded(expression))
