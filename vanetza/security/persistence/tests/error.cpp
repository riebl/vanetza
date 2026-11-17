#include <vanetza/security/persistence/error.hpp>
#include <gtest/gtest.h>
#include <system_error>

using namespace vanetza::security::persistence;

TEST(PersistenceError, codes_belong_to_persistence_category)
{
    const std::error_code malformed = PersistenceError::MalformedContent;
    const std::error_code mismatch = PersistenceError::ContentMismatch;
    EXPECT_EQ(&persistence_category(), &malformed.category());
    EXPECT_STREQ("vanetza.persistence", malformed.category().name());
    EXPECT_NE(malformed, mismatch);
    EXPECT_NE(malformed.message(), mismatch.message());
}
