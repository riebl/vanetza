#include <gtest/gtest.h>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <system_error>

using vanetza::pki::Error;

TEST(PkiError, codes_match_their_conditions)
{
    const std::error_code not_found = make_error_code(Error::NotFound);
    EXPECT_EQ(&vanetza::pki::pki_category(), &not_found.category());
    EXPECT_EQ(Error::NotFound, not_found);
    EXPECT_NE(Error::DecodingFailure, not_found);
}

TEST(PkiError, missing_file_is_not_found)
{
    EXPECT_EQ(Error::NotFound, std::make_error_code(std::errc::no_such_file_or_directory));
    EXPECT_NE(Error::NotFound, std::make_error_code(std::errc::permission_denied));
    EXPECT_NE(Error::DecodingFailure, std::make_error_code(std::errc::no_such_file_or_directory));
}

TEST(PkiError, malformed_content_is_decoding_failure)
{
    using vanetza::security::persistence::PersistenceError;
    EXPECT_EQ(Error::DecodingFailure, make_error_code(PersistenceError::MalformedContent));
    EXPECT_NE(Error::DecodingFailure, make_error_code(PersistenceError::EncodingFailure));
    EXPECT_NE(Error::NotFound, make_error_code(PersistenceError::MalformedContent));
}
