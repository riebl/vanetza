#pragma once

#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{
namespace persistence
{

/**
 * Errors of persisted content, failures of file operations are reported by codes of the generic category
 */
enum class PersistenceError
{
    MalformedContent = 1, // content does not encode the expected data
    ContentMismatch, // well-formed content does not match where it is stored, e.g. a key file's name
    EncodingFailure, // data cannot be encoded for storage
};

const std::error_category& persistence_category() noexcept;
std::error_code make_error_code(PersistenceError) noexcept;

} // namespace persistence
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::persistence::PersistenceError> : true_type {};

} // namespace std
