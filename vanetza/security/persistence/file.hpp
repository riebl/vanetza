#pragma once
#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <filesystem>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{
namespace persistence
{

/**
 * Read a file's content
 * \param path file
 * \return content or error, e.g. std::errc::no_such_file_or_directory
 */
expected<ByteBuffer> read_file(const std::filesystem::path& path);

/**
 * Write a file, replacing any previous content
 *
 * Content is written to a sibling file renamed to path, thus readers see either the previous or the new content.
 * The new content is flushed to the storage device before returning where the platform supports it (fsync).
 * \param path file
 * \param content written content
 * \return error, e.g. std::errc::no_such_file_or_directory for a missing directory
 */
std::error_code write_file(const std::filesystem::path& path, const ByteBuffer& content);

/**
 * Write a file accessible only by its owner, replacing any previous content
 *
 * Content is written like write_file does, its sibling file is restricted before content is written to it,
 * as far as std::filesystem::permissions supports it on the platform.
 * \param path file
 * \param content written content
 * \return error, e.g. std::errc::no_such_file_or_directory for a missing directory
 */
std::error_code write_owner_only_file(const std::filesystem::path& path, const ByteBuffer& content);

/**
 * Visit regular files with given extension in a directory
 *
 * A function returning bool stops visiting by false.
 * A function returning std::error_code stops visiting by an error, which is returned.
 * \return error of the filesystem or the function
 */
template<typename F>
std::error_code visit_files(const std::filesystem::path& directory, const std::filesystem::path& extension, F function)
{
    using Result = std::invoke_result_t<F&, const std::filesystem::path&>;
    static_assert(std::is_same<Result, bool>::value || std::is_same<Result, std::error_code>::value,
        "function returns bool or std::error_code");

    std::error_code error;
    for (std::filesystem::directory_iterator it(directory, error), end; !error && it != end; it.increment(error)) {
        std::error_code status_error;
        if (it->path().extension() != extension || !it->is_regular_file(status_error)) {
            if (status_error) {
                return status_error;
            }
            continue;
        }
        if constexpr (std::is_same<Result, bool>::value) {
            if (!function(it->path())) {
                break;
            }
        } else if (std::error_code function_error = function(it->path())) {
            return function_error;
        }
    }
    return error;
}

/**
 * Read an item from a file, e.g. an asn1c wrapper decoding its OER encoding
 * \tparam T item type providing bool decode(const ByteBuffer&)
 * \param path file
 * \return item or error, std::errc::no_such_file_or_directory for a missing file,
 *         PersistenceError::MalformedContent for content not decoding an item
 */
template<typename T>
expected<T> read_item(const std::filesystem::path& path)
{
    const expected<ByteBuffer> buffer = read_file(path);
    if (!buffer) {
        return buffer.error();
    }
    T item;
    if (!item.decode(*buffer)) {
        return make_error_code(PersistenceError::MalformedContent);
    }
    return item;
}

/**
 * Write an item's encoding to a file, replacing any previous content like write_file
 * \tparam T item type providing ByteBuffer encode(vanetza::asn1::asn1c_error&) const
 * \param path file
 * \param item written item
 * \return error, PersistenceError::EncodingFailure for an item failing its encoding
 */
template<typename T>
std::error_code write_item(const std::filesystem::path& path, const T& item)
{
    vanetza::asn1::asn1c_error error;
    const ByteBuffer encoded = item.encode(error);
    if (error) {
        return make_error_code(PersistenceError::EncodingFailure);
    }
    return write_file(path, encoded);
}

} // namespace persistence
} // namespace security
} // namespace vanetza
