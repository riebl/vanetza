#pragma once

#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <filesystem>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace pki
{

// item decoded from file, Error::NotFound if the file is missing, Error::DecodingFailure if it is malformed
template<typename T>
expected<T> read_item(const std::filesystem::path& path)
{
    const expected<ByteBuffer> buffer = security::persistence::read_file(path);
    if (!buffer && buffer.error() == std::errc::no_such_file_or_directory) {
        return make_error_code(Error::NotFound);
    } else if (!buffer) {
        return buffer.error();
    }
    T item;
    if (!item.decode(*buffer)) {
        return make_error_code(Error::DecodingFailure);
    }
    return item;
}

// write item's encoding to file, Error::EncodingFailure if it cannot be encoded
template<typename T>
std::error_code write_item(const std::filesystem::path& path, const T& item)
{
    asn1::asn1c_error error;
    const ByteBuffer encoded = item.encode(error);
    if (error) {
        return make_error_code(Error::EncodingFailure);
    }
    return security::persistence::write_file(path, encoded);
}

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

} // namespace pki
} // namespace vanetza
