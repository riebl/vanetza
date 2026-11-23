#pragma once

#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <filesystem>
#include <system_error>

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

} // namespace pki
} // namespace vanetza
