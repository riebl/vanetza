#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <boost/optional/optional.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace vanetza
{

// hexadecimal digits of octets, two lower case digits per octet
std::string hexstring_lower(const std::uint8_t* data, std::size_t length);

// hexadecimal digits of octets, two upper case digits per octet
std::string hexstring_upper(const std::uint8_t* data, std::size_t length);

inline std::string hexstring_lower(const ByteBuffer& buffer)
{
    return hexstring_lower(buffer.data(), buffer.size());
}

inline std::string hexstring_upper(const ByteBuffer& buffer)
{
    return hexstring_upper(buffer.data(), buffer.size());
}

template<std::size_t N>
std::string hexstring_lower(const std::array<std::uint8_t, N>& octets)
{
    return hexstring_lower(octets.data(), octets.size());
}

template<std::size_t N>
std::string hexstring_upper(const std::array<std::uint8_t, N>& octets)
{
    return hexstring_upper(octets.data(), octets.size());
}

// true if input is a non-empty, even-length run of hexadecimal digits (any case)
bool is_valid_hexstring(const std::string& input);

// octets of hexadecimal digits (any case), none if input has an odd length or non-hexadecimal characters
boost::optional<ByteBuffer> parse_hexstring(const std::string& input);

} // namespace vanetza
