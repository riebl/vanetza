#include <vanetza/common/hexstring.hpp>
#include <algorithm>

namespace vanetza
{

namespace
{

std::string encode(const std::uint8_t* data, std::size_t length, const char* digits)
{
    std::string hex;
    hex.reserve(2 * length);
    for (std::size_t i = 0; i < length; ++i) {
        hex.push_back(digits[data[i] >> 4]);
        hex.push_back(digits[data[i] & 0x0f]);
    }
    return hex;
}

// value of a hexadecimal digit, negative for other characters
int digit_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    } else if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    } else if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    } else {
        return -1;
    }
}

} // namespace

std::string hexstring_lower(const std::uint8_t* data, std::size_t length)
{
    return encode(data, length, "0123456789abcdef");
}

std::string hexstring_upper(const std::uint8_t* data, std::size_t length)
{
    return encode(data, length, "0123456789ABCDEF");
}

bool is_valid_hexstring(const std::string& input)
{
    return !input.empty() && input.size() % 2 == 0 &&
        std::all_of(input.begin(), input.end(), [](char c) { return digit_value(c) >= 0; });
}

boost::optional<ByteBuffer> parse_hexstring(const std::string& input)
{
    if (input.size() % 2 != 0) {
        return boost::none;
    }

    ByteBuffer octets;
    octets.reserve(input.size() / 2);
    for (std::size_t i = 0; i < input.size(); i += 2) {
        const int high = digit_value(input[i]);
        const int low = digit_value(input[i + 1]);
        if (high < 0 || low < 0) {
            return boost::none;
        }
        octets.push_back(static_cast<std::uint8_t>(high << 4 | low));
    }
    return octets;
}

} // namespace vanetza
