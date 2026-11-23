#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <algorithm>

namespace vanetza
{
namespace asn1
{

ByteBuffer to_byte_buffer(const OCTET_STRING_t& octets)
{
    return ByteBuffer(octets.buf, octets.buf + octets.size);
}

std::string to_string(const OCTET_STRING_t& octets)
{
    return octets.buf ? std::string(reinterpret_cast<const char*>(octets.buf), octets.size) : std::string {};
}

bool assign_left_padded(OCTET_STRING_t& octets, const byte_view_range& bytes, std::size_t length)
{
    if (bytes.size() > length) {
        return false;
    }

    ByteBuffer padded(length, 0x00);
    std::copy(bytes.begin(), bytes.end(), padded.end() - bytes.size());
    assign(octets, padded);
    return true;
}

} // namespace asn1
} // namespace vanetza
