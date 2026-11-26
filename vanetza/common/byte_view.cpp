#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/byte_buffer_convertible.hpp>
#include <algorithm>
#include <cassert>
#include <limits>
#include <utility>

namespace vanetza
{

namespace
{

boost::iterator_range<byte_view_iterator>
make_empty_range() noexcept
{
    byte_view_iterator empty;
    return boost::iterator_range<byte_view_iterator> { empty, empty };
}

boost::iterator_range<byte_view_iterator>
make_safe_range(const ByteBuffer::const_iterator& begin, const ByteBuffer::const_iterator& end) noexcept
{
    if (begin < end) {
        byte_view_iterator vbegin { begin };
        byte_view_iterator vend { std::next(vbegin, std::distance(begin, end)) };
        return boost::iterator_range<byte_view_iterator> { vbegin, vend };
    } else {
        return make_empty_range();
    }
}

}

byte_view_range::byte_view_range() noexcept :
    iterator_range(make_empty_range())
{
}

byte_view_range::byte_view_range(
    const ByteBuffer::const_iterator& begin, const ByteBuffer::const_iterator& end) noexcept :
    iterator_range(make_safe_range(begin, end))
{
}

byte_view_range::byte_view_range(const byte_view_iterator& begin, const byte_view_iterator& end) noexcept :
    iterator_range(begin, end)
{
}

byte_view_range::byte_view_range(ByteBuffer&& _buffer) noexcept :
    iterator_range(make_safe_range(_buffer.begin(), _buffer.end())), buffer(std::move(_buffer))
{
}

byte_view_range::byte_view_range(const byte_view_range& other) :
    iterator_range(other), buffer(other.buffer)
{
    if (!buffer.empty()) {
        static_cast<range_type&>(*this) = make_safe_range(buffer.begin(), buffer.end());
    }
}

byte_view_range& byte_view_range::operator=(const byte_view_range& other)
{
    byte_view_range copy { other };
    swap(copy);
    return *this;
}

byte_view_range::byte_view_range(byte_view_range&& other) noexcept :
    byte_view_range()
{
    swap(other);
}

byte_view_range& byte_view_range::operator=(byte_view_range&& other) noexcept
{
    byte_view_range moved { std::move(other) };
    swap(moved);
    return *this;
}

void byte_view_range::swap(byte_view_range& other) noexcept
{
    // swapped buffers keep their storage, thus both ranges stay valid
    std::swap(static_cast<range_type&>(*this), static_cast<range_type&>(other));
    buffer.swap(other.buffer);
}

ByteBuffer::const_pointer byte_view_range::data() const
{
    auto begin = this->begin();
    return begin != this->end() ? begin.raw() : nullptr;
}

ByteBuffer::value_type byte_view_range::operator[](size_type pos) const
{
    static_assert(std::numeric_limits<size_type>::is_signed == false, "size_type shall be unsigned");
    assert(pos < size());
    return begin()[pos];
}

bool operator==(const byte_view_range& lhs, const byte_view_range& rhs)
{
    return std::equal(lhs.begin(), lhs.end(), rhs.begin(), rhs.end());
}

bool operator!=(const byte_view_range& lhs, const byte_view_range& rhs)
{
    return !(lhs == rhs);
}

byte_view_range create_byte_view(ByteBuffer&& buffer)
{
    return byte_view_range { std::move(buffer) };
}

byte_view_range create_byte_view(const ByteBuffer& buffer)
{
    return byte_view_range { buffer.begin(), buffer.end() };
}

byte_view_range create_byte_view(const ByteBufferConvertible& convertible)
{
    ByteBuffer buffer;
    convertible.convert(buffer);
    return byte_view_range { std::move(buffer) };
}

byte_view_range create_byte_view(const std::string& string)
{
    return create_byte_view(reinterpret_cast<const std::uint8_t*>(string.data()), string.size());
}

byte_view_range create_byte_view(const std::uint8_t* data, std::size_t length)
{
    assert(data || length == 0);
    return byte_view_range { byte_view_iterator(data), byte_view_iterator(data + length) };
}

} // namespace vanetza
