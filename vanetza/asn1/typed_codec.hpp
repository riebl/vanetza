#pragma once
#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/type_traits.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <cstddef>
#include <type_traits>

namespace vanetza
{
namespace asn1
{

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
std::size_t size_per(const T& value, asn1c_error& ec) noexcept
{
    return size_per(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
ByteBuffer encode_per(const T& value, asn1c_error& ec)
{
    return encode_per(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
void decode_per(T** value, const void* buffer, std::size_t size, asn1c_error& ec) noexcept
{
    decode_per(asn1_type_traits<T>::descriptor(), reinterpret_cast<void**>(value), buffer, size, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
std::size_t size_oer(const T& value, asn1c_error& ec) noexcept
{
    return size_oer(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
ByteBuffer encode_oer(const T& value, asn1c_error& ec)
{
    return encode_oer(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
void decode_oer(T** value, const void* buffer, std::size_t size, asn1c_error& ec) noexcept
{
    decode_oer(asn1_type_traits<T>::descriptor(), reinterpret_cast<void**>(value), buffer, size, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
std::size_t size_xer(const T& value, asn1c_error& ec) noexcept
{
    return size_xer(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
ByteBuffer encode_xer(const T& value, asn1c_error& ec)
{
    return encode_xer(asn1_type_traits<T>::descriptor(), &value, ec);
}

template<typename T, typename = std::enable_if_t<has_asn1_type_traits<T>::value>>
void decode_xer(T** value, const void* buffer, std::size_t size, asn1c_error& ec) noexcept
{
    decode_xer(asn1_type_traits<T>::descriptor(), reinterpret_cast<void**>(value), buffer, size, ec);
}

} // namespace asn1
} // namespace vanetza
