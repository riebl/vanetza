#pragma once

namespace vanetza
{
namespace asn1
{

/**
 * \brief strong-typed wrapper around asn1c-generated enum
 *
 * \tparam Tag generated C enum
 * \tparam T underlying type
 */
template<typename Tag, typename T = long> struct asn1c_enum
{
    T value;

    constexpr explicit asn1c_enum(T v = T {}) : value(v)
    {
    }
};

template<typename Tag, typename T> constexpr bool operator==(asn1c_enum<Tag, T> l, asn1c_enum<Tag, T> r)
{
    return l.value == r.value;
}

template<typename Tag, typename T> constexpr bool operator!=(asn1c_enum<Tag, T> l, asn1c_enum<Tag, T> r)
{
    return l.value != r.value;
}

template<typename Tag, typename T> constexpr bool operator==(asn1c_enum<Tag, T> l, Tag r)
{
    return l.value == static_cast<T>(r);
}

template<typename Tag, typename T> constexpr bool operator!=(asn1c_enum<Tag, T> l, Tag r)
{
    return l.value != static_cast<T>(r);
}

template<typename Tag, typename T> constexpr bool operator==(Tag l, asn1c_enum<Tag, T> r)
{
    return static_cast<T>(l) == r.value;
}

template<typename Tag, typename T> constexpr bool operator!=(Tag l, asn1c_enum<Tag, T> r)
{
    return static_cast<T>(l) != r.value;
}

} // namespace asn1
} // namespace vanetza
