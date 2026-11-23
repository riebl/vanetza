#pragma once
#include <type_traits>

// forward declaration of ASN.1 types
using OCTET_STRING_t = struct OCTET_STRING;
using asn_TYPE_descriptor_t = struct asn_TYPE_descriptor_s;

namespace vanetza
{
namespace asn1
{

template<typename T>
struct asn1_type_traits;

// true for types with an asn1_type_traits specialisation providing their asn1c descriptor
template<typename T, typename = void>
struct has_asn1_type_traits : std::false_type {};

template<typename T>
struct has_asn1_type_traits<T, decltype(void(asn1_type_traits<T>::descriptor()))> : std::true_type {};

template<> struct asn1_type_traits<OCTET_STRING>
{
    static asn_TYPE_descriptor_t& descriptor();
};

void reset(const asn_TYPE_descriptor_t& td, void* ptr);

template<typename T>
void reset(T& value)
{
    reset(asn1_type_traits<T>::descriptor(), &value);
}

template<typename T>
void reset(T* ptr)
{
    reset(asn1_type_traits<T>::descriptor(), ptr);
}

} // namespace asn1
} // namespace vanetza
