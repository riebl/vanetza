#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_view.hpp>
#include <cstddef>
#include <string>

// forward declaration of ASN.1 types
using OCTET_STRING_t = struct OCTET_STRING;

namespace vanetza
{
namespace asn1
{

/**
 * Copy an OCTET STRING's content
 * \param octets OCTET STRING
 * \return copied bytes
 */
ByteBuffer to_byte_buffer(const OCTET_STRING_t& octets);

/**
 * Copy an OCTET STRING's content as characters, e.g. of an IA5String
 * \param octets OCTET STRING
 * \return copied characters
 */
std::string to_string(const OCTET_STRING_t& octets);

/**
 * Replace an OCTET STRING's content by bytes left-padded with zeros to a fixed length
 * \param octets OCTET STRING
 * \param bytes copied bytes
 * \param length length of OCTET STRING's content
 * \return false if bytes exceed length, octets is unchanged then
 * \throw asn1c_exception if memory allocation fails
 */
bool assign_left_padded(OCTET_STRING_t& octets, const byte_view_range& bytes, std::size_t length);

} // namespace asn1
} // namespace vanetza
