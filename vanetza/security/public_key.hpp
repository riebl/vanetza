#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/key_type.hpp>
#include <boost/optional/optional.hpp>
#include <string>

namespace vanetza
{
namespace security
{

enum class KeyCompression
{
    NoCompression,
    Y0,
    Y1
};

struct PublicKey
{
    ByteBuffer x;
    ByteBuffer y;
    KeyType type;
    KeyCompression compression;
};

/**
 * Compute canonical hex string of a compressed public key.
 * \return hex string, or empty string if the key is malformed
 */
std::string canonical_hexstring(const PublicKey&);

/**
 * Encode public key as elliptic curve point according to SEC 1 v2, section 2.3.3
 *
 * The key's coordinates are big-endian integers, which are encoded with exactly the curve's field length,
 * i.e. leading zero octets are added or stripped as needed. The key's compression form is kept.
 * \return 0x04 || x || y (uncompressed) or 0x02/0x03 || x (compressed), or empty buffer if the key is malformed
 */
ByteBuffer encode_ec_point(const PublicKey&);

/**
 * Decode elliptic curve point according to SEC 1 v2, section 2.3.4
 *
 * The point keeps its compression form, it is not checked to be on the curve.
 * \param type curve of encoded point
 * \param encoded 0x04 || x || y (uncompressed) or 0x02/0x03 || x (compressed) with the curve's field length
 * \return public key, or none if the encoding is malformed
 */
boost::optional<PublicKey> decode_ec_point(KeyType type, const ByteBuffer& encoded);

/**
 * Encode public key as SubjectPublicKeyInfo according to RFC 5480.
 * \return DER-encoded SubjectPublicKeyInfo, or empty buffer if the key is malformed
 */
ByteBuffer encode_subject_public_key_info_der(const PublicKey&);

/**
 * Decode public key from SubjectPublicKeyInfo according to RFC 5480.
 *
 * Supported are named curves of key types, the point keeps its compression form.
 * \param der DER-encoded SubjectPublicKeyInfo
 * \return public key, or none if the encoding is malformed or its curve is unsupported
 */
boost::optional<PublicKey> decode_subject_public_key_info_der(const ByteBuffer& der);

/**
 * \deprecated use encode_subject_public_key_info_der
 */
[[deprecated("use encode_subject_public_key_info_der")]]
inline ByteBuffer encode_subject_public_key_info(const PublicKey& key)
{
    return encode_subject_public_key_info_der(key);
}

/**
 * \deprecated use decode_subject_public_key_info_der
 */
[[deprecated("use decode_subject_public_key_info_der")]]
inline boost::optional<PublicKey> decode_subject_public_key_info(const ByteBuffer& der)
{
    return decode_subject_public_key_info_der(der);
}

} // namespace security
} // namespace vanetza
