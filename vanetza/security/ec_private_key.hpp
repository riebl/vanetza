#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace security
{

/**
 * Private key along with its public key, like a SEC 1 ECPrivateKey carries them
 */
struct EcKeyPair
{
    PrivateKey private_key;
    PublicKey public_key;
};

/**
 * Encode key pair as PKCS #8 PrivateKeyInfo (RFC 5208) enclosing a SEC 1 ECPrivateKey (RFC 5915) with public key
 *
 * The public key keeps its compression form, the private key gets the length of its key type.
 * \return DER encoding, or empty buffer if a key is malformed or the keys are of different types
 */
ByteBuffer encode_private_key_info_der(const EcKeyPair&);

/**
 * Decode PKCS #8 PrivateKeyInfo (RFC 5208) enclosing a SEC 1 ECPrivateKey (RFC 5915)
 *
 * The public key is taken as encoded, i.e. it is not checked to belong to the private key.
 * \return key pair, or none if the encoding is malformed, its curve is unsupported or it lacks the public key
 */
boost::optional<EcKeyPair> decode_private_key_info_der(const ByteBuffer& der);

/**
 * Decode SEC 1 ECPrivateKey (RFC 5915) with named curve parameters
 *
 * The public key is taken as encoded, i.e. it is not checked to belong to the private key.
 * \return key pair, or none if the encoding is malformed, its curve is unsupported or it lacks the public key
 */
boost::optional<EcKeyPair> decode_ec_private_key_der(const ByteBuffer& der);

} // namespace security
} // namespace vanetza
