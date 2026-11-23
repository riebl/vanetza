#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/sha.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace security
{

// forward declarations
class Backend;
class CryptoProvider;

namespace v3
{

// forward declarations
class CertificateView;

/**
 * Calculate message hash (combination of hashes).
 * 
 * This function creates the message hash according to IEEE 1609.2 cause 5.3.1.2.2
 * for verification type "certificate", i.e. not "self-signed" messages.
 * 
 * \deprecated use calculate_message_hash(CryptoProvider&, HashAlgorithm, const ByteBuffer&, const CertificateView*)
 * \param backend backend for cryptographic operations
 * \param algo hash algorithm
 * \param data message payload (data to be signed)
 * \param signing certificate used for signing
 * \return message digest
 */
ByteBuffer calculate_message_hash(Backend&, HashAlgorithm, const ByteBuffer& data, const CertificateView& signing);

/**
 * Calculate message hash (combination of hashes).
 *
 * This function creates the message hash according to IEEE 1609.2 clause 5.3.1.2.2,
 * the signer input is empty for verification type "self-signed".
 *
 * \param crypto crypto provider calculating the hashes
 * \param algo hash algorithm
 * \param data message payload (data to be signed)
 * \param signing certificate used for signing, nullptr for a self-signed message
 * \return message digest, none for unsupported hash algorithm or a broken signing certificate
 */
boost::optional<SomeHash> calculate_message_hash(
    CryptoProvider&, HashAlgorithm, const byte_view_range& data, const CertificateView* signing);
boost::optional<SomeHash> calculate_message_hash(
    CryptoProvider&, HashAlgorithm, const ByteBuffer& data, const CertificateView* signing);

/**
 * Calculate certificate hash (combination of hashes).
 *
 * This function creates the hash signed by the issuer of a certificate according to IEEE 1609.2 clause 5.3.1.2.2,
 * i.e. of the certificate's canonical toBeSigned part and its issuer certificate.
 *
 * \param crypto crypto provider calculating the hashes
 * \param algo hash algorithm
 * \param subject certificate signed by issuer
 * \param issuer certificate of subject's issuer, nullptr for a self-signed certificate
 * \return certificate digest, none for unsupported hash algorithm or certificates without encodable canonical form
 */
boost::optional<SomeHash> calculate_certificate_hash(
    CryptoProvider&, HashAlgorithm, const CertificateView& subject, const CertificateView* issuer);

/**
 * Determine the hash algorithm for a given key type.
 * \see IEEE 1609.2 clause 5.3.1.2.2 rule a)
 * \param key_type key type
 * \return suitable hash algorithm
 */
HashAlgorithm specified_hash_algorithm(KeyType key_type);

} // namespace v3
} // namespace security
} // namespace vanetza
