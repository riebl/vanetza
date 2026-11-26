#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <vanetza/security/v3/secured_data.hpp>
#include <boost/optional/optional.hpp>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{

// forward declaration
class CryptoProvider;
class SecurityModule;

namespace v3
{

// forward declaration
class CertificateView;

/**
 * Get signed data of a secured message
 * \param data secured message
 * \return signed data, nullptr if the message carries other content
 */
const asn1::SignedData* get_signed_data(const asn1::Ieee1609Dot2Data& data);
asn1::SignedData* get_signed_data(asn1::Ieee1609Dot2Data& data);

/**
 * Get unsecured payload of a secured message
 * \param data secured message
 * \return payload, nullptr if the message carries other content
 */
const asn1::Opaque* get_unsecured_data(const asn1::Ieee1609Dot2Data& data);

/**
 * Get unsecured payload carried by signed data
 * \param data signed data, or a secured message carrying signed data
 * \return payload, nullptr for other content, e.g. an external payload hash
 */
const asn1::Opaque* get_signed_payload(const asn1::SignedData& data);
const asn1::Opaque* get_signed_payload(const asn1::Ieee1609Dot2Data& data);

/**
 * Get hash algorithm of signed data
 * \param data signed data
 * \return hash algorithm, unspecified for an unknown hashId
 */
HashAlgorithm hash_algorithm(const asn1::SignedData& data);

/**
 * Set hash algorithm of signed data
 * \param data signed data
 * \param algorithm hash algorithm
 * \return false for an algorithm without ASN.1 representation, hashId is unchanged then
 */
bool set_hash_algorithm(asn1::SignedData& data, HashAlgorithm algorithm);

/**
 * Calculate IEEE 1609.2 message hash of signed data by its hash algorithm
 * \param crypto crypto provider calculating the hashes
 * \param data signed data
 * \param signer certificate used for signing, nullptr for self-signed data
 * \return message hash, none for an unsupported algorithm, unencodable data or a broken signer certificate
 */
boost::optional<SomeHash> calculate_message_hash(
    CryptoProvider& crypto, const asn1::SignedData& data, const CertificateView* signer);

/**
 * Reasons why signed data cannot be signed or verified
 */
enum class SignedDataError
{
    MalformedData = 1, // signed data lacks its to-be-signed data or cannot be decoded or encoded
    UnsupportedHashAlgorithm, // hashId names no hash algorithm supported for the signer's key
    UnsupportedSignature, // signature is no ECDSA signature of a supported curve
    NonCanonicalSigner, // signer certificate has no canonical encoding
    MissingSignerKey, // signer certificate carries no usable verification key
};

const std::error_category& signed_data_category() noexcept;
std::error_code make_error_code(SignedDataError) noexcept;

/**
 * Verify signature of signed data by a signer's key, neither its certificate chain nor validity is checked
 * \param crypto crypto provider verifying the signature
 * \param data signed data
 * \param signer certificate of signer
 * \return true for a valid, false for an invalid signature, or error
 */
expected<bool> verify_signature(CryptoProvider& crypto, const asn1::SignedData& data, const CertificateView& signer);

// IEEE 1609.2 signed data, signed after setting its payload and header
class SignedData : public SecuredData
{
public:
    SignedData();

    // decode signed data, hides decoding of other content into an existing object
    static expected<SignedData> decode(const byte_view_range& encoded);
    static expected<SignedData> decode(const ByteBuffer& encoded)
    {
        return decode(create_byte_view(encoded));
    }

    // carry payload inline as unsecured data, replacing an external payload hash
    void set_payload(const byte_view_range& payload);
    void set_payload(const ByteBuffer& payload)
    {
        set_payload(create_byte_view(payload));
    }

    // cover an external payload by its hash, replacing an inline payload
    void set_external_payload_hash(const SomeHash& hash);

    void set_its_aid(ItsAid);
    void set_generation_time(Clock::time_point);

    /**
     * Sign by a key of the security module, setting signer identifier and the hash algorithm matching the key's curve
     * \param security security module holding the key
     * \param crypto crypto provider calculating the hashes
     * \param key signing key
     * \param signer certificate of key, nullptr for self-signed data
     * \return error of security module or SignedDataError
     */
    std::error_code sign(SecurityModule& security, CryptoProvider& crypto, const KeyReference& key,
        const CertificateView* signer);
};

} // namespace v3
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::v3::SignedDataError> : true_type {};

} // namespace std
