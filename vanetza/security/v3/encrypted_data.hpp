#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/v3/secured_data.hpp>
#include <boost/optional/optional.hpp>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{

class CryptoProvider;
class SecurityModule;
struct Aes128Key;
struct EncryptedSymmetricKey;

namespace v3
{

class CertificateView;

/**
 * Reasons why encrypted data cannot be built or decrypted
 */
enum class EncryptedDataError
{
    UnsupportedRecipientKey = 1, // ephemeral key of unsupported type or malformed
    MissingCiphertext, // content lacks an AES-CCM ciphertext
    MissingPskRecipient, // no pskRecipInfo references the key
    MalformedNonce, // AES-CCM nonce of invalid length
    MalformedData, // data cannot be decoded or carries no encrypted data
    MissingRecipientKey, // recipient certificate carries no encryption key
    NonCanonicalRecipient, // recipient certificate has no canonical encoding
};

const std::error_category& encrypted_data_category() noexcept;
std::error_code make_error_code(EncryptedDataError) noexcept;

// IEEE 1609.2 encrypted data with an AES-128-CCM ciphertext
class EncryptedData : public SecuredData
{
public:
    EncryptedData();

    // decode encrypted data, hides decoding of other content into an existing object
    static expected<EncryptedData> decode(const byte_view_range& encoded);
    static expected<EncryptedData> decode(const ByteBuffer& encoded)
    {
        return decode(create_byte_view(encoded));
    }

    // encrypt plaintext by key, crypto provider errors pass through
    std::error_code encrypt(CryptoProvider&, const Aes128Key&, const byte_view_range& plaintext);
    std::error_code encrypt(CryptoProvider& crypto, const Aes128Key& key, const ByteBuffer& plaintext)
    {
        return encrypt(crypto, key, create_byte_view(plaintext));
    }

    // add recipient whose certificate's encryption key decrypts the symmetric key
    std::error_code add_certificate_recipient(const HashedId8& certificate, const EncryptedSymmetricKey&);

    // decrypt by a pre-shared key referenced by a pskRecipInfo, crypto provider errors pass through
    expected<ByteBuffer> decrypt(CryptoProvider&, const Aes128Key&) const;
};

/**
 * Encrypt plaintext by key for the encryption key of a recipient certificate (IEEE 1609.2 certRecipInfo)
 * \param security security module encrypting the symmetric key
 * \param crypto crypto provider encrypting the plaintext
 * \param key symmetric key, e.g. kept for decrypting a response
 * \param recipient recipient certificate
 * \param plaintext encrypted payload
 * \return encrypted data or error: EncryptedDataError, errors of security module and crypto provider pass through
 */
expected<EncryptedData> encrypt_for_recipient(SecurityModule& security, CryptoProvider& crypto, const Aes128Key& key,
    const CertificateView& recipient, const byte_view_range& plaintext);

// SHA-256 of the canonical recipient certificate, i.e. ECIES parameter P1 (IEEE 1609.2 5.3.5)
boost::optional<Sha256Hash> calculate_recipient_hash(CryptoProvider&, const CertificateView& recipient);

/**
 * Calculate identifier of a pre-shared key, e.g. referenced by a PreSharedKeyRecipientInfo (IEEE 1609.2)
 * \param crypto provider calculating the SHA-256 hash
 * \param key pre-shared AES-128 key
 * \return HashedId8 of the key's COER encoding as SymmetricEncryptionKey
 */
HashedId8 psk_recipient_id(CryptoProvider& crypto, const Aes128Key& key);

} // namespace v3
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::v3::EncryptedDataError> : true_type {};

} // namespace std
