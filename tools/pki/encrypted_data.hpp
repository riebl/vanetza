#pragma once

#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "security_module.hpp"
#include "sha.hpp"
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/pki/asn1.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace pki
{

class EncryptedData : public asn1::asn1c_oer_wrapper<DataEncrypted_t>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<DataEncrypted_t>;

    EncryptedData();
    void generate_ciphertext(CryptoProvider&, const security::Aes128Key&, const ByteBuffer& payload);
    void add_recipient_info(const HashedId8&, const EncryptedSymmetricKey&);
    const OCTET_STRING_t* get_nonce() const;
    const OCTET_STRING_t* get_ciphertext() const;

    /**
     * \brief Decrypt a PKI response that reuses the request's symmetric AES key.
     *
     * The AA/EA encrypts its response with the request's AES key referenced via pskRecipInfo
     * (TS 102 941 §6.2.3.3.2 for AT, §6.2.3.2.2 for EC).
     * \param key AES key of the request
     * \throws DecodingFailure if the ciphertext or the key's pskRecipInfo is missing or decryption fails
     */
    ByteBuffer decrypt(CryptoProvider&, const security::Aes128Key& key) const;

    // Lower-level builders that mutate an EtsiTs103097Data-Encrypted value in-place
    static void init(asn1c_type& dest);
    static void set_aes_ccm_ciphertext(asn1c_type& dest, CryptoProvider&, const security::Aes128Key&,
        const ByteBuffer& plaintext);
    static void append_recipient_info(asn1c_type& dest, const EncryptedSymmetricKey&, const HashedId8& recipient);

private:
    const Vanetza_Security2_HashedId8_t* find_psk_recipient() const;
};

/**
 * Encrypted request to a PKI authority and the AES key for decrypting its response
 *
 * The authority encrypts its response with the request's key referenced via pskRecipInfo
 * (TS 102 941 §6.2.3.2.2 for EC, §6.2.3.3.2 for AT), thus the requester keeps the key until then.
 */
struct EncryptedRequest
{
    EncryptedData message;
    security::Aes128Key key;
};

// ECIES parameter P1 for a recipient certificate: SHA-256 of its canonical encoding (IEEE 1609.2 clause 5.3.5)
boost::optional<Sha256Hash> calculate_recipient_hash(CryptoProvider&, const Certificate& recipient);

} // namespace pki
} // namespace vanetza
