#include "encrypted_data.hpp"
#include "certificate.hpp"
#include "exception.hpp"
#include "hashed_id8.hpp"
#include "security_module.hpp"
#include "signed_builder.hpp"
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <algorithm>
#include <stdexcept>

namespace vanetza
{
namespace pki
{

namespace
{

const Vanetza_Security2_One28BitCcmCiphertext_t*
get_aes_ccm_ciphertext(const DataEncrypted_t& dest)
{
    if (dest.content && dest.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData) {
        const auto& enc = dest.content->choice.encryptedData;
        if (enc.ciphertext.present == Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm) {
            return &enc.ciphertext.choice.aes128ccm;
        }
    }
    return nullptr;
}

} // namespace

void EncryptedData::init(asn1c_type& dest)
{
    dest.protocolVersion = ieee1609dot2_protocol_version;
    dest.content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
    dest.content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData;
}

void EncryptedData::set_aes_ccm_ciphertext(asn1c_type& dest, CryptoProvider& crypto,
    const security::Aes128Key& key, const ByteBuffer& plaintext)
{
    AesCcmCiphertext encrypted = value_or_throw(crypto.encrypt_aes_ccm(key, plaintext), "encryption failed");
    auto& aes = dest.content->choice.encryptedData.ciphertext;
    aes.present = Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm;
    asn1::assign(aes.choice.aes128ccm.nonce, encrypted.nonce);
    asn1::assign(aes.choice.aes128ccm.ccmCiphertext, encrypted.ciphertext);
}

void EncryptedData::append_recipient_info(asn1c_type& dest, const EncryptedSymmetricKey& key, const HashedId8& cert)
{
    auto recipient = asn1::allocate<Vanetza_Security2_RecipientInfo_t>();
    asn_sequence_add(&dest.content->choice.encryptedData.recipients.list, recipient);
    recipient->present = Vanetza_Security2_RecipientInfo_PR_certRecipInfo;
    OCTET_STRING_fromBuf(&recipient->choice.certRecipInfo.recipientId,
        reinterpret_cast<const char*>(cert.octets.data()), cert.octets.size());

    Vanetza_Security2_EncryptedDataEncryptionKey_t& enckey = recipient->choice.certRecipInfo.encKey;
    switch (key.public_key.type) {
        case KeyType::NistP256:
            enckey.present = Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesNistP256;
            if (!security::v3::assign(enckey.choice.eciesNistP256.v, key.public_key)) {
                throw std::runtime_error("malformed ephemeral public key");
            }
            asn1::assign(enckey.choice.eciesNistP256.t, key.authentication_tag.octets);
            asn1::assign(enckey.choice.eciesNistP256.c, key.wrapped_key);
            break;
        case KeyType::BrainpoolP256r1:
            enckey.present = Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesBrainpoolP256r1;
            if (!security::v3::assign(enckey.choice.eciesBrainpoolP256r1.v, key.public_key)) {
                throw std::runtime_error("malformed ephemeral public key");
            }
            asn1::assign(enckey.choice.eciesBrainpoolP256r1.t, key.authentication_tag.octets);
            asn1::assign(enckey.choice.eciesBrainpoolP256r1.c, key.wrapped_key);
            break;
        default:
            throw std::runtime_error("unsupported encryption key type");
            break;
    }
}

EncryptedData::EncryptedData() : wrapper(asn_DEF_DataEncrypted)
{
    init(*m_struct);
}

void EncryptedData::generate_ciphertext(CryptoProvider& crypto, const security::Aes128Key& key,
    const ByteBuffer& plaintext)
{
    set_aes_ccm_ciphertext(*m_struct, crypto, key, plaintext);
}

void EncryptedData::add_recipient_info(const HashedId8& cert, const EncryptedSymmetricKey& key)
{
    append_recipient_info(*m_struct, key, cert);
}

const OCTET_STRING_t* EncryptedData::get_nonce() const
{
    auto aes_ccm = get_aes_ccm_ciphertext(*m_struct);
    return aes_ccm ? &aes_ccm->nonce : nullptr;
}

const OCTET_STRING_t* EncryptedData::get_ciphertext() const
{
    auto aes_ccm = get_aes_ccm_ciphertext(*m_struct);
    return aes_ccm ? &aes_ccm->ccmCiphertext : nullptr;
}

const Vanetza_Security2_HashedId8_t* EncryptedData::find_psk_recipient() const
{
    const auto& recipients = m_struct->content->choice.encryptedData.recipients;
    for (int i = 0; i < recipients.list.count; ++i) {
        const Vanetza_Security2_RecipientInfo_t* recipient = recipients.list.array[i];
        if (recipient && recipient->present == Vanetza_Security2_RecipientInfo_PR_pskRecipInfo) {
            return &recipient->choice.pskRecipInfo;
        }
    }
    return nullptr;
}

ByteBuffer EncryptedData::decrypt(CryptoProvider& crypto, const security::Aes128Key& key) const
{
    auto aes_ccm = get_aes_ccm_ciphertext(*m_struct);
    if (!aes_ccm) {
        throw DecodingFailure("missing AES CCM ciphertext");
    }
    // A PKI response reuses the request's symmetric key, referenced via pskRecipInfo.
    const Vanetza_Security2_HashedId8_t* psk_recipient = find_psk_recipient();
    if (!psk_recipient) {
        throw DecodingFailure("encrypted PKI response lacks expected pskRecipInfo recipient");
    }
    HashedId8 psk_id;
    psk_id = security::v3::psk_recipient_id(crypto, key);
    if (*psk_recipient != psk_id) {
        throw DecodingFailure("pskRecipInfo of encrypted PKI response does not reference request key");
    }

    AesCcmCiphertext ciphertext;
    if (aes_ccm->nonce.size != ciphertext.nonce.size()) {
        throw DecodingFailure("AES CCM nonce of unexpected length");
    }
    std::copy_n(aes_ccm->nonce.buf, ciphertext.nonce.size(), ciphertext.nonce.begin());
    ciphertext.ciphertext = asn1::to_byte_buffer(aes_ccm->ccmCiphertext);

    ByteBuffer plaintext = value_or_throw<DecodingFailure>(crypto.decrypt_aes_ccm(key, ciphertext),
        "encrypted PKI response");
    return plaintext;
}

boost::optional<Sha256Hash> calculate_recipient_hash(CryptoProvider& crypto, const Certificate& recipient)
{
    const boost::optional<ByteBuffer> encoded = recipient.encode_canonical();
    if (!encoded) {
        return boost::none;
    }
    return crypto.calculate_sha256_hash(encoded->data(), encoded->size());
}

} // namespace pki
} // namespace vanetza
