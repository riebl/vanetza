#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(RecipientInfo.h)
#include VANETZA_ASN1_SECURITY_HEADER(SymmetricEncryptionKey.h)
#include <vanetza/security/aes.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/encrypted_symmetric_key.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/encrypted_data.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <algorithm>
#include <string>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

class EncryptedDataCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.v3.encrypted_data";
    }

    std::string message(int value) const override
    {
        switch (static_cast<EncryptedDataError>(value)) {
            case EncryptedDataError::UnsupportedRecipientKey:
                return "ephemeral key of unsupported type or malformed";
            case EncryptedDataError::MissingCiphertext:
                return "encrypted data lacks an AES-CCM ciphertext";
            case EncryptedDataError::MissingPskRecipient:
                return "no pskRecipInfo references the key";
            case EncryptedDataError::MalformedNonce:
                return "AES-CCM nonce of invalid length";
            case EncryptedDataError::MalformedData:
                return "data cannot be decoded or carries no encrypted data";
            case EncryptedDataError::MissingRecipientKey:
                return "recipient certificate carries no encryption key";
            case EncryptedDataError::NonCanonicalRecipient:
                return "recipient certificate has no canonical encoding";
            default:
                return "unknown encrypted data error";
        }
    }
};

const asn1::AesCcmCiphertext* get_aes_ccm_ciphertext(const asn1::EtsiTs103097Data& data)
{
    if (data.content && data.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData) {
        const asn1::SymmetricCiphertext& ciphertext = data.content->choice.encryptedData.ciphertext;
        if (ciphertext.present == Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm) {
            return &ciphertext.choice.aes128ccm;
        }
    }
    return nullptr;
}

// true if any pskRecipInfo references the pre-shared key of the given identifier
bool references_psk(const asn1::EtsiTs103097Data& data, const HashedId8& psk_id)
{
    const auto& recipients = data.content->choice.encryptedData.recipients.list;
    for (int i = 0; i < recipients.count; ++i) {
        const asn1::RecipientInfo* recipient = recipients.array[i];
        if (recipient && recipient->present == Vanetza_Security2_RecipientInfo_PR_pskRecipInfo &&
                recipient->choice.pskRecipInfo == psk_id) {
            return true;
        }
    }
    return false;
}

// COER encoding of a pre-shared AES-128 key as SymmetricEncryptionKey (IEEE 1609.2 PreSharedKeyRecipientInfo)
ByteBuffer encode_symmetric_key(const Aes128Key& key)
{
    vanetza::asn1::asn1c_oer_wrapper<asn1::SymmetricEncryptionKey> psk_key(
        asn_DEF_Vanetza_Security2_SymmetricEncryptionKey);
    psk_key->present = Vanetza_Security2_SymmetricEncryptionKey_PR_aes128Ccm;
    vanetza::asn1::assign(psk_key->choice.aes128Ccm, key.octets);
    return psk_key.encode();
}

} // namespace

const std::error_category& encrypted_data_category() noexcept
{
    static const EncryptedDataCategory category {};
    return category;
}

std::error_code make_error_code(EncryptedDataError error) noexcept
{
    return std::error_code(static_cast<int>(error), encrypted_data_category());
}

EncryptedData::EncryptedData()
{
    m_struct->protocolVersion = 3;
    m_struct->content = vanetza::asn1::allocate<asn1::Ieee1609Dot2Content>();
    m_struct->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_encryptedData;
}

expected<EncryptedData> EncryptedData::decode(const byte_view_range& encoded)
{
    EncryptedData data;
    vanetza::asn1::asn1c_error error;
    data.SecuredData::decode(encoded, error);
    if (error || !data.is_encrypted()) {
        return make_error_code(EncryptedDataError::MalformedData);
    }
    return data;
}

std::error_code EncryptedData::encrypt(CryptoProvider& crypto, const Aes128Key& key, const byte_view_range& plaintext)
{
    const expected<AesCcmCiphertext> encrypted = crypto.encrypt_aes_ccm(key, plaintext);
    if (!encrypted) {
        return encrypted.error();
    }
    asn1::SymmetricCiphertext& ciphertext = m_struct->content->choice.encryptedData.ciphertext;
    ciphertext.present = Vanetza_Security2_SymmetricCiphertext_PR_aes128ccm;
    vanetza::asn1::assign(ciphertext.choice.aes128ccm.nonce, encrypted->nonce);
    vanetza::asn1::assign(ciphertext.choice.aes128ccm.ccmCiphertext, encrypted->ciphertext);
    return {};
}

std::error_code EncryptedData::add_certificate_recipient(const HashedId8& certificate,
    const EncryptedSymmetricKey& key)
{
    auto recipient = vanetza::asn1::make_unique<asn1::RecipientInfo>();
    recipient->present = Vanetza_Security2_RecipientInfo_PR_certRecipInfo;
    vanetza::asn1::assign(recipient->choice.certRecipInfo.recipientId, certificate.octets);

    asn1::EncryptedDataEncryptionKey& encrypted_key = recipient->choice.certRecipInfo.encKey;
    asn1::EciesP256EncryptedKey* ecies = nullptr;
    switch (key.public_key.type) {
        case KeyType::NistP256:
            encrypted_key.present = Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesNistP256;
            ecies = &encrypted_key.choice.eciesNistP256;
            break;
        case KeyType::BrainpoolP256r1:
            encrypted_key.present = Vanetza_Security2_EncryptedDataEncryptionKey_PR_eciesBrainpoolP256r1;
            ecies = &encrypted_key.choice.eciesBrainpoolP256r1;
            break;
        default:
            return make_error_code(EncryptedDataError::UnsupportedRecipientKey);
    }
    if (!assign(ecies->v, key.public_key)) {
        return make_error_code(EncryptedDataError::UnsupportedRecipientKey);
    }
    vanetza::asn1::assign(ecies->t, key.authentication_tag.octets);
    vanetza::asn1::assign(ecies->c, key.wrapped_key);

    ASN_SEQUENCE_ADD(&m_struct->content->choice.encryptedData.recipients.list, recipient.release());
    return {};
}

expected<ByteBuffer> EncryptedData::decrypt(CryptoProvider& crypto, const Aes128Key& key) const
{
    const asn1::AesCcmCiphertext* aes_ccm = get_aes_ccm_ciphertext(*m_struct);
    if (!aes_ccm) {
        return make_error_code(EncryptedDataError::MissingCiphertext);
    } else if (!references_psk(*m_struct, psk_recipient_id(crypto, key))) {
        return make_error_code(EncryptedDataError::MissingPskRecipient);
    }

    AesCcmCiphertext::Nonce nonce;
    if (aes_ccm->nonce.size != nonce.size()) {
        return make_error_code(EncryptedDataError::MalformedNonce);
    }
    std::copy_n(aes_ccm->nonce.buf, nonce.size(), nonce.begin());
    const AesCcmCiphertextView ciphertext { nonce, vanetza::asn1::create_byte_view(aes_ccm->ccmCiphertext) };
    return crypto.decrypt_aes_ccm(key, ciphertext);
}

expected<EncryptedData> encrypt_for_recipient(SecurityModule& security, CryptoProvider& crypto, const Aes128Key& key,
    const CertificateView& recipient, const byte_view_range& plaintext)
{
    const boost::optional<PublicKey> encryption_key = recipient.get_public_encryption_key();
    if (!encryption_key) {
        return make_error_code(EncryptedDataError::MissingRecipientKey);
    }
    const boost::optional<Sha256Hash> recipient_hash = calculate_recipient_hash(crypto, recipient);
    const boost::optional<HashedId8> recipient_id = recipient.calculate_digest(crypto);
    if (!recipient_hash || !recipient_id) {
        return make_error_code(EncryptedDataError::NonCanonicalRecipient);
    }
    const expected<EncryptedSymmetricKey> encrypted_key = security.encrypt_key(*encryption_key, key, *recipient_hash);
    if (!encrypted_key) {
        return encrypted_key.error();
    }

    EncryptedData data;
    std::error_code error = data.encrypt(crypto, key, plaintext);
    if (!error) {
        error = data.add_certificate_recipient(*recipient_id, *encrypted_key);
    }
    if (error) {
        return error;
    }
    return data;
}

boost::optional<Sha256Hash> calculate_recipient_hash(CryptoProvider& crypto, const CertificateView& recipient)
{
    const boost::optional<ByteBuffer> encoded = recipient.encode_canonical();
    if (!encoded) {
        return boost::none;
    }
    return crypto.calculate_sha256_hash(encoded->data(), encoded->size());
}

HashedId8 psk_recipient_id(CryptoProvider& crypto, const Aes128Key& key)
{
    const ByteBuffer bytes = encode_symmetric_key(key);
    return create_hashed_id8(crypto.calculate_sha256_hash(bytes.data(), bytes.size()));
}

} // namespace v3
} // namespace security
} // namespace vanetza
