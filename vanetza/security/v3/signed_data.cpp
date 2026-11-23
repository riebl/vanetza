#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Ieee1609Dot2Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/asn1/typed_codec.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <vanetza/security/v3/signed_data.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

const asn1::SignedData* get_signed_data(const asn1::Ieee1609Dot2Data& data)
{
    if (data.content && data.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        return data.content->choice.signedData;
    } else {
        return nullptr;
    }
}

const asn1::Opaque* get_unsecured_data(const asn1::Ieee1609Dot2Data& data)
{
    if (data.content && data.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData) {
        return &data.content->choice.unsecuredData;
    } else {
        return nullptr;
    }
}

const asn1::Opaque* get_signed_payload(const asn1::SignedData& data)
{
    const asn1::Ieee1609Dot2Data* inner = data.tbsData && data.tbsData->payload ? data.tbsData->payload->data : nullptr;
    return inner ? get_unsecured_data(*inner) : nullptr;
}

const asn1::Opaque* get_signed_payload(const asn1::Ieee1609Dot2Data& data)
{
    const asn1::SignedData* signed_data = get_signed_data(data);
    return signed_data ? get_signed_payload(*signed_data) : nullptr;
}

HashAlgorithm hash_algorithm(const asn1::SignedData& data)
{
    switch (data.hashId) {
        case Vanetza_Security2_HashAlgorithm_sha256:
            return HashAlgorithm::SHA256;
        case Vanetza_Security2_HashAlgorithm_sha384:
            return HashAlgorithm::SHA384;
        default:
            return HashAlgorithm::Unspecified;
    }
}

bool set_hash_algorithm(asn1::SignedData& data, HashAlgorithm algorithm)
{
    switch (algorithm) {
        case HashAlgorithm::SHA256:
            data.hashId = Vanetza_Security2_HashAlgorithm_sha256;
            return true;
        case HashAlgorithm::SHA384:
            data.hashId = Vanetza_Security2_HashAlgorithm_sha384;
            return true;
        default:
            return false;
    }
}

boost::optional<SomeHash> calculate_message_hash(
    CryptoProvider& crypto, const asn1::SignedData& data, const CertificateView* signer)
{
    vanetza::asn1::asn1c_error error;
    const ByteBuffer tbs = vanetza::asn1::encode_oer(*data.tbsData, error);
    if (error) {
        return boost::none;
    }
    return calculate_message_hash(crypto, hash_algorithm(data), tbs, signer);
}

bool verify_signature(CryptoProvider& crypto, const asn1::SignedData& data, const CertificateView& signer)
{
    const boost::optional<PublicKey> public_key = signer.get_public_key();
    const boost::optional<Signature> signature = from_asn1(data.signature);
    const boost::optional<SomeHash> digest = calculate_message_hash(crypto, data, &signer);
    if (!public_key || !signature || !digest) {
        return false;
    }
    const expected<bool> verified = verify_hash(crypto, *digest, *signature, *public_key);
    return verified.has_value() && *verified;
}

} // namespace v3
} // namespace security
} // namespace vanetza
