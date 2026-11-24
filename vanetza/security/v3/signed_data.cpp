#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Ieee1609Dot2Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/asn1/typed_codec.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <string>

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
    if (!data.tbsData) {
        return boost::none;
    }
    vanetza::asn1::asn1c_error error;
    const ByteBuffer tbs = vanetza::asn1::encode_oer(*data.tbsData, error);
    if (error) {
        return boost::none;
    }
    return calculate_message_hash(crypto, hash_algorithm(data), tbs, signer);
}

expected<bool> verify_signature(CryptoProvider& crypto, const asn1::SignedData& data, const CertificateView& signer)
{
    const boost::optional<PublicKey> public_key = signer.get_public_key();
    if (!public_key) {
        return make_error_code(SignedDataError::MissingSignerKey);
    }
    const boost::optional<Signature> signature = from_asn1(data.signature);
    if (!signature) {
        return make_error_code(SignedDataError::UnsupportedSignature);
    }
    const HashAlgorithm algorithm = hash_algorithm(data);
    if (algorithm == HashAlgorithm::Unspecified) {
        return make_error_code(SignedDataError::UnsupportedHashAlgorithm);
    }

    vanetza::asn1::asn1c_error error;
    const ByteBuffer tbs = data.tbsData ? vanetza::asn1::encode_oer(*data.tbsData, error) : ByteBuffer {};
    if (!data.tbsData || error) {
        return make_error_code(SignedDataError::MalformedSignedData);
    }
    const boost::optional<SomeHash> digest = calculate_message_hash(crypto, algorithm, tbs, &signer);
    if (!digest) {
        // algorithm is supported and data is encoded, only the signer's canonical encoding can fail
        return make_error_code(SignedDataError::NonCanonicalSigner);
    }
    return verify_hash(crypto, *digest, *signature, *public_key);
}

namespace
{

class SignedDataCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.signed_data";
    }

    std::string message(int value) const override
    {
        switch (static_cast<SignedDataError>(value)) {
            case SignedDataError::MalformedSignedData:
                return "malformed signed data";
            case SignedDataError::UnsupportedHashAlgorithm:
                return "unsupported hash algorithm";
            case SignedDataError::UnsupportedSignature:
                return "unsupported signature";
            case SignedDataError::NonCanonicalSigner:
                return "signer certificate has no canonical encoding";
            case SignedDataError::MissingSignerKey:
                return "signer certificate carries no usable verification key";
            default:
                return "unknown signed data error";
        }
    }
};

} // namespace

const std::error_category& signed_data_category() noexcept
{
    static const SignedDataCategory category {};
    return category;
}

std::error_code make_error_code(SignedDataError error) noexcept
{
    return std::error_code(static_cast<int>(error), signed_data_category());
}

} // namespace v3
} // namespace security
} // namespace vanetza
