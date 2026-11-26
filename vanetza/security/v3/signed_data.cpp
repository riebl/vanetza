#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Ieee1609Dot2Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/typed_codec.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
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

asn1::SignedData* get_signed_data(asn1::Ieee1609Dot2Data& data)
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
    // IEEE 1609.2 clause 5.3.1.2.2: the hash algorithm is bound to the curve of the signer's key
    const HashAlgorithm algorithm = hash_algorithm(data);
    if (algorithm == HashAlgorithm::Unspecified || algorithm != specified_hash_algorithm(public_key->type)) {
        return make_error_code(SignedDataError::UnsupportedHashAlgorithm);
    }

    vanetza::asn1::asn1c_error error;
    const ByteBuffer tbs = data.tbsData ? vanetza::asn1::encode_oer(*data.tbsData, error) : ByteBuffer {};
    if (!data.tbsData || error) {
        return make_error_code(SignedDataError::MalformedData);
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
            case SignedDataError::MalformedData:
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

SignedData::SignedData()
{
    m_struct->protocolVersion = 3;
    m_struct->content = vanetza::asn1::allocate<asn1::Ieee1609Dot2Content>();
    m_struct->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
    asn1::SignedData* data = vanetza::asn1::allocate<asn1::SignedData>();
    m_struct->content->choice.signedData = data;
    data->tbsData = vanetza::asn1::allocate<asn1::ToBeSignedData>();
    data->tbsData->payload = vanetza::asn1::allocate<asn1::SignedDataPayload>();
}

expected<SignedData> SignedData::decode(const byte_view_range& encoded)
{
    SignedData data;
    vanetza::asn1::asn1c_error error;
    data.SecuredData::decode(encoded, error);
    if (error || !data.is_signed()) {
        return make_error_code(SignedDataError::MalformedData);
    }
    return data;
}

void SignedData::set_payload(const byte_view_range& payload)
{
    asn1::SignedData* data = get_signed_data(*m_struct);
    asn1::SignedDataPayload& signed_payload = *data->tbsData->payload;
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_HashedData, signed_payload.extDataHash);
    signed_payload.extDataHash = nullptr;
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_Ieee1609Dot2Data, signed_payload.data);

    signed_payload.data = vanetza::asn1::allocate<asn1::Ieee1609Dot2Data>();
    signed_payload.data->protocolVersion = 3;
    signed_payload.data->content = vanetza::asn1::allocate<asn1::Ieee1609Dot2Content>();
    signed_payload.data->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    vanetza::asn1::assign(signed_payload.data->content->choice.unsecuredData, payload);
}

void SignedData::set_external_payload_hash(const SomeHash& hash)
{
    asn1::SignedData* data = get_signed_data(*m_struct);
    asn1::SignedDataPayload& signed_payload = *data->tbsData->payload;
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_Ieee1609Dot2Data, signed_payload.data);
    signed_payload.data = nullptr;
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_HashedData, signed_payload.extDataHash);

    signed_payload.extDataHash = vanetza::asn1::allocate<asn1::HashedData>();
    if (hash_algorithm(hash) == HashAlgorithm::SHA384) {
        signed_payload.extDataHash->present = Vanetza_Security2_HashedData_PR_sha384HashedData;
        vanetza::asn1::assign(signed_payload.extDataHash->choice.sha384HashedData, octets(hash));
    } else {
        signed_payload.extDataHash->present = Vanetza_Security2_HashedData_PR_sha256HashedData;
        vanetza::asn1::assign(signed_payload.extDataHash->choice.sha256HashedData, octets(hash));
    }
}

void SignedData::set_its_aid(ItsAid its_aid)
{
    asn1::SignedData* data = get_signed_data(*m_struct);
    data->tbsData->headerInfo.psid = its_aid;
}

void SignedData::set_generation_time(Clock::time_point time)
{
    asn1::SignedData* data = get_signed_data(*m_struct);
    asn1::HeaderInfo& header = data->tbsData->headerInfo;
    if (!header.generationTime) {
        header.generationTime = vanetza::asn1::allocate<asn1::Time64>();
    }
    // fails only if memory allocation fails, like asn1::assign
    if (asn_uint642INTEGER(header.generationTime, convert_time64(time)) != 0) {
        throw vanetza::asn1::asn1c_exception(vanetza::asn1::asn1c_error(vanetza::asn1::ErrorCode::OutOfMemory));
    }
}

std::error_code SignedData::sign(SecurityModule& security, CryptoProvider& crypto, const KeyReference& key,
    const CertificateView* signer)
{
    asn1::SignedData& data = *get_signed_data(*m_struct);
    // IEEE 1609.2 clause 5.3.1.2.2: the hash algorithm is bound to the curve
    const expected<PublicKey> public_key = security.public_key(key);
    if (!public_key) {
        return public_key.error();
    } else if (!set_hash_algorithm(data, specified_hash_algorithm(public_key->type))) {
        return make_error_code(SignedDataError::UnsupportedHashAlgorithm);
    }

    vanetza::asn1::reset(data.signer);
    if (signer) {
        const boost::optional<HashedId8> digest = signer->calculate_digest(crypto);
        if (!digest) {
            return make_error_code(SignedDataError::NonCanonicalSigner);
        }
        data.signer.present = Vanetza_Security2_SignerIdentifier_PR_digest;
        vanetza::asn1::assign(data.signer.choice.digest, digest->octets);
    } else {
        data.signer.present = Vanetza_Security2_SignerIdentifier_PR_self;
    }

    const boost::optional<SomeHash> hash = calculate_message_hash(crypto, data, signer);
    if (!hash) {
        return make_error_code(SignedDataError::MalformedData);
    }
    const expected<Signature> signature = security.sign(octets(*hash), key);
    if (!signature) {
        return signature.error();
    } else if (!assign(data.signature, *signature)) {
        return make_error_code(SignedDataError::UnsupportedSignature);
    }
    return {};
}

} // namespace v3
} // namespace security
} // namespace vanetza
