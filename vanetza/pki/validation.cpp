#include <vanetza/pki/validation.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include <vanetza/asn1/typed_codec.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <algorithm>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashAlgorithm;
using security::HashedId8;
using security::PublicKey;
using security::Sha256Hash;
using security::Signature;
using security::SomeHash;
using security::v3::Certificate;
using security::v3::CertificateView;

// anything but a valid signature leaves received data unverified, e.g. an unusable public key or a module failure
static bool is_verified(const expected<bool>& verified)
{
    return verified.has_value() && *verified;
}

bool check_request_hash(const Sha256Hash& request_digest, const ByteBuffer& response_hash)
{
    constexpr std::size_t request_hash_length = 16;
    return response_hash.size() == request_hash_length &&
           std::equal(response_hash.begin(), response_hash.end(), request_digest.octets.begin());
}

bool validate(CryptoProvider& crypto, const Vanetza_Security2_EtsiTs103097Data_t& data, const Certificate& cert)
{
    const Vanetza_Security2_SignedData_t* signed_data = get_signed_data(data);
    if (signed_data) {
        return validate(crypto, *signed_data, *cert);
    } else {
        return false;
    }
}

bool validate(CryptoProvider& crypto, const Vanetza_Security2_SignedData_t& data,
    const Vanetza_Security2_Certificate_t& cert)
{
    boost::optional<PublicKey> public_key = security::v3::get_public_key(cert);
    if (!public_key) {
        return false;
    }

    const CertificateView signer { &cert };
    const boost::optional<SomeHash> digest = calculate_message_hash(crypto, data, &signer);
    const boost::optional<Signature> signature = security::v3::from_asn1(data.signature);
    return digest && signature && is_verified(security::verify_hash(crypto, *digest, *signature, *public_key));
}

const Vanetza_Security2_SignedData_t* get_signed_data(const Vanetza_Security2_EtsiTs103097Data_t& data)
{
    const Vanetza_Security2_SignedData_t* result = nullptr;
    if (data.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        result = data.content->choice.signedData;
    }
    return result;
}

const Vanetza_Security2_Opaque_t* get_unsecured_data(const Vanetza_Security2_EtsiTs103097Data_t& data)
{
    const Vanetza_Security2_Opaque_t* result = nullptr;
    if (data.content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData) {
        result = &data.content->choice.unsecuredData;
    }
    return result;
}

bool signed_by(CryptoProvider& crypto, const Vanetza_Security2_SignedData_t& data, const HashedId8& digest)
{
    bool result = false;
    if (data.signer.present == Vanetza_Security2_SignerIdentifier_PR_digest) {
        result = (data.signer.choice.digest == digest);
    } else if (data.signer.present == Vanetza_Security2_SignerIdentifier_PR_certificate) {
        if (data.signer.choice.certificate.list.count >= 1) {
            boost::optional<HashedId8> cert_hid8 =
                security::v3::calculate_digest(crypto, *data.signer.choice.certificate.list.array[0]);
            result = (cert_hid8 == digest);
        }
    }

    return result;
}

HashAlgorithm get_hash_algorithm(const Vanetza_Security2_SignedData_t& data)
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

boost::optional<SomeHash> calculate_message_hash(
    CryptoProvider& crypto, const security::v3::asn1::SignedData& data, const CertificateView* signer)
{
    asn1::asn1c_error error;
    const ByteBuffer tbs = asn1::encode_oer(*data.tbsData, error);
    if (error) {
        return boost::none;
    }
    return security::v3::calculate_message_hash(crypto, get_hash_algorithm(data), tbs, signer);
}

} // namespace pki
} // namespace vanetza
