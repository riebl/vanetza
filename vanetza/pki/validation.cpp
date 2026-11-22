#include <vanetza/pki/validation.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/keys.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <algorithm>
#include <array>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashAlgorithm;
using security::HashedId8;
using security::PublicKey;
using security::Sha256Hash;
using security::Sha384Hash;
using security::Signature;
using security::v3::Certificate;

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
    HashAlgorithm hash_algo = get_hash_algorithm(data);
    boost::optional<PublicKey> public_key = security::v3::get_public_key(cert);
    if (!public_key) {
        return false;
    }
    Signature signature = make_signature(data.signature);

    if (hash_algo == HashAlgorithm::SHA256) {
        boost::optional<Sha256Hash> digest = calculate_digest<Sha256Hash>(crypto, *data.tbsData, &cert);
        return digest && is_verified(crypto.verify(*digest, signature, *public_key));
    } else if (hash_algo == HashAlgorithm::SHA384) {
        boost::optional<Sha384Hash> digest = calculate_digest<Sha384Hash>(crypto, *data.tbsData, &cert);
        return digest && is_verified(crypto.verify(*digest, signature, *public_key));
    } else {
        return false;
    }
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

namespace
{

// combine hash of to-be-signed data with hash of signer's canonical certificate or of the empty string
template<typename Hash, typename HashFn>
boost::optional<Hash> combine_digest(HashFn hash, const Vanetza_Security2_ToBeSignedData_t& data,
    const Vanetza_Security2_Certificate_t* signer)
{
    const ByteBuffer signer_encoding = signer ? security::v3::encode_canonical(*signer).value_or(ByteBuffer {}) :
                                                ByteBuffer {};
    if (signer && signer_encoding.empty()) {
        return boost::none;
    }

    asn1::asn1c_error encoding_error;
    const ByteBuffer tbs = asn1::encode_oer(asn_DEF_Vanetza_Security2_ToBeSignedData, &data, encoding_error);
    if (encoding_error) {
        return boost::none;
    }
    const Hash tbs_hash = hash(tbs);
    const Hash signer_hash = hash(signer_encoding);
    std::array<std::uint8_t, 2 * Hash::length> concat_hash;
    std::copy(tbs_hash.octets.begin(), tbs_hash.octets.end(), concat_hash.begin());
    std::copy(signer_hash.octets.begin(), signer_hash.octets.end(), concat_hash.begin() + Hash::length);
    return hash(ByteBuffer { concat_hash.begin(), concat_hash.end() });
}

} // namespace

template<>
boost::optional<Sha256Hash> calculate_digest(CryptoProvider& crypto, const Vanetza_Security2_ToBeSignedData_t& data,
    const Vanetza_Security2_Certificate_t* signer)
{
    return combine_digest<Sha256Hash>([&crypto](const ByteBuffer& buffer) {
        return crypto.calculate_sha256_hash(buffer.data(), buffer.size());
    }, data, signer);
}

template<>
boost::optional<Sha384Hash> calculate_digest(CryptoProvider& crypto, const Vanetza_Security2_ToBeSignedData_t& data,
    const Vanetza_Security2_Certificate_t* signer)
{
    return combine_digest<Sha384Hash>([&crypto](const ByteBuffer& buffer) {
        return crypto.calculate_sha384_hash(buffer.data(), buffer.size());
    }, data, signer);
}

} // namespace pki
} // namespace vanetza
