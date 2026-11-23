#include <vanetza/security/backend.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <boost/optional/optional.hpp>
#include <algorithm>
#include <array>
#include <stdexcept>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

// Hash(Hash(data) || Hash(signer))
template<typename HashFn>
ByteBuffer combine_hashes(HashFn hash, const ByteBuffer& payload, const ByteBuffer& encoded_cert)
{
    const auto data_hash = hash(payload);
    const auto cert_hash = hash(encoded_cert);
    ByteBuffer concat_hash;
    concat_hash.reserve(data_hash.size() + cert_hash.size());
    concat_hash.insert(concat_hash.end(), data_hash.begin(), data_hash.end());
    concat_hash.insert(concat_hash.end(), cert_hash.begin(), cert_hash.end());
    const auto message_hash = hash(concat_hash);
    return ByteBuffer(message_hash.begin(), message_hash.end());
}

// Hash(Hash(data) || Hash(signer)) of fixed-size hashes
boost::optional<SomeHash> combine_hashes(
    CryptoProvider& crypto, HashAlgorithm algo, const byte_view_range& payload, const byte_view_range& signer)
{
    const boost::optional<SomeHash> data_hash = calculate_hash(crypto, algo, payload);
    const boost::optional<SomeHash> signer_hash = calculate_hash(crypto, algo, signer);
    if (!data_hash || !signer_hash) {
        return boost::none;
    }
    const byte_view_range data_octets = octets(*data_hash);
    const byte_view_range signer_octets = octets(*signer_hash);
    std::array<std::uint8_t, 2 * Sha384Hash::length> concat_hash;
    const std::size_t concat_length = data_octets.size() + signer_octets.size();
    std::copy(signer_octets.begin(), signer_octets.end(),
        std::copy(data_octets.begin(), data_octets.end(), concat_hash.data()));
    return calculate_hash(crypto, algo, create_byte_view(concat_hash.data(), concat_length));
}

} // namespace

ByteBuffer calculate_message_hash(Backend& backend, HashAlgorithm hash_algo, const ByteBuffer& payload, const CertificateView& signing_cert)
{
    const boost::optional<ByteBuffer> encoded_cert = signing_cert.encode_canonical();
    if (!encoded_cert) {
        throw std::runtime_error("signing certificate has no encodable canonical form");
    }
    return combine_hashes([&backend, hash_algo](const ByteBuffer& data) {
        return backend.calculate_hash(hash_algo, data);
    }, payload, *encoded_cert);
}

boost::optional<SomeHash> calculate_message_hash(CryptoProvider& crypto, HashAlgorithm hash_algo,
    const byte_view_range& payload, const CertificateView* signing_cert)
{
    if (!signing_cert) {
        // self-signed: empty signer input
        return combine_hashes(crypto, hash_algo, payload, byte_view_range {});
    }

    const boost::optional<ByteBuffer> encoded_cert = signing_cert->encode_canonical();
    if (!encoded_cert) {
        return boost::none;
    }
    return combine_hashes(crypto, hash_algo, payload, create_byte_view(*encoded_cert));
}

boost::optional<SomeHash> calculate_message_hash(CryptoProvider& crypto, HashAlgorithm hash_algo,
    const ByteBuffer& payload, const CertificateView* signing_cert)
{
    return calculate_message_hash(crypto, hash_algo, create_byte_view(payload), signing_cert);
}

boost::optional<SomeHash> calculate_certificate_hash(CryptoProvider& crypto, HashAlgorithm hash_algo,
    const CertificateView& subject, const CertificateView* issuer)
{
    const boost::optional<Certificate> canonical = subject.canonicalize();
    if (canonical) {
        vanetza::asn1::asn1c_error error;
        const ByteBuffer tbs = vanetza::asn1::encode_oer(
            asn_DEF_Vanetza_Security2_ToBeSignedCertificate, &canonical->content()->toBeSigned, error);
        if (!error) {
            return calculate_message_hash(crypto, hash_algo, tbs, issuer);
        }
    }

    return boost::none;
}

HashAlgorithm specified_hash_algorithm(KeyType key_type)
{
    switch (key_type) {
        case KeyType::NistP256:
        case KeyType::BrainpoolP256r1:
            return HashAlgorithm::SHA256;
        case KeyType::BrainpoolP384r1:
            return HashAlgorithm::SHA384;
        default:
            return HashAlgorithm::Unspecified;
    }
}

} // namespace v3
} // namespace security
} // namespace vanetza
