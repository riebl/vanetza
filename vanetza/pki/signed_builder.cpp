#include <vanetza/pki/signed_builder.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/hash.hpp>

namespace vanetza
{
namespace pki
{

namespace
{

// sign prepared signed data with SCR as PSID
expected<security::v3::SignedData> sign_for_pki(security::SecurityModule& security, security::CryptoProvider& crypto,
    const security::KeyReference& key, const security::v3::CertificateView* signer, security::v3::SignedData data,
    Clock::time_point generation_time)
{
    data.set_its_aid(aid::SCR);
    data.set_generation_time(generation_time);
    const std::error_code error = data.sign(security, crypto, key, signer);
    if (error) {
        return error;
    }
    return data;
}

} // namespace

expected<security::v3::SignedData> create_signed(security::SecurityModule& security, security::CryptoProvider& crypto,
    const security::KeyReference& key, const security::v3::CertificateView* signer, const byte_view_range& payload,
    Clock::time_point generation_time)
{
    security::v3::SignedData data;
    data.set_payload(payload);
    return sign_for_pki(security, crypto, key, signer, std::move(data), generation_time);
}

expected<security::v3::SignedData> create_external_signed(security::SecurityModule& security,
    security::CryptoProvider& crypto, const security::KeyReference& key, const security::v3::CertificateView* signer,
    const byte_view_range& external_payload, Clock::time_point generation_time)
{
    const expected<security::PublicKey> public_key = security.public_key(key);
    if (!public_key) {
        return public_key.error();
    }
    const boost::optional<security::SomeHash> hash = security::calculate_hash(
        crypto, security::v3::specified_hash_algorithm(public_key->type), external_payload);
    if (!hash) {
        return make_error_code(security::v3::SignedDataError::UnsupportedHashAlgorithm);
    }

    security::v3::SignedData data;
    data.set_external_payload_hash(*hash);
    return sign_for_pki(security, crypto, key, signer, std::move(data), generation_time);
}

} // namespace pki
} // namespace vanetza
