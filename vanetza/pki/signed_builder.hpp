#pragma once

#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/v3/signed_data.hpp>

namespace vanetza
{

namespace security
{

class CryptoProvider;
class SecurityModule;

namespace v3
{
class CertificateView;
} // namespace v3

} // namespace security

namespace pki
{

/**
 * Sign a payload carried inline for the PKI (TS 102 941), its PSID is SCR
 * \param security security module holding the key
 * \param crypto crypto provider calculating the hashes
 * \param key signing key
 * \param signer certificate of key, nullptr for self-signed data, e.g. proof of possession
 * \param payload signed payload
 * \param generation_time generation time of the signed data
 * \return signed data, error of security module or SignedDataError
 */
expected<security::v3::SignedData> create_signed(security::SecurityModule& security, security::CryptoProvider& crypto,
    const security::KeyReference& key, const security::v3::CertificateView* signer, const byte_view_range& payload,
    Clock::time_point generation_time);

/**
 * Sign an external payload by its hash for the PKI (TS 102 941 §6.2.3.3.1), its PSID is SCR
 *
 * The payload is hashed by the algorithm bound to the key's curve, just like the signed data.
 * Parameters and result are like create_signed().
 */
expected<security::v3::SignedData> create_external_signed(security::SecurityModule& security,
    security::CryptoProvider& crypto, const security::KeyReference& key, const security::v3::CertificateView* signer,
    const byte_view_range& external_payload, Clock::time_point generation_time);

} // namespace pki
} // namespace vanetza
