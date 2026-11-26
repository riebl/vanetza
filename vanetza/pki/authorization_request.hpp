#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/encrypted_request.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/psid_ssp.hpp>
#include <vanetza/security/public_key.hpp>
#include <boost/optional/optional.hpp>
#include <chrono>
#include <list>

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

// requested validity period of an authorization ticket, the AA decides within its bounds
struct ValidityPeriodHint
{
    Clock::time_point start;
    std::chrono::hours duration;
};

/**
 * Parameters of an authorization request with encrypted EC signature (TS 102 941 §6.2.3.3.1)
 */
struct AuthorizationRequestParameters
{
    const security::v3::CertificateView* ec = nullptr; // current EC signing the EC proof, mandatory
    security::KeyReference ec_key; // private key of the current EC
    const security::v3::CertificateView* ea_certificate = nullptr; // recipient of the EC proof, mandatory
    const security::v3::CertificateView* aa_certificate = nullptr; // recipient of the request, mandatory
    security::PublicKey verification_key; // to be certified
    security::KeyReference pop_signer_key; // private key of verification_key, signs the proof of possession
    boost::optional<security::PublicKey> at_encryption_key; // encryption key embedded in the AT
    std::list<security::PsidSsp> permissions; // requested permissions, must not be empty
    boost::optional<ValidityPeriodHint> validity_period;
    bool include_pop = true; // AuthorizationRequestMessageWithPop, required by deployed AAs
    Clock::time_point generation_time; // of the signed data
};

/**
 * Build the authorization request before its encryption for the AA
 * \return encoded request, error InvalidRequest or MissingDigest, errors of security module, signing and
 *         encryption pass through
 */
expected<ByteBuffer> build_signed_authorization_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const AuthorizationRequestParameters& parameters);

/**
 * Build the authorization request encrypted for the AA
 * \return request and its key for decrypting the response, errors like build_signed_authorization_request
 */
expected<EncryptedRequest> build_authorization_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const AuthorizationRequestParameters& parameters);

} // namespace pki
} // namespace vanetza
