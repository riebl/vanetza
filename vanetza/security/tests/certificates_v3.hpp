#pragma once
#include <vanetza/common/clock.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <chrono>

namespace vanetza
{
namespace security
{
// forward declarations
class CryptoProvider;
class SecurityModule;

namespace v3
{

// properties of an unsigned test certificate
struct TestCertificateParameters
{
    Clock::time_point start; // begin of validity
    std::chrono::hours validity = std::chrono::hours(168);
    const PublicKey* encryption_key = nullptr;
    bool self_issued = true; // otherwise issued by a fictitious certificate
};

/**
 * Create an unsigned explicit test certificate of a verification key without permissions
 * An uncompressed verification key makes it non-canonical.
 */
Certificate make_test_certificate(const PublicKey& verification_key, const TestCertificateParameters& parameters = {});

/**
 * Create an unsigned authorization ticket of a public key permitting DENM for 168 hours.
 * Its issuer is fictitious, i.e. it is no part of a validatable certificate chain.
 */
Certificate make_test_authorization_ticket(const PublicKey& key, Clock::time_point start);

/**
 * Create an unsigned authorization authority certificate of a public key permitted to issue any permission.
 * Its issuer is fictitious like the one of make_test_authorization_ticket.
 */
Certificate make_test_authorization_authority(const PublicKey& key, Clock::time_point start);

// NIST P-256 public key whose x-coordinate exceeds the curve's prime, i.e. the key is no point of the curve
PublicKey unusable_public_key();

/**
 * Restrict a certificate's validity region to a circle
 * \param latitude center's latitude in degrees
 * \param longitude center's longitude in degrees
 * \param radius circle's radius in meters
 */
void restrict_region(Certificate& certificate, double latitude, double longitude, double radius);

/**
 * Issue a test certificate, i.e. refer to its issuer by digest and sign it by the issuer's key
 * (IEEE 1609.2 clause 5.3.1.2.2)
 * \throw std::runtime_error if the certificate cannot be signed
 */
Certificate issue_test_certificate(CryptoProvider& crypto, SecurityModule& module, Certificate subject,
    const Certificate& issuer, const KeyReference& issuer_key);

} // namespace v3
} // namespace security
} // namespace vanetza
