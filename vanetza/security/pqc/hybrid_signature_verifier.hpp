#pragma once
#include <vanetza/security/pqc/fndsa512.hpp>
#include <vanetza/security/v3/issuer_signature_verifier.hpp>

namespace vanetza
{
namespace security
{
namespace pqc
{

/**
 * Verifies the nested issuer signatures of hybrid certificates
 *
 * This class is compiled only for the experimental profile. The classical signature is verified first, the
 * alternative FN-DSA-512 signature according to the verification policy.
 */
class HybridSignatureVerifier : public v3::IssuerSignatureVerifier
{
public:
    enum class Policy
    {
        ClassicalOnly,
        HybridIfPresent,
        HybridRequired,
    };

    HybridSignatureVerifier(CryptoProvider& crypto, Backend& pqc_backend, Policy policy);

    Verdict verify(const v3::CertificateView& subject, const v3::CertificateView& issuer) const override;

private:
    CryptoProvider& m_crypto;
    Backend& m_pqc_backend;
    Policy m_policy;
    v3::DefaultSignatureVerifier m_classical_verifier;
};

} // namespace pqc
} // namespace security
} // namespace vanetza
