#include <vanetza/security/pqc/hybrid_certificate.hpp>
#include <vanetza/security/pqc/hybrid_signature_verifier.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <utility>

namespace vanetza
{
namespace security
{
namespace pqc
{

HybridSignatureVerifier::HybridSignatureVerifier(CryptoProvider& crypto, di::Injected<Backend> pqc_backend,
    Policy policy) :
    m_crypto(crypto), m_pqc_backend(std::move(pqc_backend)), m_policy(policy), m_classical_verifier(crypto)
{
}

HybridSignatureVerifier::HybridSignatureVerifier(CryptoProvider& crypto, std::unique_ptr<Backend> pqc_backend,
    Policy policy) :
    HybridSignatureVerifier(crypto, di::Injected<Backend> { std::move(pqc_backend) }, policy)
{
}

HybridSignatureVerifier::HybridSignatureVerifier(CryptoProvider& crypto, Backend& pqc_backend, Policy policy) :
    HybridSignatureVerifier(crypto, di::Injected<Backend> { pqc_backend }, policy)
{
}

auto HybridSignatureVerifier::verify(const v3::CertificateView& subject, const v3::CertificateView& issuer) const
    -> Verdict
{
    const Verdict classical = m_classical_verifier.verify(subject, issuer);
    if (classical != Verdict::Valid || m_policy == Policy::ClassicalOnly) {
        return classical;
    }
    if (!m_pqc_backend) {
        return Verdict::Misconfiguration;
    }

    switch (alternative_material_state(subject)) {
        case MaterialState::Inconsistent:
            return Verdict::InvalidSignature;
        case MaterialState::None:
            return m_policy == Policy::HybridIfPresent ? Verdict::Valid : Verdict::MissingSignature;
        default:
            return verify_alternative_certificate(subject, &issuer, m_crypto, *m_pqc_backend) ?
                Verdict::Valid : Verdict::InvalidSignature;
    }
}

} // namespace pqc
} // namespace security
} // namespace vanetza
