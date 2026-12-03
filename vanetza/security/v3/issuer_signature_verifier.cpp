#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/issuer_signature_verifier.hpp>
#include <vanetza/security/v3/signature.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

DefaultSignatureVerifier::DefaultSignatureVerifier(CryptoProvider& crypto) : m_crypto(crypto)
{
}

auto DefaultSignatureVerifier::verify(const CertificateView& subject, const CertificateView& issuer) const
    -> Verdict
{
    const expected<bool> verified = verify_certificate_signature(m_crypto, subject, &issuer);
    if (verified.has_value()) {
        return *verified ? Verdict::Valid : Verdict::InvalidSignature;
    } else if (verified.error() == CertificateSignatureError::MissingSignature) {
        return Verdict::MissingSignature;
    } else if (verified.error() == CertificateSignatureError::UnsupportedSignature) {
        return Verdict::UnsupportedSignature;
    } else if (verified.error() == CertificateSignatureError::NonCanonicalCertificate) {
        return Verdict::NonCanonicalCertificate;
    } else {
        return Verdict::UnusableIssuerKey;
    }
}

} // namespace v3
} // namespace security
} // namespace vanetza
