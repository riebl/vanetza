#pragma once
#include <vanetza/security/v3/certificate_validator.hpp>

namespace vanetza
{
namespace security
{

// forward declaration
class CryptoProvider;

namespace v3
{

// forward declaration
class CertificateView;

/**
 * Verifies an issuer's signature of a certificate
 */
class IssuerSignatureVerifier
{
public:
    using Verdict = CertificateValidator::Verdict;

    virtual ~IssuerSignatureVerifier() = default;

    /**
     * \param subject certificate signed by issuer
     * \param issuer issuing certificate
     * \return Valid or the reason of rejection, e.g. InvalidSignature
     */
    virtual Verdict verify(const CertificateView& subject, const CertificateView& issuer) const = 0;
};

/**
 * Verifies the classical issuer signature of IEEE 1609.2 clause 5.3.1
 */
class DefaultSignatureVerifier : public IssuerSignatureVerifier
{
public:
    explicit DefaultSignatureVerifier(CryptoProvider& crypto);

    Verdict verify(const CertificateView& subject, const CertificateView& issuer) const override;

private:
    CryptoProvider& m_crypto;
};

} // namespace v3
} // namespace security
} // namespace vanetza
