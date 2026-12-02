#pragma once
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <memory>
#include <system_error>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Trusted Root CA certificates, i.e. the trust anchors of certificate chains
 */
class TrustStore
{
public:
    virtual ~TrustStore() = default;

    /**
     * \param digest Root CA's HashedId8
     * \return trusted Root CA certificate, or nullptr if unknown
     */
    virtual std::shared_ptr<const CertificateView> lookup(const HashedId8& digest) const = 0;

    // true if the certificate with this digest is a trust anchor
    virtual bool contains(const HashedId8& digest) const { return lookup(digest) != nullptr; }

    /**
     * Insert a Root CA certificate, i.e. consider it as trustworthy
     * \return error, e.g. CertificateStoreError::UnsuitableCertificate for no Root CA certificate
     */
    virtual std::error_code insert(const Certificate& trusted_certificate) = 0;
};

} // namespace v3
} // namespace security
} // namespace vanetza
