#pragma once
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <list>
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
     * \param id hash identifier of the certificate
     * \return all stored certificates matching the passed identifier
     */
    virtual std::list<Certificate> lookup(HashedId8 id) const = 0;

    /**
     * Insert a Root CA certificate, i.e. consider it as trustworthy
     * \return error, e.g. CertificateStoreError::UnsuitableCertificate for no Root CA certificate
     */
    virtual std::error_code insert(const Certificate& trusted_certificate) = 0;
};

} // namespace v3
} // namespace security
} // namespace vanetza
