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
 * Trusted certificates, i.e. the trust anchors of certificate chains
 *
 * A trust anchor is a trusted Root CA or any other CA known to be trustworthy (TS 102 941 clause 7.1),
 * which certificates are trusted is the station's policy.
 */
class TrustStore
{
public:
    virtual ~TrustStore() = default;

    /**
     * \param digest trusted certificate's HashedId8
     * \return trusted certificate, or nullptr if unknown
     */
    virtual std::shared_ptr<const CertificateView> lookup(const HashedId8& digest) const = 0;

    // true if the certificate with this digest is a trust anchor
    virtual bool contains(const HashedId8& digest) const { return lookup(digest) != nullptr; }

    /**
     * Insert a certificate considered as trustworthy, i.e. a trust anchor
     * \return error, e.g. CertificateStoreError::UncomputableDigest
     */
    virtual std::error_code insert(const Certificate& trusted_certificate) = 0;
};

} // namespace v3
} // namespace security
} // namespace vanetza
