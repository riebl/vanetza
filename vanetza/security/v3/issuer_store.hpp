#pragma once
#include <vanetza/security/v3/issuer_lookup.hpp>
#include <system_error>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Issuer certificates which can be extended, e.g. by AA certificates received from peers
 */
class IssuerStore : public IssuerLookup
{
public:
    /**
     * Insert or replace a CA certificate, keyed by its own HashedId8 digest
     * \return error, e.g. CertificateStoreError::UnsuitableCertificate for no CA certificate
     */
    virtual std::error_code insert(const Certificate& certificate) = 0;
};

} // namespace v3
} // namespace security
} // namespace vanetza
