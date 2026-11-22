#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

class CertificateTrustList;

class TrustListStorage
{
public:
    virtual ~TrustListStorage() = default;
    // error, e.g. Error::MissingDigest for a CTL without known signer
    virtual std::error_code store(const CertificateTrustList&) = 0;
    // CTL signed by given digest or error, e.g. Error::NotFound if none is stored
    virtual expected<CertificateTrustList> fetch(const security::HashedId8&) const = 0;
};

} // namespace pki
} // namespace vanetza
