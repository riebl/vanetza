#pragma once
#include <vanetza/security/v3/trust_store.hpp>
#include <map>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * TrustStore keeping its Root CA certificates in memory
 */
class TrustMemoryStore : public TrustStore
{
public:
    explicit TrustMemoryStore(CryptoProvider& crypto);

    std::list<Certificate> lookup(HashedId8 id) const override;
    std::error_code insert(const Certificate& trusted_certificate) override;

private:
    CryptoProvider& m_crypto;
    std::multimap<HashedId8, Certificate> m_certificates;
};

} // namespace v3
} // namespace security
} // namespace vanetza
