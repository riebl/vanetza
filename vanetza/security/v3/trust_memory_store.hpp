#pragma once
#include <vanetza/security/v3/trust_store.hpp>
#include <memory>
#include <unordered_map>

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

    std::shared_ptr<const CertificateView> lookup(const HashedId8& digest) const override;
    bool contains(const HashedId8& digest) const override;
    std::error_code insert(const Certificate& trusted_certificate) override;

private:
    CryptoProvider& m_crypto;
    std::unordered_map<HashedId8, std::shared_ptr<const Certificate>> m_certificates;
};

} // namespace v3
} // namespace security
} // namespace vanetza
