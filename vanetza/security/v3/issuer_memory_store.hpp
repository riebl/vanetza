#pragma once
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/issuer_store.hpp>
#include <memory>
#include <unordered_map>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * IssuerStore keeping its CA certificates in memory
 */
class IssuerMemoryStore : public IssuerStore
{
public:
    explicit IssuerMemoryStore(CryptoProvider& crypto);

    std::error_code insert(const Certificate& certificate) override;
    std::shared_ptr<const CertificateView> find_issuer(const HashedId8& digest) const override;

private:
    CryptoProvider& m_crypto;
    std::unordered_map<HashedId8, std::shared_ptr<const Certificate>> m_certificates;
};

} // namespace v3
} // namespace security
} // namespace vanetza
