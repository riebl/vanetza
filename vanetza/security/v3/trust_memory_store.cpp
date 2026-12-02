#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate_store_error.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

TrustMemoryStore::TrustMemoryStore(CryptoProvider& crypto) : m_crypto(crypto)
{
}

std::error_code TrustMemoryStore::insert(const Certificate& certificate)
{
    if (!certificate.issuer_is_self()) {
        return CertificateStoreError::UnsuitableCertificate;
    }
    auto id = certificate.calculate_digest(m_crypto);
    if (!id) {
        return CertificateStoreError::UncomputableDigest;
    }
    m_certificates[*id] = std::make_shared<const Certificate>(certificate);
    return {};
}

std::shared_ptr<const CertificateView> TrustMemoryStore::lookup(const HashedId8& digest) const
{
    auto it = m_certificates.find(digest);
    return it == m_certificates.end() ? nullptr : it->second;
}

bool TrustMemoryStore::contains(const HashedId8& digest) const
{
    return m_certificates.count(digest) > 0;
}

} // namespace v3
} // namespace security
} // namespace vanetza
