#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate_store_error.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

IssuerMemoryStore::IssuerMemoryStore(CryptoProvider& crypto) : m_crypto(crypto)
{
}

std::error_code IssuerMemoryStore::insert(const Certificate& certificate)
{
    if (!certificate.is_ca_certificate()) {
        return CertificateStoreError::UnsuitableCertificate;
    }
    auto digest = certificate.calculate_digest(m_crypto);
    if (!digest) {
        return CertificateStoreError::UncomputableDigest;
    }
    m_certificates[*digest] = std::make_shared<const Certificate>(certificate);
    return {};
}

std::shared_ptr<const CertificateView> IssuerMemoryStore::find_issuer(const HashedId8& digest) const
{
    auto it = m_certificates.find(digest);
    return it == m_certificates.end() ? nullptr : it->second;
}

} // namespace v3
} // namespace security
} // namespace vanetza
