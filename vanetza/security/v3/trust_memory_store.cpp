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
    m_certificates.insert(std::make_pair(*id, certificate));
    return {};
}

std::list<Certificate> TrustMemoryStore::lookup(HashedId8 id) const
{
    using iterator = std::multimap<HashedId8, Certificate>::const_iterator;
    std::pair<iterator, iterator> range = m_certificates.equal_range(id);
    std::list<Certificate> matches;
    for (auto item = range.first; item != range.second; ++item) {
        matches.push_back(item->second);
    }
    return matches;
}

} // namespace v3
} // namespace security
} // namespace vanetza
