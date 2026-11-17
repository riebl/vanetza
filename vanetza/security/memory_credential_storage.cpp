#include <vanetza/security/memory_credential_storage.hpp>
#include <stdexcept>
#include <utility>

namespace vanetza
{
namespace security
{

std::error_code MemoryCredentialStorage::store(const PublicKey& pub, const PrivateKey& priv)
{
    std::string name = canonical_hexstring(pub);
    if (name.empty()) {
        // malformed public keys would share the empty name
        return std::make_error_code(std::errc::invalid_argument);
    }

    ++m_modifications;
    m_credentials[std::move(name)] = priv;
    return std::error_code();
}

expected<boost::optional<PrivateKey>> MemoryCredentialStorage::fetch(const PublicKey& pub)
{
    auto it = m_credentials.find(canonical_hexstring(pub));
    if (it != m_credentials.end()) {
        return boost::optional<PrivateKey>(it->second);
    }
    return boost::optional<PrivateKey>();
}

expected<bool> MemoryCredentialStorage::discard(const PublicKey& pub)
{
    ++m_modifications;
    return m_credentials.erase(canonical_hexstring(pub)) > 0;
}

std::error_code MemoryCredentialStorage::visit(Visitor& visitor) const
{
    const unsigned modifications = m_modifications;
    for (const auto& credential : m_credentials) {
        visitor.visit(credential.second);
        if (m_modifications != modifications) {
            throw std::logic_error("credential storage modified while visiting");
        }
    }
    return std::error_code();
}

} // namespace security
} // namespace vanetza
