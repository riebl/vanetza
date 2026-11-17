#pragma once

#include <vanetza/security/credential_storage.hpp>
#include <map>
#include <string>

namespace vanetza
{
namespace security
{

/**
 * \brief Volatile credential storage keeping private keys in memory.
 *
 * Visitors modifying this storage cause std::logic_error.
 */
class MemoryCredentialStorage : public CredentialStorage
{
public:
    std::error_code store(const PublicKey&, const PrivateKey&) override;
    expected<boost::optional<PrivateKey>> fetch(const PublicKey&) override;
    expected<bool> discard(const PublicKey&) override;
    std::error_code visit(Visitor&) const override;

private:
    std::map<std::string, PrivateKey> m_credentials;
    unsigned m_modifications = 0;
};

} // namespace security
} // namespace vanetza
