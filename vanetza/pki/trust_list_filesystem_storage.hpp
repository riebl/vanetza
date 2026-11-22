#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/pki/trust_list_storage.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <filesystem>

namespace vanetza
{
namespace pki
{

class TrustListFilesystemStorage : public TrustListStorage
{
public:
    // storage in given directory, which is created if missing
    static expected<TrustListFilesystemStorage> open(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path&);

    std::error_code store(const CertificateTrustList&) override;
    expected<CertificateTrustList> fetch(const security::HashedId8&) const override;

protected:
    std::filesystem::path filename(const security::HashedId8&) const;

private:
    TrustListFilesystemStorage(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path&);

    std::shared_ptr<security::CryptoProvider> m_crypto;
    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
