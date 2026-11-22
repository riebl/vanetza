#pragma once

#include "security_module.hpp"
#include "trust_list_storage.hpp"
#include <vanetza/common/expected.hpp>
#include <filesystem>

namespace vanetza
{
namespace pki
{

class TrustListFilesystemStorage : public TrustListStorage
{
public:
    // storage in given directory, which is created if missing
    static expected<TrustListFilesystemStorage> open(std::shared_ptr<CryptoProvider>, const std::filesystem::path&);

    std::error_code store(const CertificateTrustList&) override;
    expected<CertificateTrustList> fetch(const HashedId8&) const override;

protected:
    std::filesystem::path filename(const HashedId8&) const;

private:
    TrustListFilesystemStorage(std::shared_ptr<CryptoProvider>, const std::filesystem::path&);

    std::shared_ptr<CryptoProvider> m_crypto;
    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
