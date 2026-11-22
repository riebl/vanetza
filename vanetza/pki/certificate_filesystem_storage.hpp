#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/pki/certificate_storage.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <filesystem>
#include <memory>
#include <string>

namespace vanetza
{
namespace pki
{

class CertificateFilesystemStorage : public CertificateStorage
{
public:
    // storage in given directory, which is created if missing
    static expected<CertificateFilesystemStorage> open(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path&,
        std::string extension = ".oer");

    expected<security::v3::Certificate> fetch(const security::HashedId8&) const override;
    std::error_code store(const security::v3::Certificate&) override;
    std::error_code erase(const security::HashedId8&) override;
    std::error_code visit(Visitor&) const override;

protected:
    std::filesystem::path filename(const security::HashedId8&) const;

private:
    CertificateFilesystemStorage(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path&, std::string extension);

    std::shared_ptr<security::CryptoProvider> m_crypto;
    std::filesystem::path m_root;
    std::string m_extension;
};

} // namespace pki
} // namespace vanetza
