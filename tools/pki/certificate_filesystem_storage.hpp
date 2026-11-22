#pragma once

#include "certificate_storage.hpp"
#include "security_module.hpp"
#include <vanetza/common/expected.hpp>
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
    static expected<CertificateFilesystemStorage> open(std::shared_ptr<CryptoProvider>, const std::filesystem::path&,
        std::string extension = ".oer");

    expected<Certificate> fetch(const HashedId8&) const override;
    std::error_code store(const Certificate&) override;
    std::error_code erase(const HashedId8&) override;
    std::error_code visit(Visitor&) const override;

protected:
    std::filesystem::path filename(const HashedId8&) const;

private:
    CertificateFilesystemStorage(std::shared_ptr<CryptoProvider>, const std::filesystem::path&, std::string extension);

    std::shared_ptr<CryptoProvider> m_crypto;
    std::filesystem::path m_root;
    std::string m_extension;
};

} // namespace pki
} // namespace vanetza
