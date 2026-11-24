#pragma once

#include <vanetza/security/credential_storage.hpp>
#include <filesystem>

namespace vanetza
{
namespace security
{
namespace persistence
{

// credential storage keeping each private key in a PEM file named by its canonical public key
class FilesystemCredentialStorage : public CredentialStorage
{
public:
    // storage in given directory, which is created if missing
    static expected<FilesystemCredentialStorage> open(const std::filesystem::path& root);

    std::error_code store(const PublicKey&, const PrivateKey&) override;
    expected<PrivateKey> fetch(const PublicKey&) override;
    std::error_code discard(const PublicKey&) override;
    std::error_code visit(Visitor&) const override;

private:
    explicit FilesystemCredentialStorage(const std::filesystem::path& root);

    std::filesystem::path build_key_path(const PublicKey&) const;

    std::filesystem::path m_root;
};

} // namespace persistence
} // namespace security
} // namespace vanetza
