#pragma once

#include <vanetza/security/credential_storage.hpp>
#include <filesystem>

namespace vanetza
{
namespace pki
{

class CredentialFilesystemStorage : public security::CredentialStorage
{
public:
    // storage in given directory, which is created if missing
    static expected<CredentialFilesystemStorage> open(const std::filesystem::path& root);

    std::error_code store(const security::PublicKey&, const security::PrivateKey&) override;
    expected<security::PrivateKey> fetch(const security::PublicKey&) override;
    std::error_code discard(const security::PublicKey&) override;
    std::error_code visit(Visitor&) const override;

private:
    explicit CredentialFilesystemStorage(const std::filesystem::path& root);

    std::filesystem::path build_key_path(const security::PublicKey&) const;

    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
