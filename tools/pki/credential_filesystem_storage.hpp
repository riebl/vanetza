#pragma once

#include "credential_storage.hpp"
#include <filesystem>

namespace vanetza
{
namespace pki
{

class CredentialFilesystemStorage : public CredentialStorage
{
public:
    explicit CredentialFilesystemStorage(const std::filesystem::path& root);

    std::error_code store(const PublicKey&, const PrivateKey&) override;
    expected<boost::optional<PrivateKey>> fetch(const PublicKey&) override;
    expected<bool> discard(const PublicKey&) override;
    std::error_code visit(Visitor&) const override;

private:
    std::filesystem::path build_key_path(const PublicKey&) const;

    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
