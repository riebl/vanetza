#include "credential_filesystem_storage.hpp"
#include <vanetza/security/persistence/error.hpp>
#include <vanetza/security/persistence/private_key.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

namespace
{

/**
 * \brief Accept "02"|"03" prefix + 64 hex (P-256) or 96 hex (P-384) chars.
 *
 * Near-misses are rejected here so they are never flagged as orphans and deleted.
 */
bool is_valid_canonical_hex_stem(const std::string& stem)
{
    if (stem.size() != 66 && stem.size() != 98) {
        return false;
    } else if (stem[0] != '0' || (stem[1] != '2' && stem[1] != '3')) {
        return false;
    }
    for (std::size_t i = 2; i < stem.size(); ++i) {
        char c = stem[i];
        const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return true;
}

} // namespace

CredentialFilesystemStorage::CredentialFilesystemStorage(const std::filesystem::path& root) : m_root(root)
{
    std::filesystem::create_directories(m_root);
}

std::filesystem::path CredentialFilesystemStorage::build_key_path(const PublicKey& key) const
{
    auto key_path = m_root / canonical_hexstring(key);
    key_path += ".pem";
    return key_path;
}

std::error_code CredentialFilesystemStorage::store(const PublicKey& pub, const PrivateKey& priv)
{
    if (canonical_hexstring(pub).empty()) {
        return std::make_error_code(std::errc::invalid_argument);
    }
    return security::persistence::save_private_key_pem(build_key_path(pub), EcKeyPair { priv, pub });
}

expected<boost::optional<PrivateKey>> CredentialFilesystemStorage::fetch(const PublicKey& pub)
{
    const std::filesystem::path path = build_key_path(pub);
    std::error_code error;
    if (!std::filesystem::exists(path, error)) {
        return error ? expected<boost::optional<PrivateKey>>(error) : boost::optional<PrivateKey>();
    }
    const expected<EcKeyPair> keys = security::persistence::load_private_key_pem(path);
    if (!keys) {
        return keys.error();
    } else if (keys->private_key.type != pub.type) {
        return make_error_code(security::persistence::PersistenceError::ContentMismatch);
    }
    return boost::optional<PrivateKey>(keys->private_key);
}

expected<bool> CredentialFilesystemStorage::discard(const PublicKey& key)
{
    std::error_code error;
    const bool removed = std::filesystem::remove(build_key_path(key), error);
    if (error) {
        return error;
    }
    return removed;
}

std::error_code CredentialFilesystemStorage::visit(Visitor& visitor) const
{
    std::error_code error;
    for (std::filesystem::directory_iterator it(m_root, error), end; !error && it != end; it.increment(error)) {
        const std::filesystem::path& path = it->path();
        if (path.extension() != ".pem" || !is_valid_canonical_hex_stem(path.stem().string())) {
            continue;
        }
        std::error_code status_error;
        if (!std::filesystem::is_regular_file(path, status_error)) {
            if (status_error) {
                return status_error;
            }
            continue;
        }
        const expected<EcKeyPair> keys = security::persistence::load_private_key_pem(path);
        if (keys) {
            visitor.visit(keys->private_key);
        } else if (keys.error() != security::persistence::PersistenceError::MalformedContent) {
            return keys.error(); // files not holding a key pair are skipped like unknown files
        }
    }
    return error;
}

} // namespace pki
} // namespace vanetza
