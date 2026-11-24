#include <vanetza/security/persistence/filesystem_credential_storage.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/persistence/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <system_error>

namespace vanetza
{
namespace security
{
namespace persistence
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

expected<FilesystemCredentialStorage> FilesystemCredentialStorage::open(const std::filesystem::path& root)
{
    std::error_code error;
    std::filesystem::create_directories(root, error);
    if (error) {
        return error;
    }
    return FilesystemCredentialStorage(root);
}

FilesystemCredentialStorage::FilesystemCredentialStorage(const std::filesystem::path& root) : m_root(root)
{
}

std::filesystem::path FilesystemCredentialStorage::build_key_path(const PublicKey& key) const
{
    auto key_path = m_root / canonical_hexstring(key);
    key_path += ".pem";
    return key_path;
}

std::error_code FilesystemCredentialStorage::store(const PublicKey& pub, const PrivateKey& priv)
{
    if (canonical_hexstring(pub).empty()) {
        return std::make_error_code(std::errc::invalid_argument);
    }
    return save_private_key_pem(build_key_path(pub), EcKeyPair { priv, pub });
}

expected<PrivateKey> FilesystemCredentialStorage::fetch(const PublicKey& pub)
{
    const std::filesystem::path path = build_key_path(pub);
    std::error_code error;
    if (!std::filesystem::exists(path, error)) {
        return error ? error : make_error_code(SecurityModuleError::KeyNotFound);
    }
    const expected<EcKeyPair> keys = load_private_key_pem(path);
    if (!keys) {
        return keys.error();
    } else if (keys->private_key.type != pub.type) {
        // key file holds a key of other type than its name
        return make_error_code(PersistenceError::MalformedContent);
    }
    return keys->private_key;
}

std::error_code FilesystemCredentialStorage::discard(const PublicKey& key)
{
    std::error_code error;
    const bool removed = std::filesystem::remove(build_key_path(key), error);
    return error || removed ? error : make_error_code(SecurityModuleError::KeyNotFound);
}

std::error_code FilesystemCredentialStorage::visit(Visitor& visitor) const
{
    return visit_files(m_root, ".pem", [&visitor](const std::filesystem::path& path) -> std::error_code {
        if (!is_valid_canonical_hex_stem(path.stem().string())) {
            return {};
        }
        const expected<EcKeyPair> keys = load_private_key_pem(path);
        if (keys) {
            visitor.visit(keys->private_key);
        } else if (keys.error() != PersistenceError::MalformedContent) {
            return keys.error(); // files not holding a key pair are skipped like unknown files
        }
        return {};
    });
}

} // namespace persistence
} // namespace security
} // namespace vanetza
