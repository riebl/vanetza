#include "credential_filesystem_storage.hpp"
#include "filesystem.hpp"
#include "openssl.hpp"
#include "pem.hpp"
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <exception>
#include <system_error>

namespace vanetza
{
namespace pki
{

namespace
{

// PEM encoding by OpenSSL, throws on failures
void write_key(const std::filesystem::path& path, const PublicKey& pub, const PrivateKey& priv)
{
    OpenSslPointer<BIO> out = make_owner_only_bio(path);

    int nid = openssl_nid(priv.type);
    OpenSslPointer<EC_KEY> ec_key { EC_KEY_new_by_curve_name(nid), "construction of EC key failed" };
    OpenSslPointer<BIGNUM> bn_priv { BN_bin2bn(priv.key.data(), priv.key.size(), nullptr),
        "converting private key to BIGNUM failed" };
    openssl_result(EC_KEY_set_private_key(ec_key.raw(), bn_priv.raw()), "setting private key failed");

    OpenSslPointer<EC_POINT> ecp_pub = make_ec_point(pub);
    openssl_result(EC_KEY_set_public_key(ec_key.raw(), ecp_pub.raw()), "setting public key failed");

    openssl_result(EC_KEY_check_key(ec_key.raw()), "EC key is invalid");

    OpenSslPointer<EVP_PKEY> key { EVP_PKEY_new() };
    openssl_result(EVP_PKEY_set1_EC_KEY(key.raw(), ec_key.raw()), "set1_EC_KEY");

    openssl_result(PEM_write_bio_PKCS8PrivateKey(out.raw(), key.raw(), nullptr, nullptr, 0, nullptr, nullptr),
        "writing PEM encoded private key failed");
}

// PEM decoding by OpenSSL, throws on failures and keys of other type
PrivateKey read_key(const std::filesystem::path& path, KeyType type)
{
    OpenSslPointer<BIO> in { BIO_new_file(path.c_str(), "r"),
        "could not create OpenSSL BIO to read file at " + path.string() };
    OpenSslPointer<EVP_PKEY> key { PEM_read_bio_PrivateKey(in.raw(), nullptr, nullptr, nullptr),
        "reading private key failed" };

    int pub_nid = openssl_nid(type);
    const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(key.raw());
    if (!ec_key) {
        throw std::runtime_error("key is not an EC key");
    }
    const EC_GROUP* ec_group = EC_KEY_get0_group(ec_key);
    if (!ec_group) {
        throw std::runtime_error("EC group is not set");
    }
    int key_nid = EC_GROUP_get_curve_name(ec_group);
    if (pub_nid != key_nid) {
        throw std::runtime_error("private key has different type than public key");
    }

    PrivateKey priv;
    priv.type = type;
    const BIGNUM* bn_priv = EC_KEY_get0_private_key(ec_key);
    // keep leading zeros: the key has the length of its key type like generate_private_key()
    priv.key = make_buffer(bn_priv, security::key_length(priv.type));
    return priv;
}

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
    try {
        write_key(build_key_path(pub), pub, priv);
    } catch (const std::exception&) {
        return std::make_error_code(std::errc::io_error);
    }
    return std::error_code();
}

expected<boost::optional<PrivateKey>> CredentialFilesystemStorage::fetch(const PublicKey& pub)
{
    const std::filesystem::path path = build_key_path(pub);
    std::error_code error;
    if (!std::filesystem::exists(path, error)) {
        return error ? expected<boost::optional<PrivateKey>>(error) : boost::optional<PrivateKey>();
    }
    try {
        return boost::optional<PrivateKey>(read_key(path, pub.type));
    } catch (const std::exception&) {
        return std::make_error_code(std::errc::io_error);
    }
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
        boost::optional<PrivateKey> key;
        try {
            key = parse_pem_private_key(read(path));
        } catch (const std::exception&) {
            return std::make_error_code(std::errc::io_error);
        }
        // files not holding a private key are skipped like unknown files
        if (key) {
            visitor.visit(*key);
        }
    }
    return error;
}

} // namespace pki
} // namespace vanetza
