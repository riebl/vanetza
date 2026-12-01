#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/common/provider.hpp>
#include <vanetza/di/registry.hpp>
#include <vanetza/security/aes.hpp>
#include <vanetza/security/encrypted_symmetric_key.hpp>
#include <vanetza/security/hmac.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/signature.hpp>
#include <memory>
#include <string>

namespace vanetza
{
namespace security
{

class CredentialStorage;

class SigningKeyVisitor
{
public:
    virtual ~SigningKeyVisitor() = default;

    /// \brief Visit a stored signing key by its reference and public key.
    virtual void visit(const KeyReference&, const PublicKey&) = 0;
};

class SecurityModule
{
public:
    virtual ~SecurityModule() = default;

    /**
     * Create a key pair for signing
     * \param type curve of key pair
     * \return reference to created private key or error, see SecurityModuleError for conditions
     */
    virtual expected<KeyReference> create_signing_key(KeyType type) = 0;

    /**
     * Find reference of a stored private key usable for signing
     * \param key public key of the private key
     * \return reference or error, e.g. KeyNotFound by a module without key storage,
     *         see SecurityModuleError for conditions
     */
    virtual expected<KeyReference> find_signing_key(const PublicKey& key) = 0;

    /**
     * Get public key matching a referenced private key
     * \param key reference to private key
     * \return public key or error, see SecurityModuleError for conditions
     */
    virtual expected<PublicKey> public_key(const KeyReference& key) = 0;

    /**
     * Sign a digest
     * \param digest hash value of data
     * \param key reference to private key
     * \return signature or error, see SecurityModuleError for conditions
     */
    expected<Signature> sign(const byte_view_range& digest, const KeyReference& key)
    {
        return do_sign(digest, key);
    }

    expected<Signature> sign(const ByteBuffer& digest, const KeyReference& key)
    {
        return do_sign(create_byte_view(digest), key);
    }

    /**
     * Release module resources of a referenced private key
     * \param key reference to private key
     * \return false if releasing resources failed
     */
    virtual bool discard_key(const KeyReference& key) = 0;

    /**
     * Visit all stored signing keys, e.g. to find keys no longer needed
     * \param visitor must not modify this module, e.g. discard keys only after visiting
     * \return error, see SecurityModuleError for conditions; a module without key storage visits no keys
     */
    virtual std::error_code visit_signing_keys(SigningKeyVisitor& visitor) = 0;

    /**
     * Generate a random AES key, e.g. a session key for a request to a PKI authority
     * \return key or error, see SecurityModuleError for conditions
     */
    virtual expected<Aes128Key> generate_aes_key() = 0;

    /**
     * Generate a random HMAC key, e.g. hmacKey of an authorization request (ETSI TS 102 941 §6.2.3.3.1)
     * \return key or error, see SecurityModuleError for conditions
     */
    virtual expected<HmacKey> generate_hmac_key() = 0;

    /**
     * Encrypt a symmetric key for a recipient by ECIES with a fresh ephemeral key
     * \param recipient public encryption key of recipient
     * \param key symmetric key
     * \param info key derivation parameter, i.e. hash of recipient's certificate
     * \return encrypted key or error, see SecurityModuleError for conditions
     */
    virtual expected<EncryptedSymmetricKey> encrypt_key(
        const PublicKey& recipient, const Aes128Key& key, const Sha256Hash& info) = 0;

private:
    // implementation of both sign() facades
    virtual expected<Signature> do_sign(const byte_view_range& digest, const KeyReference& key) = 0;
};

/**
 * What an application provides to security modules; each module creates only what it needs
 */
struct SecurityModuleDependencies
{
    Provider<CredentialStorage> credential_storage;
};

using SecurityModuleRegistry = di::Registry<SecurityModule, const SecurityModuleDependencies&>;

/**
 * \brief get registry containing builtin security module implementations
 *
 * Included set of modules depends on CMake build configuration, it may be empty.
 * \return registry
 */
const SecurityModuleRegistry& builtin_security_modules();

/**
 * \brief create a security module instance
 *
 * Name "default" selects the module preferred by this build.
 * \param name identifying name of module implementation
 * \param dependencies provided to the module, none by default, e.g. no credential storage
 * \param registry build module registered by name from this registry
 * \return module instance or nullptr if unavailable
 */
std::unique_ptr<SecurityModule> create_security_module(const std::string& name = "default",
    const SecurityModuleDependencies& dependencies = {},
    const SecurityModuleRegistry& registry = builtin_security_modules());

} // namespace security
} // namespace vanetza
