#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/memory_credential_storage.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/signing_key_export.hpp>
#include <vanetza/security/signing_key_import.hpp>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace vanetza
{
namespace security
{

namespace detail
{

// references of all signing keys a module holds
inline expected<std::vector<KeyReference>> collect_signing_keys(SecurityModule& module)
{
    struct Collector : SigningKeyVisitor
    {
        std::vector<KeyReference> references;
        void visit(const KeyReference& reference, const PublicKey&) override
        {
            references.push_back(reference);
        }
    } collector;
    if (std::error_code error = module.visit_signing_keys(collector)) {
        return unexpected<std::error_code>(error);
    }
    return std::move(collector.references);
}

// Delegates to an inner module and discards the keys created during its lifetime.
// Some modules, e.g. PSA, keep their keys persistently, which would otherwise accumulate over test runs.
class KeyDiscardingSecurityModule : public SecurityModule
{
public:
    explicit KeyDiscardingSecurityModule(std::unique_ptr<SecurityModule> inner) :
        m_inner(std::move(inner)), m_preexisting(collect_signing_keys(*m_inner).value())
    {
    }

    ~KeyDiscardingSecurityModule() override
    {
        expected<std::vector<KeyReference>> references = collect_signing_keys(*m_inner);
        if (references.has_value()) {
            for (const KeyReference& reference : *references) {
                if (std::find(m_preexisting.begin(), m_preexisting.end(), reference) == m_preexisting.end()) {
                    m_inner->discard_key(reference);
                }
            }
        }
    }

    expected<KeyReference> create_signing_key(KeyType type) override
    {
        return m_inner->create_signing_key(type);
    }

    expected<KeyReference> find_signing_key(const PublicKey& key) override
    {
        return m_inner->find_signing_key(key);
    }

    expected<PublicKey> public_key(const KeyReference& key) override
    {
        return m_inner->public_key(key);
    }

    bool discard_key(const KeyReference& key) override
    {
        return m_inner->discard_key(key);
    }

    std::error_code visit_signing_keys(SigningKeyVisitor& visitor) override
    {
        return m_inner->visit_signing_keys(visitor);
    }

    expected<Aes128Key> generate_aes_key() override
    {
        return m_inner->generate_aes_key();
    }

    expected<HmacKey> generate_hmac_key() override
    {
        return m_inner->generate_hmac_key();
    }

    expected<EncryptedSymmetricKey> encrypt_key(
        const PublicKey& recipient, const Aes128Key& key, const Sha256Hash& info) override
    {
        return m_inner->encrypt_key(recipient, key, info);
    }

protected:
    SecurityModule& inner() { return *m_inner; }

private:
    expected<Signature> do_sign(const byte_view_range& digest, const KeyReference& key) override
    {
        return m_inner->sign(digest, key);
    }

    std::unique_ptr<SecurityModule> m_inner;
    std::vector<KeyReference> m_preexisting;
};

class ForwardSigningKeyImport : public SigningKeyImport
{
public:
    explicit ForwardSigningKeyImport(SecurityModule& inner) : m_inner(dynamic_cast<SigningKeyImport&>(inner))
    {
    }

    expected<KeyReference> import_signing_key(const PrivateKey& key) override
    {
        return m_inner.import_signing_key(key);
    }

private:
    SigningKeyImport& m_inner;
};

class ForwardSigningKeyExport : public SigningKeyExport
{
public:
    explicit ForwardSigningKeyExport(SecurityModule& inner) : m_inner(dynamic_cast<SigningKeyExport&>(inner))
    {
    }

    expected<PrivateKey> export_signing_key(const KeyReference& key) override
    {
        return m_inner.export_signing_key(key);
    }

private:
    SigningKeyExport& m_inner;
};

// offers exactly the optional features of its inner module, e.g. ForwardSigningKeyImport
template<typename... Features>
class TestSecurityModule : public KeyDiscardingSecurityModule, public Features...
{
public:
    explicit TestSecurityModule(std::unique_ptr<SecurityModule> inner) :
        KeyDiscardingSecurityModule(std::move(inner)), Features(this->inner())...
    {
    }
};

} // namespace detail

// security module preferred by this build, it discards the keys created by a test when deleted
inline std::unique_ptr<SecurityModule> create_test_security_module()
{
    SecurityModuleDependencies dependencies;
    dependencies.credential_storage = []() { return std::make_unique<MemoryCredentialStorage>(); };
    std::unique_ptr<SecurityModule> module = create_security_module("default", dependencies);
    if (!module) {
        throw std::runtime_error("no security module is built in");
    }

    using namespace detail;
    const bool can_import = dynamic_cast<SigningKeyImport*>(module.get()) != nullptr;
    const bool can_export = dynamic_cast<SigningKeyExport*>(module.get()) != nullptr;
    if (can_import && can_export) {
        using ImportExport = TestSecurityModule<ForwardSigningKeyImport, ForwardSigningKeyExport>;
        return std::make_unique<ImportExport>(std::move(module));
    } else if (can_import) {
        return std::make_unique<TestSecurityModule<ForwardSigningKeyImport>>(std::move(module));
    } else if (can_export) {
        return std::make_unique<TestSecurityModule<ForwardSigningKeyExport>>(std::move(module));
    } else {
        return std::make_unique<TestSecurityModule<>>(std::move(module));
    }
}

// crypto provider preferred by this build
inline std::unique_ptr<CryptoProvider> create_test_crypto_provider()
{
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        throw std::runtime_error("no crypto provider is built in");
    }
    return crypto;
}

} // namespace security
} // namespace vanetza
