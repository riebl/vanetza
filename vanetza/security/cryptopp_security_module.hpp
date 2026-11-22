#pragma once

#include <vanetza/security/security_module.hpp>
#include <vanetza/security/signing_key_export.hpp>
#include <vanetza/security/signing_key_import.hpp>
#include <vanetza/security/software_signing_keys.hpp>
#include <memory>

namespace vanetza
{
namespace security
{

class CredentialStorage;

class CryptoppSecurityModule : public SecurityModule, public SigningKeyImport, public SigningKeyExport,
    private SoftwareSigningKeys
{
public:
    /**
     * Create module without credential storage, its key references are self-contained
     */
    CryptoppSecurityModule();

    /**
     * Create module storing its created keys permanently
     * \param storage credential storage owned by this module
     */
    explicit CryptoppSecurityModule(std::unique_ptr<CredentialStorage> storage);

    expected<Aes128Key> generate_aes_key() override;
    expected<HmacKey> generate_hmac_key() override;
    expected<EncryptedSymmetricKey> encrypt_key(
        const PublicKey& recipient, const Aes128Key& key, const Sha256Hash& info) override;

    expected<KeyReference> create_signing_key(KeyType) override;
    expected<KeyReference> find_signing_key(const PublicKey&) override;
    expected<PublicKey> public_key(const KeyReference&) override;
    bool discard_key(const KeyReference&) override;
    std::error_code visit_signing_keys(SigningKeyVisitor&) override;

    expected<KeyReference> import_signing_key(const PrivateKey&) override;
    expected<PrivateKey> export_signing_key(const KeyReference&) override;

private:
    expected<Signature> do_sign(const byte_view_range& digest, const KeyReference&) override;
    expected<PrivateKey> generate_private_key(KeyType) override;
    expected<PublicKey> derive_public_key(const PrivateKey&) override;
    expected<Signature> sign_digest(const byte_view_range& digest, const PrivateKey&) override;
};

} // namespace security
} // namespace vanetza
