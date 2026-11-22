#pragma once

#include <vanetza/security/security_module.hpp>
#include <vanetza/security/signing_key_import.hpp>
#include <cstdint>

namespace vanetza
{
namespace security
{

/**
 * How a PsaSecurityModule lays out its persistent keys among PSA key identifiers
 *
 * The reserved identifiers lie within the PSA user range, no other PSA user shall store keys among them.
 * Changing a layout loses track of keys stored with the previous layout.
 */
struct PsaKeyIdLayout
{
    std::uint32_t base = 0x3F000000; // first reserved identifier
    std::uint32_t size = 16384; // number of reserved identifiers
    std::uint32_t probes = 16; // identifiers probed per key starting at its home, at most size
};

/**
 * SecurityModule keeping its signing keys as persistent keys of the PSA Crypto API
 *
 * A key reference is the 4-octet big-endian identifier of its persistent key. A key is stored at the first free one
 * of the layout's probed identifiers following its home, i.e. SHA-256 over its canonical_hexstring reduced to the
 * reserved identifiers, like a hopscotch neighbourhood without moving keys. Thus keys are found by their public keys
 * without further storage, and all stored keys are found by scanning the reserved identifiers.
 * Like PsaCryptoProvider, this module requires Mbed TLS beyond the PSA Crypto API for decompressing public keys.
 * Imported keys are stored like created keys.
 */
class PsaSecurityModule : public SecurityModule, public SigningKeyImport
{
public:
    /**
     * Create module storing its keys with given layout
     * \throws std::invalid_argument if reserved identifiers are beyond the PSA user range or probes are out of bounds
     */
    explicit PsaSecurityModule(PsaKeyIdLayout layout = {});

    expected<KeyReference> create_signing_key(KeyType) override;
    expected<KeyReference> find_signing_key(const PublicKey&) override;
    expected<PublicKey> public_key(const KeyReference&) override;
    bool discard_key(const KeyReference&) override;
    std::error_code visit_signing_keys(SigningKeyVisitor&) override;
    expected<KeyReference> import_signing_key(const PrivateKey&) override;

    expected<Aes128Key> generate_aes_key() override;
    expected<HmacKey> generate_hmac_key() override;
    expected<EncryptedSymmetricKey> encrypt_key(
        const PublicKey& recipient, const Aes128Key& key, const Sha256Hash& info) override;

private:
    expected<Signature> do_sign(const byte_view_range& digest, const KeyReference&) override;

    PsaKeyIdLayout m_layout;
};

} // namespace security
} // namespace vanetza
