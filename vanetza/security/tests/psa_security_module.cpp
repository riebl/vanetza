#include <vanetza/security/credential_storage.hpp>
#include <vanetza/security/ecies.hpp>
#include <vanetza/security/psa_crypto_provider.hpp>
#include <vanetza/security/psa_security_module.hpp>
#include <vanetza/security/psa_wrapper.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/scoped_key_pair.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/signing_key_export.hpp>
#include <gtest/gtest.h>
#include <psa/crypto.h>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using vanetza::ByteBuffer;
using vanetza::create_byte_view;
using vanetza::expected;
using namespace vanetza::security;

class PsaSecurityModuleTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        // tests use the PSA Crypto API directly as well
        ASSERT_EQ(PSA_SUCCESS, psa::initialize());
    }

    PsaSecurityModule security;
};

namespace
{

// arbitrary valid scalar of NIST P-256
PrivateKey p256_private_key()
{
    PrivateKey key;
    key.type = KeyType::NistP256;
    key.key = ByteBuffer(32, 0x11);
    return key;
}

// persistent signing key of another PSA user at an identifier
psa_key_id_t store_foreign_key(psa_key_id_t id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_id(&attributes, id);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    psa_key_id_t stored = PSA_KEY_ID_NULL;
    EXPECT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, &stored));
    return stored;
}

bool exists(psa_key_id_t id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    const bool found = psa_get_key_attributes(id, &attributes) == PSA_SUCCESS;
    psa_reset_key_attributes(&attributes);
    return found;
}

class CanonicalNameCollector : public SigningKeyVisitor
{
public:
    void visit(const KeyReference& reference, const PublicKey& key) override
    {
        names.insert(canonical_hexstring(key));
        references.insert(reference.data);
    }

    std::set<std::string> names;
    std::set<ByteBuffer> references;
};

// uncompressed form of a public key, e.g. as carried by some certificates
PublicKey uncompressed(const PublicKey& key)
{
    const ByteBuffer point = psa::encode_uncompressed_point(key).value();
    PublicKey uncompressed = key;
    uncompressed.compression = KeyCompression::NoCompression;
    uncompressed.y.assign(point.begin() + 1 + key.x.size(), point.end());
    return uncompressed;
}

} // namespace

// persistent keys are found again at their home, i.e. its derivation must not change between releases
TEST_F(PsaSecurityModuleTest, home_of_key_is_pinned)
{
    ScopedKeyPair key_pair { security, security.import_signing_key(p256_private_key()).value() };
    const PublicKey public_key = security.public_key(key_pair.reference()).value();
    EXPECT_EQ("020217E617F0B6443928278F96999E69A23A4F2C152BDF6D6CDF66E5B80282D4ED", canonical_hexstring(public_key));

    // first 4 octets of SHA-256 over the canonical hex string reduced to the default layout's reserved identifiers
    EXPECT_EQ(psa::key_reference(0x3F003E30).data, key_pair.reference().data);
}

TEST_F(PsaSecurityModuleTest, default_layout_reserves_identifiers_below_user_maximum)
{
    const PsaKeyIdLayout layout;
    EXPECT_EQ(0x3F000000u, layout.base);
    EXPECT_EQ(16384u, layout.size);
    EXPECT_EQ(16u, layout.probes);
    EXPECT_LE(layout.base + layout.size - 1, static_cast<std::uint32_t>(PSA_KEY_ID_USER_MAX));
}

TEST_F(PsaSecurityModuleTest, invalid_layout_is_rejected)
{
    EXPECT_THROW(PsaSecurityModule(PsaKeyIdLayout { 0, 16, 16 }), std::invalid_argument);
    EXPECT_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3FFFFFF0, 32, 16 }), std::invalid_argument);
    EXPECT_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3E000000, 0, 0 }), std::invalid_argument);
    EXPECT_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3E000000, 8, 0 }), std::invalid_argument);
    EXPECT_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3E000000, 8, 9 }), std::invalid_argument);
    EXPECT_NO_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3FFFFFF0, 16, 16 }));
    EXPECT_NO_THROW(PsaSecurityModule(PsaKeyIdLayout { 0x3E000000, 1, 1 }));
}

TEST_F(PsaSecurityModuleTest, keys_stay_within_reserved_identifiers)
{
    const PsaKeyIdLayout layout { 0x3E000000, 64, 16 };
    PsaSecurityModule module { layout };
    for (int i = 0; i < 4; ++i) {
        ScopedKeyPair key_pair { module, module.create_signing_key(KeyType::NistP256).value() };
        const psa_key_id_t id = psa::key_id(key_pair.reference()).value();
        EXPECT_GE(id, layout.base);
        EXPECT_LT(id, layout.base + layout.size);
    }
}

TEST_F(PsaSecurityModuleTest, small_layout_probes_few_identifiers)
{
    // e.g. a roadside station holding its canonical key, an EC and two ATs
    const PsaKeyIdLayout layout { 0x3E000000, 8, 4 };
    PsaSecurityModule module { layout };
    // a key stored with free probed identifiers takes its home
    ScopedKeyPair imported { module, module.import_signing_key(p256_private_key()).value() };
    const psa_key_id_t home = psa::key_id(imported.reference()).value();
    ASSERT_TRUE(module.discard_key(imported.reference()));

    // occupying all probed identifiers prevents storing, identifiers beyond them are not probed
    std::vector<psa_key_id_t> foreign;
    for (std::uint32_t offset = 0; offset < layout.probes; ++offset) {
        foreign.push_back(store_foreign_key(layout.base + (home - layout.base + offset) % layout.size));
    }
    EXPECT_EQ(SecurityModuleError::ModuleFailure, module.import_signing_key(p256_private_key()).error());
    for (psa_key_id_t id : foreign) {
        EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(id));
    }
}

TEST_F(PsaSecurityModuleTest, created_key_is_found_by_its_public_key)
{
    ScopedKeyPair key_pair { security, security.create_signing_key(KeyType::BrainpoolP256r1).value() };
    const PublicKey public_key = security.public_key(key_pair.reference()).value();

    for (const PublicKey& form : { public_key, uncompressed(public_key) }) {
        SCOPED_TRACE(form.compression == KeyCompression::NoCompression ? "uncompressed key" : "compressed key");
        expected<KeyReference> found = security.find_signing_key(form);
        ASSERT_TRUE(found.has_value()) << found.error().message();
        EXPECT_EQ(key_pair.reference().data, found->data);
    }
}

TEST_F(PsaSecurityModuleTest, discarded_key_is_neither_found_nor_usable)
{
    expected<KeyReference> key = security.create_signing_key(KeyType::NistP256);
    ASSERT_TRUE(key.has_value());
    const PublicKey public_key = security.public_key(*key).value();
    ASSERT_TRUE(security.discard_key(*key));

    expected<KeyReference> found = security.find_signing_key(public_key);
    ASSERT_TRUE(found.has_error());
    EXPECT_EQ(SecurityModuleError::KeyNotFound, found.error());
    expected<Signature> signature = security.sign(ByteBuffer(32, 0x01), *key);
    ASSERT_TRUE(signature.has_error());
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, signature.error());
}

TEST_F(PsaSecurityModuleTest, malformed_key_reference_is_invalid)
{
    const struct
    {
        const char* defect;
        ByteBuffer data;
    } malformed[] = {
        { "empty", ByteBuffer {} },
        { "too short", ByteBuffer { 0x01, 0x02, 0x03 } },
        { "too long", ByteBuffer { 0x01, 0x02, 0x03, 0x04, 0x05 } },
        { "null key identifier", ByteBuffer { 0x00, 0x00, 0x00, 0x00 } },
        { "key identifier of implementation", ByteBuffer { 0x40, 0x00, 0x00, 0x00 } },
    };

    for (const auto& reference : malformed) {
        SCOPED_TRACE(reference.defect);
        expected<Signature> signature = security.sign(ByteBuffer(32, 0x01), KeyReference { reference.data });
        ASSERT_TRUE(signature.has_error());
        EXPECT_EQ(SecurityModuleError::InvalidKeyReference, signature.error());
        EXPECT_FALSE(security.discard_key(KeyReference { reference.data }));
    }
}

// PSA assigns identifiers beyond the user range to temporary keys, e.g. of other PSA users
TEST_F(PsaSecurityModuleTest, reference_to_temporary_key_is_invalid)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    psa::Key temporary;
    ASSERT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, temporary.output()));

    expected<Signature> signature = security.sign(ByteBuffer(32, 0x01), psa::key_reference(temporary.id()));
    ASSERT_TRUE(signature.has_error());
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, signature.error());
}

// other PSA users may store keys of any purpose with identifiers of the user range
TEST_F(PsaSecurityModuleTest, key_of_other_purpose_is_not_used)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_id(&attributes, PSA_KEY_ID_USER_MAX);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa::Key foreign;
    ASSERT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, foreign.output()));

    expected<Signature> signature = security.sign(ByteBuffer(32, 0x01), psa::key_reference(foreign.id()));
    ASSERT_TRUE(signature.has_error());
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, signature.error());
    expected<PublicKey> public_key = security.public_key(psa::key_reference(foreign.id()));
    ASSERT_TRUE(public_key.has_error());
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, public_key.error());
}

// other PSA users may store keys with any identifier of the user range
TEST_F(PsaSecurityModuleTest, foreign_key_is_neither_found_nor_discarded)
{
    expected<KeyReference> key = security.create_signing_key(KeyType::NistP256);
    ASSERT_TRUE(key.has_value());
    const PublicKey public_key = security.public_key(*key).value();
    ASSERT_TRUE(security.discard_key(*key));

    // foreign signing key at the identifier derived from our discarded key
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_id(&attributes, psa::key_id(*key).value());
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    psa_key_id_t foreign = PSA_KEY_ID_NULL;
    ASSERT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, &foreign));

    expected<KeyReference> found = security.find_signing_key(public_key);
    EXPECT_TRUE(found.has_error());
    EXPECT_FALSE(security.discard_key(*key));
    psa_key_attributes_t stored = PSA_KEY_ATTRIBUTES_INIT;
    EXPECT_EQ(PSA_SUCCESS, psa_get_key_attributes(foreign, &stored));
    psa_reset_key_attributes(&stored);
    EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(foreign));
}

// The recipient derives the shared secret from its private key and the ephemeral public key. The module's wrapped key
// and tag match those of the IEEE-validated security::encrypt_key only if the module used the recipient's public key.
TEST_F(PsaSecurityModuleTest, key_is_encrypted_for_recipient)
{
    const Aes128Key key {{
        0x91, 0x69, 0x15, 0x5B, 0x08, 0xB0, 0x76, 0x74, 0xCB, 0xAD, 0xF7, 0x5F, 0xB4, 0x6A, 0x7B, 0x0D
    }};
    const Sha256Hash info { 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef };

    for (KeyType type : { KeyType::NistP256, KeyType::BrainpoolP256r1 }) {
        SCOPED_TRACE(static_cast<int>(type));
        psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(psa::ecc_family(type)));
        psa_set_key_bits(&attributes, 8 * key_length(type));
        psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
        psa::Key recipient;
        ASSERT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, recipient.output()));

        ByteBuffer point(1 + 2 * key_length(type));
        std::size_t point_length = 0;
        ASSERT_EQ(PSA_SUCCESS, psa_export_public_key(recipient.id(), point.data(), point.size(), &point_length));
        PublicKey recipient_key;
        recipient_key.type = type;
        recipient_key.compression = KeyCompression::NoCompression;
        recipient_key.x.assign(point.begin() + 1, point.begin() + 1 + key_length(type));
        recipient_key.y.assign(point.begin() + 1 + key_length(type), point.end());
        PublicKey compressed_recipient_key = recipient_key;
        compressed_recipient_key.compression = point.back() % 2 == 0 ? KeyCompression::Y0 : KeyCompression::Y1;
        compressed_recipient_key.y.clear();

        for (const PublicKey& form : { recipient_key, compressed_recipient_key }) {
            SCOPED_TRACE(form.compression == KeyCompression::NoCompression ? "uncompressed key" : "compressed key");
            expected<EncryptedSymmetricKey> encrypted = security.encrypt_key(form, key, info);
            ASSERT_TRUE(encrypted.has_value()) << encrypted.error().message();

            const ByteBuffer ephemeral = psa::encode_uncompressed_point(encrypted->public_key).value();
            ByteBuffer shared_secret(key_length(type));
            std::size_t secret_length = 0;
            ASSERT_EQ(PSA_SUCCESS, psa_raw_key_agreement(PSA_ALG_ECDH, recipient.id(), ephemeral.data(),
                ephemeral.size(), shared_secret.data(), shared_secret.size(), &secret_length));

            PsaCryptoProvider crypto;
            const EncryptedSymmetricKey reference = vanetza::security::encrypt_key(crypto, encrypted->public_key,
                create_byte_view(shared_secret), key, info).value();
            EXPECT_EQ(reference.wrapped_key, encrypted->wrapped_key);
            EXPECT_EQ(reference.authentication_tag, encrypted->authentication_tag);
        }
    }
}

TEST_F(PsaSecurityModuleTest, imported_key_is_found_by_its_public_key)
{
    expected<KeyReference> imported = security.import_signing_key(p256_private_key());
    ASSERT_TRUE(imported.has_value()) << imported.error().message();
    ScopedKeyPair key_pair { security, *imported };

    const PublicKey public_key = security.public_key(key_pair.reference()).value();
    expected<KeyReference> found = security.find_signing_key(public_key);
    ASSERT_TRUE(found.has_value()) << found.error().message();
    EXPECT_EQ(key_pair.reference().data, found->data);
    EXPECT_TRUE(security.sign(ByteBuffer(32, 0x5A), key_pair.reference()).has_value());
}

// persistent keys are stored non-exportable, thus private keys never leave the module
TEST_F(PsaSecurityModuleTest, private_keys_are_not_exported)
{
    SecurityModule& module = security;
    EXPECT_EQ(nullptr, dynamic_cast<SigningKeyExport*>(&module));
}

// PSA persists keys natively, thus it requests no credential storage
TEST_F(PsaSecurityModuleTest, builtin_module_creates_no_credential_storage)
{
    bool created = false;
    SecurityModuleDependencies dependencies;
    dependencies.credential_storage = [&created]() {
        created = true;
        return std::unique_ptr<CredentialStorage> {};
    };
    EXPECT_TRUE(create_security_module("PSA", dependencies));
    EXPECT_FALSE(created);
}

// migrations may import the same key twice
TEST_F(PsaSecurityModuleTest, key_imported_again_has_same_reference)
{
    expected<KeyReference> first = security.import_signing_key(p256_private_key());
    ASSERT_TRUE(first.has_value()) << first.error().message();
    ScopedKeyPair key_pair { security, *first };

    expected<KeyReference> second = security.import_signing_key(p256_private_key());
    ASSERT_TRUE(second.has_value()) << second.error().message();
    EXPECT_EQ(first->data, second->data);
}

TEST_F(PsaSecurityModuleTest, foreign_key_at_home_is_skipped)
{
    expected<KeyReference> key = security.import_signing_key(p256_private_key());
    ASSERT_TRUE(key.has_value());
    const PublicKey public_key = security.public_key(*key).value();
    const psa_key_id_t home = psa::key_id(*key).value();
    ASSERT_TRUE(security.discard_key(*key));

    const psa_key_id_t foreign = store_foreign_key(home);
    expected<KeyReference> imported = security.import_signing_key(p256_private_key());
    ASSERT_TRUE(imported.has_value()) << imported.error().message();
    ScopedKeyPair key_pair { security, *imported };
    EXPECT_NE(home, psa::key_id(*imported).value());
    EXPECT_TRUE(exists(foreign));

    // the gap of the removed foreign key does not end the search
    ASSERT_EQ(PSA_SUCCESS, psa_destroy_key(foreign));
    expected<KeyReference> found = security.find_signing_key(public_key);
    ASSERT_TRUE(found.has_value()) << found.error().message();
    EXPECT_EQ(imported->data, found->data);
}

TEST_F(PsaSecurityModuleTest, occupied_probes_prevent_storing)
{
    // probed identifiers cover all reserved identifiers
    const PsaKeyIdLayout layout { 0x3E000000, 16, 16 };
    PsaSecurityModule module { layout };
    std::vector<psa_key_id_t> foreign;
    for (std::uint32_t i = 0; i < layout.size; ++i) {
        foreign.push_back(store_foreign_key(layout.base + i));
    }

    EXPECT_EQ(SecurityModuleError::ModuleFailure, module.import_signing_key(p256_private_key()).error());
    EXPECT_EQ(SecurityModuleError::ModuleFailure, module.create_signing_key(KeyType::NistP256).error());
    for (psa_key_id_t id : foreign) {
        EXPECT_TRUE(exists(id));
        EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(id));
    }
}

TEST_F(PsaSecurityModuleTest, key_beyond_its_probes_is_not_discarded)
{
    const PsaKeyIdLayout layout { 0x3E000000, 64, 16 };
    PsaSecurityModule module { layout };
    // a key stored with free probed identifiers takes its home
    ScopedKeyPair imported { module, module.import_signing_key(p256_private_key()).value() };
    const psa_key_id_t home = psa::key_id(imported.reference()).value();
    ASSERT_TRUE(module.discard_key(imported.reference()));

    // the same key stored by another PSA user beyond the key's probed identifiers
    const psa_key_id_t outside = layout.base + (home - layout.base + 32) % layout.size;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_id(&attributes, outside);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    const PrivateKey key = p256_private_key();
    psa_key_id_t foreign = PSA_KEY_ID_NULL;
    ASSERT_EQ(PSA_SUCCESS, psa_import_key(&attributes, key.key.data(), key.key.size(), &foreign));

    EXPECT_FALSE(module.discard_key(psa::key_reference(foreign)));
    EXPECT_TRUE(exists(foreign));
    EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(foreign));
}

TEST_F(PsaSecurityModuleTest, stored_keys_are_listed)
{
    const PsaKeyIdLayout layout { 0x3E000000, 64, 16 };
    PsaSecurityModule module { layout };
    ScopedKeyPair created { module, module.create_signing_key(KeyType::BrainpoolP256r1).value() };
    ScopedKeyPair imported { module, module.import_signing_key(p256_private_key()).value() };

    CanonicalNameCollector collector;
    ASSERT_FALSE(module.visit_signing_keys(collector));
    const std::set<std::string> expected = { canonical_hexstring(module.public_key(created.reference()).value()),
        canonical_hexstring(module.public_key(imported.reference()).value()) };
    EXPECT_EQ(expected, collector.names);
    EXPECT_EQ((std::set<ByteBuffer> { created.reference().data, imported.reference().data }), collector.references);
}

TEST_F(PsaSecurityModuleTest, foreign_keys_are_not_listed)
{
    const PsaKeyIdLayout layout { 0x3E000000, 64, 16 };
    PsaSecurityModule module { layout };
    ScopedKeyPair imported { module, module.import_signing_key(p256_private_key()).value() };
    const psa_key_id_t home = psa::key_id(imported.reference()).value();
    const PublicKey public_key = module.public_key(imported.reference()).value();
    ASSERT_TRUE(module.discard_key(imported.reference()));

    // the same key stored by another PSA user beyond its probed identifiers, and a key of another purpose
    const psa_key_id_t outside = layout.base + (home - layout.base + 32) % layout.size;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_id(&attributes, outside);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    const PrivateKey key = p256_private_key();
    psa_key_id_t foreign = PSA_KEY_ID_NULL;
    ASSERT_EQ(PSA_SUCCESS, psa_import_key(&attributes, key.key.data(), key.key.size(), &foreign));
    psa_set_key_id(&attributes, home);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_key_id_t other_purpose = PSA_KEY_ID_NULL;
    ASSERT_EQ(PSA_SUCCESS, psa_generate_key(&attributes, &other_purpose));

    CanonicalNameCollector collector;
    ASSERT_FALSE(module.visit_signing_keys(collector));
    EXPECT_EQ(0u, collector.names.count(canonical_hexstring(public_key)));
    EXPECT_TRUE(collector.names.empty());
    EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(foreign));
    EXPECT_EQ(PSA_SUCCESS, psa_destroy_key(other_purpose));
}

TEST_F(PsaSecurityModuleTest, malformed_private_key_cannot_be_imported)
{
    PrivateKey key = p256_private_key();
    key.type = KeyType::Unspecified;
    EXPECT_EQ(SecurityModuleError::UnsupportedKeyType, security.import_signing_key(key).error());

    key = p256_private_key();
    key.key.pop_back();
    EXPECT_EQ(SecurityModuleError::InvalidPrivateKey, security.import_signing_key(key).error());
    key.key.assign(32, 0x00);
    EXPECT_EQ(SecurityModuleError::InvalidPrivateKey, security.import_signing_key(key).error());
    key.key.assign(32, 0xFF);
    EXPECT_EQ(SecurityModuleError::InvalidPrivateKey, security.import_signing_key(key).error());
}
