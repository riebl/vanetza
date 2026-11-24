#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(PsidGroupPermissions.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/ecc_point.hpp>
#include <vanetza/security/pqc/fndsa512.hpp>
#include <vanetza/security/pqc/hybrid_certificate.hpp>
#include <vanetza/security/pqc/hybrid_certificate_validator.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/ecc_point.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/issuer_memory_lookup.hpp>
#include <vanetza/security/v3/trust_store.hpp>
#include <gtest/gtest.h>
#include <array>
#include <memory>
#include <stdexcept>

using namespace vanetza;
using namespace vanetza::security;
using namespace vanetza::security::v3;

namespace
{

void set_verification_key(Certificate& certificate, const PublicKey& key)
{
    auto& indicator = certificate->toBeSigned.verifyKeyIndicator;
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    auto& verification_key = indicator.choice.verificationKey;
    verification_key.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256;
    verification_key.choice.ecdsaNistP256 = v3::to_asn1(make_ecc_point(key));
}

void set_issuer(CryptoProvider& crypto, Certificate& certificate, const Certificate* issuer)
{
    if (!issuer) {
        certificate->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
        certificate->issuer.choice.self = Vanetza_Security2_HashAlgorithm_sha256;
        return;
    }

    const auto digest = issuer->calculate_digest(crypto);
    if (!digest) {
        throw std::runtime_error("issuer certificate has no digest");
    }
    certificate->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest;
    OCTET_STRING_fromBuf(
        &certificate->issuer.choice.sha256AndDigest,
        reinterpret_cast<const char*>(digest->octets.data()), digest->octets.size());
}

void add_all_issue_permissions(Certificate& certificate)
{
    auto* permissions = vanetza::asn1::allocate<v3::asn1::PsidGroupPermissions>();
    permissions->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_all;
    permissions->subjectPermissions.choice.all = 0;
    certificate.add_cert_issue_permission(permissions);
}

Certificate make_certificate(
    CryptoProvider& crypto, const PublicKey& subject_key, const Certificate* issuer, bool authority)
{
    Certificate certificate;
    certificate->version = 3;
    certificate->type = Vanetza_Security2_CertificateType_explicit;
    set_issuer(crypto, certificate, issuer);

    if (authority) {
        static const char name[] = "Hybrid test CA";
        certificate->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_name;
        OCTET_STRING_fromBuf(
            &certificate->toBeSigned.id.choice.name, name, sizeof(name) - 1);
        add_all_issue_permissions(certificate);
    } else {
        certificate->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_none;
        certificate.add_app_permission(aid::CA, ByteBuffer { 1, 0, 0 });
    }

    static const std::array<char, 3> craca_id {{ 0, 0, 0 }};
    OCTET_STRING_fromBuf(
        &certificate->toBeSigned.cracaId, craca_id.data(), craca_id.size());
    certificate->toBeSigned.crlSeries = 0;
    certificate->toBeSigned.validityPeriod.start = 0;
    certificate->toBeSigned.validityPeriod.duration.present =
        Vanetza_Security2_Duration_PR_years;
    certificate->toBeSigned.validityPeriod.duration.choice.years = 10;
    set_verification_key(certificate, subject_key);
    return certificate;
}

void set_unsupported_alternative_signature(Certificate& certificate)
{
    pqc::clear_alternative_signature(certificate);
    auto* signature = vanetza::asn1::allocate<v3::asn1::Signature>();
    signature->present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
    auto& r = signature->choice.ecdsaNistP256Signature.rSig;
    r.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
    const std::array<char, 32> zeroes {{}};
    OCTET_STRING_fromBuf(&r.choice.x_only, zeroes.data(), zeroes.size());
    OCTET_STRING_fromBuf(
        &signature->choice.ecdsaNistP256Signature.sSig,
        zeroes.data(), zeroes.size());
    certificate->toBeSigned.altSignatureValue = signature;
}

struct Chain
{
    explicit Chain(bool hybrid_material = true) :
        crypto(create_crypto_provider()),
        security(create_security_module()),
        pqc_backend(pqc::create_fndsa512_backend()),
        root_pqc_pair(pqc_backend->create_signing_key().value()),
        aa_pqc_pair(pqc_backend->create_signing_key().value())
    {
        if (!crypto || !security) {
            throw std::runtime_error("no crypto provider or security module built in");
        }
        root_ecc_key = security->create_signing_key(KeyType::NistP256).value();
        aa_ecc_key = security->create_signing_key(KeyType::NistP256).value();
        at_ecc_key = security->create_signing_key(KeyType::NistP256).value();

        root = make_certificate(*crypto, ecc_public_key(root_ecc_key), nullptr, true);
        if (hybrid_material) {
            EXPECT_SUCCESS(pqc::set_alternative_public_key(root, root_pqc_pair.public_key));
            sign_hybrid(root, nullptr, root_ecc_key, root_pqc_pair.reference);
        } else {
            EXPECT_SUCCESS(pqc::sign_primary_certificate(root, nullptr, *crypto, *security, root_ecc_key));
        }

        aa = make_certificate(*crypto, ecc_public_key(aa_ecc_key), &root, true);
        if (hybrid_material) {
            EXPECT_SUCCESS(pqc::set_alternative_public_key(aa, aa_pqc_pair.public_key));
            sign_hybrid(aa, &root, root_ecc_key, root_pqc_pair.reference);
        } else {
            EXPECT_SUCCESS(pqc::sign_primary_certificate(aa, &root, *crypto, *security, root_ecc_key));
        }

        at = make_certificate(*crypto, ecc_public_key(at_ecc_key), &aa, false);
        if (hybrid_material) {
            sign_hybrid(at, &aa, aa_ecc_key, aa_pqc_pair.reference);
        } else {
            EXPECT_SUCCESS(pqc::sign_primary_certificate(at, &aa, *crypto, *security, aa_ecc_key));
        }
    }

    void sign_hybrid(
        Certificate& subject, const Certificate* issuer, const KeyReference& ecc_key, const KeyReference& pqc_key)
    {
        EXPECT_SUCCESS(pqc::sign_alternative_certificate(subject, issuer, *crypto, *pqc_backend, pqc_key));
        EXPECT_SUCCESS(pqc::sign_primary_certificate(subject, issuer, *crypto, *security, ecc_key));
    }

    PublicKey ecc_public_key(const KeyReference& key)
    {
        return security->public_key(key).value();
    }

    std::unique_ptr<CryptoProvider> crypto;
    std::unique_ptr<SecurityModule> security;
    std::unique_ptr<pqc::Backend> pqc_backend;
    KeyReference root_ecc_key;
    KeyReference aa_ecc_key;
    KeyReference at_ecc_key;
    pqc::SigningKey root_pqc_pair;
    pqc::SigningKey aa_pqc_pair;
    Certificate root;
    Certificate aa;
    Certificate at;
};

v3::CertificateValidator::Verdict validate(
    Chain& chain, pqc::HybridCertificateValidator::VerificationPolicy policy)
{
    TrustStore trust_store { *chain.crypto };
    trust_store.insert(chain.root);

    IssuerMemoryLookup issuer_lookup { *chain.crypto };
    if (!issuer_lookup.insert(chain.root) || !issuer_lookup.insert(chain.aa)) {
        throw std::runtime_error("cannot populate issuer lookup");
    }

    pqc::HybridCertificateValidator validator { *chain.crypto };
    validator.use_issuer_lookup(&issuer_lookup);
    validator.use_trust_store(&trust_store);
    validator.use_pqc_backend(chain.pqc_backend.get());
    validator.use_verification_policy(policy);
    validator.disable_time_checks(true);
    validator.disable_location_checks(true);
    return validator.valid_for_signing(chain.at, aid::CA);
}

} // namespace

TEST(HybridCertificate, fndsa512_backend_rejects_invalid_material_sizes)
{
    auto backend = pqc::create_fndsa512_backend();
    const pqc::SigningKey key = backend->create_signing_key().value();
    const ByteBuffer message { 1, 2, 3, 4 };
    const pqc::Signature signature = backend->sign(key.reference, message).value();

    EXPECT_EQ(pqc::fndsa512_public_key_size, key.public_key.bytes.size());
    EXPECT_EQ(pqc::fndsa512_signature_size, signature.bytes.size());
    EXPECT_TRUE(backend->verify(key.public_key, message, signature).value());

    pqc::PublicKey short_key { ByteBuffer(1, 0) };
    KeyReference invalid_reference { ByteBuffer(1, 0) };
    pqc::Signature short_signature { ByteBuffer(1, 0) };
    EXPECT_EQ(SecurityModuleError::InvalidKeyReference, backend->sign(invalid_reference, message).error());
    EXPECT_FALSE(backend->verify(short_key, message, signature).value());
    EXPECT_FALSE(backend->verify(key.public_key, message, short_signature).value());
}

TEST(HybridCertificate, material_roundtrips_through_oer)
{
    Chain chain;
    Certificate decoded;
    ASSERT_TRUE(decoded.decode(chain.at.encode()));

    EXPECT_EQ(pqc::MaterialState::EndEntity, pqc::alternative_material_state(decoded));
    EXPECT_FALSE(pqc::get_alternative_public_key(decoded));
    const auto signature = pqc::get_alternative_signature(decoded);
    ASSERT_TRUE(signature);
    EXPECT_EQ(pqc::fndsa512_signature_size, signature->bytes.size());

    Certificate decoded_aa;
    ASSERT_TRUE(decoded_aa.decode(chain.aa.encode()));
    EXPECT_EQ(pqc::MaterialState::Authority, pqc::alternative_material_state(decoded_aa));
    ASSERT_TRUE(pqc::get_alternative_public_key(decoded_aa));
    ASSERT_TRUE(pqc::get_alternative_signature(decoded_aa));
}

TEST(HybridCertificate, verifies_both_nested_signature_layers)
{
    Chain chain;
    EXPECT_TRUE(pqc::verify_alternative_certificate(
        chain.root, nullptr, *chain.crypto, *chain.pqc_backend));
    EXPECT_TRUE(pqc::verify_primary_certificate(chain.root, nullptr, *chain.crypto));
    EXPECT_TRUE(pqc::verify_alternative_certificate(
        chain.aa, &chain.root, *chain.crypto, *chain.pqc_backend));
    EXPECT_TRUE(pqc::verify_primary_certificate(chain.aa, &chain.root, *chain.crypto));
    EXPECT_TRUE(pqc::verify_alternative_certificate(
        chain.at, &chain.aa, *chain.crypto, *chain.pqc_backend));
    EXPECT_TRUE(pqc::verify_primary_certificate(chain.at, &chain.aa, *chain.crypto));
}

TEST(HybridCertificate, certificate_hash_rejects_a_non_matching_issuer)
{
    Chain chain;

    EXPECT_FALSE(pqc::calculate_certificate_hash(
        *chain.crypto, HashAlgorithm::SHA256, chain.at, &chain.root, pqc::SignatureLayer::Primary));
    EXPECT_FALSE(pqc::verify_primary_certificate(
        chain.at, &chain.root, *chain.crypto));
    EXPECT_FALSE(pqc::verify_alternative_certificate(
        chain.at, &chain.root, *chain.crypto, *chain.pqc_backend));
}

TEST(HybridCertificate, primary_layer_hash_is_ieee_1609_2_certificate_hash)
{
    Chain chain;
    const boost::optional<SomeHash> primary = pqc::calculate_certificate_hash(
        *chain.crypto, HashAlgorithm::SHA256, chain.at, &chain.aa, pqc::SignatureLayer::Primary);
    const boost::optional<SomeHash> certificate_hash =
        v3::calculate_certificate_hash(*chain.crypto, HashAlgorithm::SHA256, chain.at, &chain.aa);
    ASSERT_TRUE(primary);
    ASSERT_TRUE(certificate_hash);
    EXPECT_TRUE(*certificate_hash == *primary);
}

TEST(HybridCertificate, primary_signature_by_unusable_issuer_key_is_rejected)
{
    // a real provider reports the unusable key as error, unlike the Backend adapter
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        GTEST_SKIP() << "no crypto provider built in";
    }
    Chain chain;
    Certificate issuer = chain.aa;
    PublicKey off_curve;
    off_curve.type = KeyType::NistP256;
    off_curve.compression = KeyCompression::NoCompression;
    off_curve.x.assign(32, 0xff);
    off_curve.y.assign(32, 0x01);
    set_verification_key(issuer, off_curve);
    // ticket names the modified issuer, its signature is irrelevant as verification fails with an error
    Certificate ticket = chain.at;
    set_issuer(*crypto, ticket, &issuer);
    EXPECT_FALSE(pqc::verify_primary_certificate(ticket, &issuer, *crypto));
}

TEST(HybridCertificate, signing_rejects_mismatched_alternative_private_key)
{
    Chain chain;
    const auto unrelated_key_pair = chain.pqc_backend->create_signing_key().value();
    pqc::clear_alternative_signature(chain.at);

    EXPECT_EQ(pqc::HybridCertificateError::KeyMismatch,
        pqc::sign_alternative_certificate(
            chain.at, &chain.aa, *chain.crypto, *chain.pqc_backend, unrelated_key_pair.reference));
    EXPECT_FALSE(pqc::get_alternative_signature(chain.at));
}

TEST(HybridCertificate, signing_rejects_unusable_alternative_key_reference)
{
    Chain chain;
    KeyReference truncated = chain.aa_pqc_pair.reference;
    truncated.data.pop_back();
    pqc::clear_alternative_signature(chain.at);

    EXPECT_EQ(SecurityModuleError::InvalidKeyReference,
        pqc::sign_alternative_certificate(chain.at, &chain.aa, *chain.crypto, *chain.pqc_backend, truncated));
    EXPECT_FALSE(pqc::get_alternative_signature(chain.at));
}

TEST(HybridCertificate, signing_rejects_mismatched_primary_private_key)
{
    Chain chain;
    const KeyReference unrelated_key = chain.security->create_signing_key(KeyType::NistP256).value();

    EXPECT_EQ(pqc::HybridCertificateError::KeyMismatch,
        pqc::sign_primary_certificate(chain.at, &chain.aa, *chain.crypto, *chain.security, unrelated_key));
    EXPECT_TRUE(pqc::verify_primary_certificate(
        chain.at, &chain.aa, *chain.crypto));
}

TEST(HybridCertificate, signing_rejects_unusable_primary_key_reference)
{
    Chain chain;
    KeyReference truncated = chain.aa_ecc_key;
    truncated.data.pop_back();

    EXPECT_EQ(SecurityModuleError::InvalidKeyReference,
        pqc::sign_primary_certificate(chain.at, &chain.aa, *chain.crypto, *chain.security, truncated));
    EXPECT_TRUE(pqc::verify_primary_certificate(chain.at, &chain.aa, *chain.crypto));
}

TEST(HybridCertificate, primary_signature_covers_alternative_signature)
{
    Chain chain;
    auto signature = pqc::get_alternative_signature(chain.at);
    ASSERT_TRUE(signature);
    signature->bytes.front() ^= 0x01;
    EXPECT_SUCCESS(pqc::set_alternative_signature(chain.at, *signature));

    EXPECT_FALSE(pqc::verify_alternative_certificate(
        chain.at, &chain.aa, *chain.crypto, *chain.pqc_backend));
    EXPECT_FALSE(pqc::verify_primary_certificate(chain.at, &chain.aa, *chain.crypto));

    EXPECT_SUCCESS(

        pqc::sign_primary_certificate(chain.at, &chain.aa, *chain.crypto, *chain.security, chain.aa_ecc_key));
    EXPECT_TRUE(pqc::verify_primary_certificate(chain.at, &chain.aa, *chain.crypto));
    EXPECT_FALSE(pqc::verify_alternative_certificate(
        chain.at, &chain.aa, *chain.crypto, *chain.pqc_backend));
}

TEST(HybridCertificate, validator_accepts_authentic_hybrid_chain)
{
    Chain chain;
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridRequired));
}

TEST(HybridCertificate, validator_verifies_authority_certificates_in_the_chain)
{
    Chain chain;
    ASSERT_TRUE(chain.aa->signature);
    ASSERT_EQ(Vanetza_Security2_Signature_PR_ecdsaNistP256Signature,
        chain.aa->signature->present);

    auto& encoded_s = chain.aa->signature->choice.ecdsaNistP256Signature.sSig;
    ASSERT_TRUE(encoded_s.buf);
    ASSERT_GT(encoded_s.size, 0u);
    encoded_s.buf[0] ^= 0x01;

    // Reissue the AT for the modified AA so leaf verification still succeeds.
    chain.at = make_certificate(*chain.crypto, chain.ecc_public_key(chain.at_ecc_key), &chain.aa, false);
    chain.sign_hybrid(chain.at, &chain.aa, chain.aa_ecc_key, chain.aa_pqc_pair.reference);

    EXPECT_TRUE(pqc::verify_primary_certificate(
        chain.at, &chain.aa, *chain.crypto));
    EXPECT_FALSE(pqc::verify_primary_certificate(
        chain.aa, &chain.root, *chain.crypto));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridRequired));
}

TEST(HybridCertificate, validator_policy_is_explicit_for_classical_chains)
{
    Chain chain(false);
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridRequired));
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridIfPresent));
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::ClassicalOnly));
}

TEST(HybridCertificate, hybrid_policy_rejects_incomplete_authority_material)
{
    Chain chain;
    pqc::clear_alternative_signature(chain.aa);
    EXPECT_SUCCESS(
        pqc::sign_primary_certificate(chain.aa, &chain.root, *chain.crypto, *chain.security, chain.root_ecc_key));

    chain.at = make_certificate(*chain.crypto, chain.ecc_public_key(chain.at_ecc_key), &chain.aa, false);
    chain.sign_hybrid(chain.at, &chain.aa, chain.aa_ecc_key, chain.aa_pqc_pair.reference);

    EXPECT_EQ(pqc::MaterialState::Inconsistent,
        pqc::alternative_material_state(chain.aa));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridIfPresent));
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::ClassicalOnly));
}

TEST(HybridCertificate, classical_policy_still_verifies_outer_signature)
{
    Chain chain;
    auto signature = pqc::get_alternative_signature(chain.at);
    ASSERT_TRUE(signature);
    signature->bytes.front() ^= 0x01;
    EXPECT_SUCCESS(pqc::set_alternative_signature(chain.at, *signature));
    EXPECT_SUCCESS(
        pqc::sign_primary_certificate(chain.at, &chain.aa, *chain.crypto, *chain.security, chain.aa_ecc_key));

    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridRequired));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridIfPresent));
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::ClassicalOnly));
}

TEST(HybridCertificate, every_policy_rejects_a_broken_primary_signature)
{
    Chain chain;
    ASSERT_TRUE(chain.at->signature);
    ASSERT_EQ(Vanetza_Security2_Signature_PR_ecdsaNistP256Signature,
        chain.at->signature->present);

    auto& encoded_s = chain.at->signature->choice.ecdsaNistP256Signature.sSig;
    ASSERT_TRUE(encoded_s.buf);
    ASSERT_GT(encoded_s.size, 0u);
    encoded_s.buf[0] ^= 0x01;

    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridRequired));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridIfPresent));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::ClassicalOnly));
}

TEST(HybridCertificate, authorization_ticket_rejects_alternative_public_key)
{
    Chain chain;
    EXPECT_SUCCESS(pqc::set_alternative_public_key(chain.at, chain.aa_pqc_pair.public_key));
    EXPECT_EQ(pqc::MaterialState::Inconsistent,
        pqc::alternative_material_state(chain.at));
}

TEST(HybridCertificate, unsupported_alternative_choice_is_not_treated_as_absent)
{
    Chain chain;
    set_unsupported_alternative_signature(chain.at);
    EXPECT_SUCCESS(
        pqc::sign_primary_certificate(chain.at, &chain.aa, *chain.crypto, *chain.security, chain.aa_ecc_key));

    EXPECT_EQ(pqc::MaterialState::Inconsistent,
        pqc::alternative_material_state(chain.at));
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
        validate(chain, pqc::HybridCertificateValidator::VerificationPolicy::HybridIfPresent));
}
