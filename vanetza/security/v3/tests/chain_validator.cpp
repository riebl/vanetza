#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(PsidSspRange.h)
#include <vanetza/common/clock.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/certificate_cache.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;
using Verdict = v3::CertificateValidator::Verdict;

namespace
{

// rejects any issuer signature
class RejectingSignatureVerifier : public v3::IssuerSignatureVerifier
{
public:
    Verdict verify(const v3::CertificateView&, const v3::CertificateView&) const override
    {
        return Verdict::InvalidSignature;
    }
};

class DefaultChainValidatorTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root_key = create_key();
        aa_key = create_key();
        ticket_key = create_key();
        root = v3::make_test_certificate(public_key(root_key), root_parameters());
        root.add_cert_issue_permission(all_permissions());
        aa = v3::make_test_authorization_authority(public_key(aa_key), start);
        ticket = v3::make_test_authorization_ticket(public_key(ticket_key), start);
    }

    // issue AA by root and ticket by AA, trust root and know both CA certificates
    void provision()
    {
        aa = v3::issue_test_certificate(*crypto, *module, aa, root, root_key);
        ticket = v3::issue_test_certificate(*crypto, *module, ticket, aa, aa_key);
        ASSERT_SUCCESS(trust_anchors.insert(root));
        ASSERT_SUCCESS(issuers.insert(root));
        ASSERT_SUCCESS(issuers.insert(aa));
    }

    v3::TestCertificateParameters root_parameters() const
    {
        v3::TestCertificateParameters parameters;
        parameters.start = start;
        return parameters;
    }

    static v3::asn1::PsidGroupPermissions* all_permissions()
    {
        auto permissions = vanetza::asn1::allocate<v3::asn1::PsidGroupPermissions>();
        permissions->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_all;
        return permissions;
    }

    KeyReference create_key(KeyType type = KeyType::NistP256)
    {
        expected<KeyReference> key = module->create_signing_key(type);
        EXPECT_TRUE(key.has_value());
        return key.has_value() ? *key : KeyReference {};
    }

    PublicKey public_key(const KeyReference& key)
    {
        expected<PublicKey> public_key = module->public_key(key);
        EXPECT_TRUE(public_key.has_value());
        return public_key.has_value() ? *public_key : PublicKey {};
    }

    const Clock::time_point start = Clock::at("2026-12-03 12:00");
    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    v3::TrustMemoryStore trust_anchors { *crypto };
    v3::IssuerMemoryStore issuers { *crypto };
    v3::RevocationMemoryLookup revocations;
    v3::DefaultSignatureVerifier signature_verifier { *crypto };
    v3::DefaultChainValidator validator { *crypto, signature_verifier, trust_anchors, issuers, revocations };
    KeyReference root_key;
    KeyReference aa_key;
    KeyReference ticket_key;
    v3::Certificate root;
    v3::Certificate aa;
    v3::Certificate ticket;
};

} // namespace

TEST_F(DefaultChainValidatorTest, chain_of_trusted_root_is_valid)
{
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}

TEST_F(DefaultChainValidatorTest, chain_of_untrusted_root_is_untrusted)
{
    provision();
    v3::TrustMemoryStore no_anchors { *crypto };
    v3::DefaultChainValidator untrusting { *crypto, signature_verifier, no_anchors, issuers, revocations };
    EXPECT_EQ(Verdict::Untrusted, untrusting.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, trusted_authority_anchors_chain_without_root)
{
    provision();
    v3::TrustMemoryStore authority_anchor { *crypto };
    ASSERT_SUCCESS(authority_anchor.insert(aa));
    v3::IssuerMemoryStore authority_only { *crypto };
    ASSERT_SUCCESS(authority_only.insert(aa));
    v3::DefaultChainValidator anchored { *crypto, signature_verifier, authority_anchor, authority_only, revocations };
    EXPECT_EQ(Verdict::Valid, anchored.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, trusted_authority_remains_revocable)
{
    provision();
    v3::TrustMemoryStore authority_anchor { *crypto };
    ASSERT_SUCCESS(authority_anchor.insert(aa));
    revocations.revoke(root.calculate_digest(*crypto).value(), aa.calculate_digest(*crypto).value());
    v3::DefaultChainValidator anchored { *crypto, signature_verifier, authority_anchor, issuers, revocations };
    EXPECT_EQ(Verdict::Revoked, anchored.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, trusted_authority_inherits_region_of_known_root)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    provision();
    v3::TrustMemoryStore authority_anchor { *crypto };
    ASSERT_SUCCESS(authority_anchor.insert(aa));
    v3::DefaultChainValidator anchored { *crypto, signature_verifier, authority_anchor, issuers, revocations };
    const v3::ChainValidator::Result result = anchored.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    ASSERT_NE(nullptr, result.region_certificate);
    EXPECT_TRUE(root.calculate_digest(*crypto) == result.region_certificate->calculate_digest(*crypto));
}

TEST_F(DefaultChainValidatorTest, trusted_authority_of_unknown_root_is_valid_worldwide)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    provision();
    v3::TrustMemoryStore authority_anchor { *crypto };
    ASSERT_SUCCESS(authority_anchor.insert(aa));
    v3::IssuerMemoryStore authority_only { *crypto };
    ASSERT_SUCCESS(authority_only.insert(aa));
    v3::DefaultChainValidator anchored { *crypto, signature_verifier, authority_anchor, authority_only, revocations };
    const v3::ChainValidator::Result result = anchored.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}

TEST_F(DefaultChainValidatorTest, trusted_ticket_is_its_own_anchor)
{
    v3::TrustMemoryStore ticket_anchor { *crypto };
    ASSERT_SUCCESS(ticket_anchor.insert(ticket));
    v3::IssuerMemoryStore no_issuers { *crypto };
    v3::DefaultChainValidator anchored { *crypto, signature_verifier, ticket_anchor, no_issuers, revocations };
    EXPECT_EQ(Verdict::Valid, anchored.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_of_unknown_authority_is_untrusted)
{
    provision();
    v3::IssuerMemoryStore root_only { *crypto };
    ASSERT_SUCCESS(root_only.insert(root));
    v3::DefaultChainValidator unknowing { *crypto, signature_verifier, trust_anchors, root_only, revocations };
    EXPECT_EQ(Verdict::Untrusted, unknowing.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, authority_of_unknown_root_is_untrusted)
{
    provision();
    v3::IssuerMemoryStore authority_only { *crypto };
    ASSERT_SUCCESS(authority_only.insert(aa));
    v3::DefaultChainValidator unknowing { *crypto, signature_verifier, trust_anchors, authority_only, revocations };
    EXPECT_EQ(Verdict::Untrusted, unknowing.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, revoked_authority_is_revoked)
{
    provision();
    revocations.revoke(root.calculate_digest(*crypto).value(), aa.calculate_digest(*crypto).value());
    EXPECT_EQ(Verdict::Revoked, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, revoked_ticket_is_revoked)
{
    provision();
    revocations.revoke(aa.calculate_digest(*crypto).value(), ticket.calculate_digest(*crypto).value());
    EXPECT_EQ(Verdict::Revoked, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, unrelated_revocation_does_not_revoke)
{
    provision();
    revocations.revoke(HashedId8 { { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } },
        HashedId8 { { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 } });
    EXPECT_EQ(Verdict::Valid, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, untrusted_reported_before_revocation)
{
    provision();
    revocations.revoke(aa.calculate_digest(*crypto).value(), ticket.calculate_digest(*crypto).value());
    v3::TrustMemoryStore no_anchors { *crypto };
    v3::DefaultChainValidator untrusting { *crypto, signature_verifier, no_anchors, issuers, revocations };
    EXPECT_EQ(Verdict::Untrusted, untrusting.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_of_sha384_authority_is_valid)
{
    aa_key = create_key(KeyType::BrainpoolP384r1);
    aa = v3::make_test_authorization_authority(public_key(aa_key), start);
    provision();
    EXPECT_EQ(Verdict::Valid, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, self_signed_ticket_is_untrusted)
{
    provision();
    vanetza::asn1::reset(asn_DEF_Vanetza_Security2_IssuerIdentifier, &ticket->issuer);
    ticket->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
    ticket->issuer.choice.self = Vanetza_Security2_HashAlgorithm_sha256;
    EXPECT_EQ(Verdict::Untrusted, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, cached_ticket_of_unknown_authority_is_untrusted)
{
    provision();
    v3::CertificateCache cache { *crypto };
    cache.store(ticket);
    v3::IssuerMemoryStore root_only { *crypto };
    ASSERT_SUCCESS(root_only.insert(root));
    v3::DefaultChainValidator unknowing { *crypto, signature_verifier, trust_anchors, root_only, revocations };
    unknowing.use_certificate_cache(&cache);
    EXPECT_EQ(Verdict::Untrusted, unknowing.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, unusable_authority_key_is_unusable_issuer_key)
{
    aa = v3::make_test_authorization_authority(v3::unusable_public_key(), start);
    provision();
    EXPECT_EQ(Verdict::UnusableIssuerKey, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, authority_without_verification_key_is_unusable_issuer_key)
{
    provision();
    // implicit certificates carry a reconstruction value instead of a verification key
    v3::Certificate implicit = v3::make_test_authorization_authority(public_key(aa_key), start);
    auto& indicator = implicit->toBeSigned.verifyKeyIndicator;
    vanetza::asn1::reset(asn_DEF_Vanetza_Security2_VerificationKeyIndicator, &indicator);
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_reconstructionValue;
    indicator.choice.reconstructionValue.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
    vanetza::asn1::assign(indicator.choice.reconstructionValue.choice.compressed_y_0, ByteBuffer(32, 0x02));
    implicit = v3::issue_test_certificate(*crypto, *module, implicit, root, root_key);
    ASSERT_SUCCESS(issuers.insert(implicit));
    vanetza::asn1::reset(asn_DEF_Vanetza_Security2_IssuerIdentifier, &ticket->issuer);
    ticket->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest;
    vanetza::asn1::assign(ticket->issuer.choice.sha256AndDigest, implicit.calculate_digest(*crypto).value().octets);
    EXPECT_EQ(Verdict::UnusableIssuerKey, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, forged_ticket_has_invalid_signature)
{
    provision();
    ticket->toBeSigned.validityPeriod.duration.choice.hours = 24;
    EXPECT_EQ(Verdict::InvalidSignature, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, unsigned_ticket_misses_signature)
{
    provision();
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_Signature, ticket->signature);
    ticket->signature = nullptr;
    EXPECT_EQ(Verdict::MissingSignature, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, cached_ticket_is_not_verified_again)
{
    provision();
    ticket->toBeSigned.validityPeriod.duration.choice.hours = 24;
    v3::CertificateCache cache { *crypto };
    cache.store(ticket); /*< if put into certificate cache, also forged tickets are accepted */
    validator.use_certificate_cache(&cache);
    EXPECT_EQ(Verdict::Valid, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, signature_verifier_is_used)
{
    provision();
    RejectingSignatureVerifier rejecting;
    v3::DefaultChainValidator rejecting_validator { *crypto, rejecting, trust_anchors, issuers, revocations };
    EXPECT_EQ(Verdict::InvalidSignature, rejecting_validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_inherits_region_of_authority)
{
    v3::restrict_region(aa, 0.0, 0.0, 10000.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    ASSERT_NE(nullptr, result.region_certificate);
    EXPECT_TRUE(aa.calculate_digest(*crypto) == result.region_certificate->calculate_digest(*crypto));
}

TEST_F(DefaultChainValidatorTest, ticket_inherits_region_of_root)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    ASSERT_NE(nullptr, result.region_certificate);
    EXPECT_TRUE(root.calculate_digest(*crypto) == result.region_certificate->calculate_digest(*crypto));
}

TEST_F(DefaultChainValidatorTest, ticket_with_own_region_inherits_none)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    v3::restrict_region(ticket, 0.0, 0.0, 100.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}

TEST_F(DefaultChainValidatorTest, ticket_region_outside_inherited_region_is_inconsistent)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    v3::restrict_region(ticket, 10.0, 0.0, 100.0);
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, region_consistency_checks_can_be_disabled)
{
    v3::restrict_region(root, 0.0, 0.0, 10000.0);
    v3::restrict_region(ticket, 10.0, 0.0, 100.0);
    provision();
    validator.disable_region_consistency_checks(true);
    EXPECT_EQ(Verdict::Valid, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_outlasting_authority_is_inconsistent)
{
    ticket->toBeSigned.validityPeriod.duration.choice.hours = 1000;
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_without_application_permission_is_inconsistent)
{
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::CA).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_permission_not_issuable_by_authority_is_inconsistent)
{
    // authority may issue CA permissions only, the ticket permits DEN
    v3::TestCertificateParameters parameters;
    parameters.start = start;
    parameters.self_issued = false;
    aa = v3::make_test_certificate(public_key(aa_key), parameters);
    auto permissions = vanetza::asn1::allocate<v3::asn1::PsidGroupPermissions>();
    permissions->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_explicit;
    auto range = vanetza::asn1::allocate<v3::asn1::PsidSspRange>();
    range->psid = aid::CA;
    ASSERT_EQ(0, asn_sequence_add(&permissions->subjectPermissions.choice.Explicit, range));
    aa.add_cert_issue_permission(permissions);
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_assurance_without_authority_assurance_is_inconsistent)
{
    ticket->toBeSigned.assuranceLevel = vanetza::asn1::allocate<v3::asn1::SubjectAssurance>();
    vanetza::asn1::assign(*ticket->toBeSigned.assuranceLevel, ByteBuffer { 0x20 });
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST(NullChainValidator, accepts_any_chain)
{
    v3::Certificate certificate;
    const v3::ChainValidator::Result result = v3::NullChainValidator {}.validate_chain(certificate, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}
