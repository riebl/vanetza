#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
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
#include <cmath>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;
using Verdict = v3::CertificateValidator::Verdict;

namespace
{

// circular validity region around a center in degrees with a radius in meters
void restrict_region(v3::Certificate& certificate, double latitude, double longitude, double radius)
{
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, certificate->toBeSigned.region);
    certificate->toBeSigned.region = vanetza::asn1::allocate<v3::asn1::GeographicRegion>();
    certificate->toBeSigned.region->present = Vanetza_Security2_GeographicRegion_PR_circularRegion;
    v3::asn1::CircularRegion& circle = certificate->toBeSigned.region->choice.circularRegion;
    // IEEE 1609.2 latitude and longitude are given in 1/10 micro degrees
    circle.center.latitude = std::lround(latitude * 1e7);
    circle.center.longitude = std::lround(longitude * 1e7);
    circle.radius = std::lround(radius);
}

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

    KeyReference create_key()
    {
        expected<KeyReference> key = module->create_signing_key(KeyType::NistP256);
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
    v3::DefaultChainValidator validator { *crypto, trust_anchors, issuers, revocations };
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
    v3::DefaultChainValidator untrusting { *crypto, no_anchors, issuers, revocations };
    EXPECT_EQ(Verdict::Untrusted, untrusting.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, ticket_of_unknown_authority_is_untrusted)
{
    provision();
    v3::IssuerMemoryStore root_only { *crypto };
    ASSERT_SUCCESS(root_only.insert(root));
    v3::DefaultChainValidator unknowing { *crypto, trust_anchors, root_only, revocations };
    EXPECT_EQ(Verdict::Untrusted, unknowing.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, revoked_authority_is_revoked)
{
    provision();
    revocations.revoke(root.calculate_digest(*crypto).value(), aa.calculate_digest(*crypto).value());
    EXPECT_EQ(Verdict::Revoked, validator.validate_chain(ticket, aid::DEN).verdict);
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

TEST_F(DefaultChainValidatorTest, ticket_inherits_region_of_authority)
{
    restrict_region(aa, 0.0, 0.0, 10000.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    ASSERT_NE(nullptr, result.region_certificate);
    EXPECT_TRUE(aa.calculate_digest(*crypto) == result.region_certificate->calculate_digest(*crypto));
}

TEST_F(DefaultChainValidatorTest, ticket_inherits_region_of_root)
{
    restrict_region(root, 0.0, 0.0, 10000.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    ASSERT_NE(nullptr, result.region_certificate);
    EXPECT_TRUE(root.calculate_digest(*crypto) == result.region_certificate->calculate_digest(*crypto));
}

TEST_F(DefaultChainValidatorTest, ticket_with_own_region_inherits_none)
{
    restrict_region(root, 0.0, 0.0, 10000.0);
    restrict_region(ticket, 0.0, 0.0, 100.0);
    provision();
    const v3::ChainValidator::Result result = validator.validate_chain(ticket, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}

TEST_F(DefaultChainValidatorTest, ticket_region_outside_inherited_region_is_inconsistent)
{
    restrict_region(root, 0.0, 0.0, 10000.0);
    restrict_region(ticket, 10.0, 0.0, 100.0);
    provision();
    EXPECT_EQ(Verdict::InconsistentChain, validator.validate_chain(ticket, aid::DEN).verdict);
}

TEST_F(DefaultChainValidatorTest, region_consistency_checks_can_be_disabled)
{
    restrict_region(root, 0.0, 0.0, 10000.0);
    restrict_region(ticket, 10.0, 0.0, 100.0);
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

TEST(NullChainValidator, accepts_any_chain)
{
    v3::Certificate certificate;
    const v3::ChainValidator::Result result = v3::NullChainValidator {}.validate_chain(certificate, aid::DEN);
    EXPECT_EQ(Verdict::Valid, result.verdict);
    EXPECT_EQ(nullptr, result.region_certificate);
}
