#include <vanetza/common/byte_order.hpp>
#include <vanetza/common/manual_runtime.hpp>
#include <vanetza/common/stored_position_provider.hpp>
#include <vanetza/geodesy/country_database.hpp>
#include <vanetza/geonet/units.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/null_crypto_provider.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <vanetza/security/v3/naive_credential_provider.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <gtest/gtest.h>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/common/tests/error_code.hpp>
#include <cstring>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;
using namespace vanetza::security::v3;

class DefaultCertificateValidatorTest : public ::testing::Test
{
public:
    DefaultCertificateValidatorTest() :
        runtime(Clock::at("2016-08-01 00:00")),
        crypto(create_crypto_provider()),
        security(create_security_module()),
        trust_store(crypto ? *crypto : NullCryptoProvider::instance()),
        issuer_lookup(crypto ? *crypto : NullCryptoProvider::instance()),
        cert_validator(crypto ? *crypto : NullCryptoProvider::instance())
    {
        cert_validator.use_runtime(&runtime);
        cert_validator.use_issuer_lookup(&issuer_lookup);

        PositionFix position_fix;
        position_fix.latitude = 49.014420 * units::degree;
        position_fix.longitude = 8.404417 * units::degree;
        position_fix.confidence.semi_major = 25.0 * units::si::meter;
        position_fix.confidence.semi_minor = 25.0 * units::si::meter;
        assert(position_fix.confidence);
        position_provider.position_fix(position_fix);
        cert_validator.use_position_provider(&position_provider);
    }

    void SetUp() override
    {
        if (!crypto || !security) {
            GTEST_SKIP() << "no crypto provider or security module built in";
        }
        credentials = std::make_unique<NaiveCredentialProvider>(*security, *crypto);
        ASSERT_SUCCESS(credentials->issue_certificates(runtime.now()));
        ASSERT_TRUE(credentials->root_certificate() && credentials->aa_certificate());
        ASSERT_TRUE(credentials->signing_credential(aid::CA)) << "ticket permits CA";

        ASSERT_SUCCESS(trust_store.insert(root_certificate()));
        ASSERT_SUCCESS(issuer_lookup.insert(aa_certificate()));
    }

    const Certificate& root_certificate() const { return *credentials->root_certificate(); }
    const Certificate& aa_certificate() const { return *credentials->aa_certificate(); }

    // authorization ticket issued by AA, it permits CA and DEN among others
    Certificate authorization_ticket() { return credentials->signing_credential(aid::CA)->certificate; }

protected:
    ManualRuntime runtime;
    StoredPositionProvider position_provider;
    std::unique_ptr<CryptoProvider> crypto;
    std::unique_ptr<SecurityModule> security;
    std::unique_ptr<NaiveCredentialProvider> credentials;
    TrustMemoryStore trust_store;
    IssuerMemoryStore issuer_lookup;
    DefaultCertificateValidator cert_validator;
};



TEST_F(DefaultCertificateValidatorTest, region_validator)
{
    Certificate cert = authorization_ticket();

    cert_validator.disable_location_checks(true);
    CertificateValidator::Verdict validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    // Location checks are disabled
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    cert_validator.disable_location_checks(false);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    // No location checker was provided
    EXPECT_EQ(CertificateValidator::Verdict::Misconfiguration, validity);

    vanetza::security::v3::asn1::GeographicRegion* region = cert->toBeSigned.region;
    if (!region) {
        region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
        cert->toBeSigned.region = region;
    }
    region->present = Vanetza_Security2_GeographicRegion_PR_circularRegion;
    region->choice.circularRegion.center.latitude = 12564.0;
    region->choice.circularRegion.center.longitude = 654321.0;
    region->choice.circularRegion.radius = 1337.0;

    // Always fail
    DenyLocationChecker denyLocationChecker;
    cert_validator.use_location_checker(&denyLocationChecker);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Always success
    AllowLocationChecker allowLocationChecker;
    cert_validator.use_location_checker(&allowLocationChecker);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // Actual check - invalid circular area
    DefaultLocationChecker defaultLocationChecker;
    cert_validator.use_location_checker(&defaultLocationChecker);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Valid circular area
    vanetza::security::v3::asn1::CircularRegion& reg = region->choice.circularRegion;
    reg.center.latitude = 490144200;
    reg.center.longitude = 84044170;
    reg.radius = 1000;
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // Invalid rectangular area
    struct Vanetza_Security2_RectangularRegion* rectReg = vanetza::asn1::allocate<v3::asn1::RectangularRegion>();
    rectReg->northWest.longitude = 84044170;
    rectReg->northWest.latitude = 490144200;
    rectReg->southEast.longitude = 84044170;
    rectReg->southEast.latitude = 490144200;
    // Re-allocate the structure
    vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, cert->toBeSigned.region);
    region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    region->present = Vanetza_Security2_GeographicRegion_PR_rectangularRegion;
    cert->toBeSigned.region = region;
    asn_sequence_add(&region->choice.rectangularRegion, rectReg);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Valid rectangular area
    asn_sequence_empty(&region->choice.rectangularRegion);
    rectReg->northWest.longitude = 83506870;
    rectReg->northWest.latitude = 490464060;
    rectReg->southEast.longitude = 84234710;
    rectReg->southEast.latitude = 489982120;
    asn_sequence_add(&region->choice.rectangularRegion, rectReg);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // IdentifiedRegion — flag OFF (default conservative behaviour): OutsideRegion
    {
        DefaultLocationChecker strictChecker;
        // permissive_identified_region_ defaults to false
        cert_validator.use_location_checker(&strictChecker);
        vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, cert->toBeSigned.region);
        region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
        region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
        cert->toBeSigned.region = region;
        validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
        EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);
    }

    // IdentifiedRegion — flag ON (operator opt-in permissive fallback, issue #262): Valid
    {
        DefaultLocationChecker permissiveChecker;
        permissiveChecker.set_permissive_identified_region(true);
        cert_validator.use_location_checker(&permissiveChecker);
        vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, cert->toBeSigned.region);
        region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
        region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
        cert->toBeSigned.region = region;
        validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
        EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
        cert_validator.use_location_checker(&defaultLocationChecker);
    }
}

namespace
{

template<vanetza::ByteOrder Order, typename T>
void append(std::vector<uint8_t>& buf, T v)
{
    vanetza::EndianType<T, Order> e;
    e = vanetza::host_cast(v);
    auto raw = e.get();
    const auto* p = reinterpret_cast<const uint8_t*>(&raw);
    buf.insert(buf.end(), p, p + sizeof(raw));
}

void append_u16le(std::vector<uint8_t>& buf, uint16_t v)
{
    append<vanetza::ByteOrder::LittleEndian>(buf, v);
}

void append_u32le(std::vector<uint8_t>& buf, uint32_t v)
{
    append<vanetza::ByteOrder::LittleEndian>(buf, v);
}

void append_f64le(std::vector<uint8_t>& buf, double v)
{
    uint64_t bits;
    std::memcpy(&bits, &v, sizeof(bits));
    append<vanetza::ByteOrder::LittleEndian>(buf, bits);
}

// Build a country data binary with Germany bounding box around Karlsruhe (test position: 49.014, 8.404)
std::vector<uint8_t> make_germany_data()
{
    std::vector<uint8_t> wkb;
    wkb.push_back(0x01); // LE
    append_u32le(wkb, 3);  // Polygon
    append_u32le(wkb, 1);  // 1 ring
    append_u32le(wkb, 5);  // 5 points (closed)
    double ring[][2] = {{5.9, 47.3}, {15.0, 47.3}, {15.0, 55.1}, {5.9, 55.1}, {5.9, 47.3}};
    for (const auto& p : ring) {
        append_f64le(wkb, p[0]);
        append_f64le(wkb, p[1]);
    }

    std::vector<uint8_t> data;
    append_u16le(data, 1); // format version
    append_u16le(data, 276); // Germany M.49
    append_u32le(data, static_cast<uint32_t>(wkb.size()));
    data.insert(data.end(), wkb.begin(), wkb.end());
    return data;
}

void set_issuer_digest(Certificate& cert, const HashedId8& digest)
{
    cert->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest;
    OCTET_STRING_fromBuf(
        &cert->issuer.choice.sha256AndDigest,
        reinterpret_cast<const char*>(digest.octets.data()),
        digest.octets.size()
    );
}

} // anonymous namespace

TEST_F(DefaultCertificateValidatorTest, identified_region_country_only_with_database)
{
    auto country_data = make_germany_data();
    geodesy::CountryDatabase country_db;
    ASSERT_TRUE(country_db.load(country_data.data(), country_data.size()));

    Certificate cert = authorization_ticket();
    auto* region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
    cert->toBeSigned.region = region;

    auto* id_region = vanetza::asn1::allocate<v3::asn1::IdentifiedRegion>();
    id_region->present = Vanetza_Security2_IdentifiedRegion_PR_countryOnly;
    id_region->choice.countryOnly = 276;
    asn_sequence_add(&region->choice.identifiedRegion, id_region);

    // With database: position (49.014, 8.404) is inside Germany box
    DefaultLocationChecker checker;
    checker.use_country_database(&country_db);
    cert_validator.use_location_checker(&checker);
    auto validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // Change country to France (250), not in database, permissive=false
    id_region->choice.countryOnly = 250;
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Same but with permissive=true (still reject with countryOnly)
    checker.set_permissive_identified_region(true);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);
}

TEST_F(DefaultCertificateValidatorTest, identified_region_without_database_permissive)
{
    Certificate cert = authorization_ticket();
    auto* region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
    cert->toBeSigned.region = region;

    auto* id_region = vanetza::asn1::allocate<v3::asn1::IdentifiedRegion>();
    id_region->present = Vanetza_Security2_IdentifiedRegion_PR_countryOnly;
    id_region->choice.countryOnly = 276;
    asn_sequence_add(&region->choice.identifiedRegion, id_region);

    // No database, permissive=false
    DefaultLocationChecker checker;
    cert_validator.use_location_checker(&checker);
    auto validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // No database, permissive=true
    checker.set_permissive_identified_region(true);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
}

TEST_F(DefaultCertificateValidatorTest, crl_not_attached_is_valid)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, crl_empty_is_valid)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);

    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, crl_at_revoked_by_aa)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);

    auto aa_digest = aa_certificate().calculate_digest(*crypto);
    auto at_digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(aa_digest);
    ASSERT_TRUE(at_digest);
    revocation_lookup.revoke(*aa_digest, *at_digest);

    EXPECT_EQ(CertificateValidator::Verdict::Revoked,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, crl_aa_revoked_by_root)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    // Make root reachable so the chain walk can step AT -> AA -> root.
    ASSERT_SUCCESS(issuer_lookup.insert(root_certificate()));

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);

    auto root_digest = root_certificate().calculate_digest(*crypto);
    auto aa_digest = aa_certificate().calculate_digest(*crypto);
    ASSERT_TRUE(root_digest);
    ASSERT_TRUE(aa_digest);
    revocation_lookup.revoke(*root_digest, *aa_digest);

    EXPECT_EQ(CertificateValidator::Verdict::Revoked,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, crl_unrelated_entry_does_not_revoke)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);

    HashedId8 other_issuer { { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    HashedId8 other_cert { { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 } };
    revocation_lookup.revoke(other_issuer, other_cert);

    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, crl_expiry_reported_before_revocation)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);

    auto aa_digest = aa_certificate().calculate_digest(*crypto);
    auto at_digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(aa_digest);
    ASSERT_TRUE(at_digest);
    revocation_lookup.revoke(*aa_digest, *at_digest);

    // Expiry is evaluated before revocation: an expired AT reports Expired, not Revoked.
    runtime.trigger(Clock::at("2099-01-01 00:00"));
    EXPECT_EQ(CertificateValidator::Verdict::Expired,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, time_checks_can_be_disabled)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    runtime.trigger(Clock::at("2099-01-01 00:00"));
    EXPECT_EQ(CertificateValidator::Verdict::Expired, cert_validator.valid_for_signing(cert, vanetza::aid::CA));

    cert_validator.disable_time_checks(true);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, identified_region_country_and_regions_fallback)
{
    Certificate cert = authorization_ticket();
    auto* region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
    cert->toBeSigned.region = region;

    auto* id_region = vanetza::asn1::allocate<v3::asn1::IdentifiedRegion>();
    id_region->present = Vanetza_Security2_IdentifiedRegion_PR_countryAndRegions;
    id_region->choice.countryAndRegions.countryOnly = 276;
    asn_sequence_add(&region->choice.identifiedRegion, id_region);

    // countryAndRegions always falls back to permissive regardless of database
    DefaultLocationChecker checker;
    checker.set_permissive_identified_region(false);
    cert_validator.use_location_checker(&checker);
    auto validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    checker.set_permissive_identified_region(true);
    validity = cert_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
}

TEST_F(DefaultCertificateValidatorTest, trust_store_not_attached_is_valid)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    // No use_trust_store() call: anchoring check is skipped, validator falls through to Valid.
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, anchored_chain_is_valid)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    ASSERT_SUCCESS(issuer_lookup.insert(root_certificate()));
    cert_validator.use_trust_store(&trust_store);

    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, untrusted_when_root_not_in_trust_store)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    ASSERT_SUCCESS(issuer_lookup.insert(root_certificate()));

    TrustMemoryStore empty_trust_store { *crypto };
    cert_validator.use_trust_store(&empty_trust_store);

    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, untrusted_when_chain_breaks)
{
    // Root is in trust_store but NOT in issuer_lookup, so the chain walk hits an
    // unknown issuer at the AA step and cannot reach the trusted root.
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    cert_validator.use_trust_store(&trust_store);

    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, untrusted_reported_before_revocation)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);
    cert_validator.use_trust_store(&trust_store);

    RevocationMemoryLookup revocation_lookup;
    cert_validator.use_revocation_lookup(&revocation_lookup);
    auto aa_digest = aa_certificate().calculate_digest(*crypto);
    auto at_digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(aa_digest);
    ASSERT_TRUE(at_digest);
    revocation_lookup.revoke(*aa_digest, *at_digest);

    // Untrusted is reported, not Revoked — anchoring check runs first.
    EXPECT_EQ(CertificateValidator::Verdict::Untrusted,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, consistency_rejects_subject_validity_outside_issuer_validity)
{
    Certificate cert = authorization_ticket();
    cert->toBeSigned.validityPeriod.start = convert_time32(runtime.now() - std::chrono::hours(2));
    cert_validator.disable_location_checks(true);

    EXPECT_EQ(CertificateValidator::Verdict::InconsistentChain,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, consistency_rejects_permission_not_issued_by_parent)
{
    Certificate cert = authorization_ticket();
    cert_validator.disable_location_checks(true);

    EXPECT_EQ(CertificateValidator::Verdict::InconsistentChain,
              cert_validator.valid_for_signing(cert, vanetza::aid::IPV6_ROUTING));
}

TEST_F(DefaultCertificateValidatorTest, consistency_accepts_permission_issued_by_parent_with_all_permissions)
{
    Certificate aa = aa_certificate();
    ASSERT_TRUE(aa->toBeSigned.certIssuePermissions);
    ASSERT_GT(aa->toBeSigned.certIssuePermissions->list.count, 0);
    ASSERT_TRUE(aa->toBeSigned.certIssuePermissions->list.array[0]);

    auto& subject_permissions = aa->toBeSigned.certIssuePermissions->list.array[0]->subjectPermissions;
    vanetza::asn1::reset(asn_DEF_Vanetza_Security2_SubjectPermissions, &subject_permissions);
    subject_permissions.present = Vanetza_Security2_SubjectPermissions_PR_all;
    subject_permissions.choice.all = 0;

    auto aa_digest = aa.calculate_digest(*crypto);
    ASSERT_TRUE(aa_digest);

    IssuerMemoryStore local_issuer_lookup { *crypto };
    ASSERT_SUCCESS(local_issuer_lookup.insert(aa));
    cert_validator.use_issuer_lookup(&local_issuer_lookup);
    cert_validator.disable_location_checks(true);

    Certificate cert = authorization_ticket();
    set_issuer_digest(cert, *aa_digest);

    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::IPV6_ROUTING));
}

TEST_F(DefaultCertificateValidatorTest, consistency_rejects_subject_assurance_without_issuer_assurance)
{
    Certificate cert = authorization_ticket();
    cert->toBeSigned.assuranceLevel = vanetza::asn1::allocate<v3::asn1::SubjectAssurance>();
    const char assurance = 0x20;
    OCTET_STRING_fromBuf(cert->toBeSigned.assuranceLevel, &assurance, sizeof(assurance));
    cert_validator.disable_location_checks(true);

    EXPECT_EQ(CertificateValidator::Verdict::InconsistentChain,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, consistency_can_be_disabled)
{
    Certificate cert = authorization_ticket();
    cert->toBeSigned.assuranceLevel = vanetza::asn1::allocate<v3::asn1::SubjectAssurance>();
    const char assurance = 0x20;
    OCTET_STRING_fromBuf(cert->toBeSigned.assuranceLevel, &assurance, sizeof(assurance));
    cert_validator.disable_location_checks(true);

    EXPECT_EQ(CertificateValidator::Verdict::InconsistentChain,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));

    cert_validator.disable_chain_consistency_checks(true);
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, consistency_rejects_subject_region_outside_issuer_region)
{
    Certificate aa = aa_certificate();
    aa->toBeSigned.region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    aa->toBeSigned.region->present = Vanetza_Security2_GeographicRegion_PR_circularRegion;
    aa->toBeSigned.region->choice.circularRegion.center.latitude = 490144200;
    aa->toBeSigned.region->choice.circularRegion.center.longitude = 84044170;
    aa->toBeSigned.region->choice.circularRegion.radius = 500;

    auto aa_digest = aa.calculate_digest(*crypto);
    ASSERT_TRUE(aa_digest);

    IssuerMemoryStore local_issuer_lookup { *crypto };
    ASSERT_SUCCESS(local_issuer_lookup.insert(aa));
    cert_validator.use_issuer_lookup(&local_issuer_lookup);
    cert_validator.disable_location_checks(true);

    Certificate cert = authorization_ticket();
    set_issuer_digest(cert, *aa_digest);
    cert->toBeSigned.region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    cert->toBeSigned.region->present = Vanetza_Security2_GeographicRegion_PR_circularRegion;
    cert->toBeSigned.region->choice.circularRegion.center.latitude = 490144200;
    cert->toBeSigned.region->choice.circularRegion.center.longitude = 84044170;
    cert->toBeSigned.region->choice.circularRegion.radius = 1000;

    EXPECT_EQ(CertificateValidator::Verdict::InconsistentChain,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));

    cert_validator.disable_region_consistency_checks(true);
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));

    cert_validator.disable_region_consistency_checks(false);
    cert->toBeSigned.region->choice.circularRegion.radius = 100;
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
              cert_validator.valid_for_signing(cert, vanetza::aid::CA));
}
