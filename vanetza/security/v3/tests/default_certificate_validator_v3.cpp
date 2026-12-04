#include <vanetza/common/byte_order.hpp>
#include <vanetza/common/manual_runtime.hpp>
#include <vanetza/common/stored_position_provider.hpp>
#include <vanetza/geodesy/country_database.hpp>
#include <vanetza/geonet/units.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <vanetza/security/v3/naive_credential_provider.hpp>
#include <gtest/gtest.h>
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/common/tests/error_code.hpp>
#include <cstring>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;
using namespace vanetza::security::v3;

namespace
{

// chain validator reporting a preset result
class StubChainValidator : public ChainValidator
{
public:
    Result validate_chain(const CertificateView&, ItsAid) const override { return result; }

    Result result { Verdict::Valid, nullptr };
};

} // namespace

class DefaultCertificateValidatorTest : public ::testing::Test
{
public:
    DefaultCertificateValidatorTest() :
        runtime(Clock::at("2016-08-01 00:00")),
        crypto(create_crypto_provider()),
        security(create_security_module()),
        certificate_validator(chain_validator)
    {
        certificate_validator.use_runtime(&runtime);

        PositionFix position_fix;
        position_fix.latitude = 49.014420 * units::degree;
        position_fix.longitude = 8.404417 * units::degree;
        position_fix.confidence.semi_major = 25.0 * units::si::meter;
        position_fix.confidence.semi_minor = 25.0 * units::si::meter;
        assert(position_fix.confidence);
        position_provider.position_fix(position_fix);
        certificate_validator.use_position_provider(&position_provider);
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
    }

    const Certificate& aa_certificate() const { return *credentials->aa_certificate(); }

    // authorization ticket issued by AA, it permits CA and DEN among others
    Certificate authorization_ticket() { return credentials->signing_credential(aid::CA)->certificate; }

protected:
    ManualRuntime runtime;
    StoredPositionProvider position_provider;
    std::unique_ptr<CryptoProvider> crypto;
    std::unique_ptr<SecurityModule> security;
    std::unique_ptr<NaiveCredentialProvider> credentials;
    StubChainValidator chain_validator;
    DefaultCertificateValidator certificate_validator;
};

TEST_F(DefaultCertificateValidatorTest, region_validator)
{
    Certificate cert = authorization_ticket();

    certificate_validator.disable_location_checks(true);
    CertificateValidator::Verdict validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    // Location checks are disabled
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    certificate_validator.disable_location_checks(false);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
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
    certificate_validator.use_location_checker(&denyLocationChecker);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Always success
    AllowLocationChecker allowLocationChecker;
    certificate_validator.use_location_checker(&allowLocationChecker);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // Actual check - invalid circular area
    DefaultLocationChecker defaultLocationChecker = DefaultLocationChecker::without_countries();
    certificate_validator.use_location_checker(&defaultLocationChecker);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Valid circular area
    vanetza::security::v3::asn1::CircularRegion& reg = region->choice.circularRegion;
    reg.center.latitude = 490144200;
    reg.center.longitude = 84044170;
    reg.radius = 1000;
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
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
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Valid rectangular area
    asn_sequence_empty(&region->choice.rectangularRegion);
    rectReg->northWest.longitude = 83506870;
    rectReg->northWest.latitude = 490464060;
    rectReg->southEast.longitude = 84234710;
    rectReg->southEast.latitude = 489982120;
    asn_sequence_add(&region->choice.rectangularRegion, rectReg);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // IdentifiedRegion — flag OFF (default conservative behaviour): OutsideRegion
    {
        DefaultLocationChecker strictChecker = DefaultLocationChecker::without_countries();
        // permissive_identified_region_ defaults to false
        certificate_validator.use_location_checker(&strictChecker);
        vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, cert->toBeSigned.region);
        region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
        region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
        cert->toBeSigned.region = region;
        validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
        EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);
    }

    // IdentifiedRegion — flag ON (operator opt-in permissive fallback, issue #262): Valid
    {
        DefaultLocationChecker permissiveChecker = DefaultLocationChecker::without_countries();
        permissiveChecker.accept_unresolvable_identified_regions(true);
        certificate_validator.use_location_checker(&permissiveChecker);
        vanetza::asn1::free(asn_DEF_Vanetza_Security2_GeographicRegion, cert->toBeSigned.region);
        region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
        region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
        cert->toBeSigned.region = region;
        validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
        EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
        certificate_validator.use_location_checker(&defaultLocationChecker);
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
    DefaultLocationChecker checker { country_db };
    certificate_validator.use_location_checker(&checker);
    auto validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);

    // Change country to France (250), not in database, permissive=false
    id_region->choice.countryOnly = 250;
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // Same but with permissive=true (still reject with countryOnly)
    checker.accept_unresolvable_identified_regions(true);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);
}

TEST_F(DefaultCertificateValidatorTest, identified_region_eu27_with_database)
{
    auto country_data = make_germany_data();
    geodesy::CountryDatabase country_db;
    ASSERT_TRUE(country_db.load(country_data.data(), country_data.size()));

    Certificate cert = authorization_ticket();
    auto* region = vanetza::asn1::allocate<vanetza::security::v3::asn1::GeographicRegion>();
    region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
    cert->toBeSigned.region = region;

    // 65535 indicates the European Union of 27 countries (TS 103 097 clause 6)
    auto* id_region = vanetza::asn1::allocate<v3::asn1::IdentifiedRegion>();
    id_region->present = Vanetza_Security2_IdentifiedRegion_PR_countryOnly;
    id_region->choice.countryOnly = 65535;
    asn_sequence_add(&region->choice.identifiedRegion, id_region);

    DefaultLocationChecker checker { country_db };
    certificate_validator.use_location_checker(&checker);

    // Ingolstadt lies in member state Germany
    PositionFix ingolstadt;
    ingolstadt.latitude = 48.763550 * units::degree;
    ingolstadt.longitude = 11.425293 * units::degree;
    ingolstadt.confidence.semi_major = 25.0 * units::si::meter;
    ingolstadt.confidence.semi_minor = 25.0 * units::si::meter;
    position_provider.position_fix(ingolstadt);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));

    // Cairo lies in no member state
    PositionFix cairo;
    cairo.latitude = 30.0444 * units::degree;
    cairo.longitude = 31.2357 * units::degree;
    cairo.confidence.semi_major = 25.0 * units::si::meter;
    cairo.confidence.semi_minor = 25.0 * units::si::meter;
    position_provider.position_fix(cairo);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion,
        certificate_validator.valid_for_signing(cert, vanetza::aid::CA));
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
    DefaultLocationChecker checker = DefaultLocationChecker::without_countries();
    certificate_validator.use_location_checker(&checker);
    auto validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    // No database, permissive=true
    checker.accept_unresolvable_identified_regions(true);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
}

TEST_F(DefaultCertificateValidatorTest, time_checks_can_be_disabled)
{
    Certificate cert = authorization_ticket();
    certificate_validator.disable_location_checks(true);
    runtime.trigger(Clock::at("2099-01-01 00:00"));
    EXPECT_EQ(CertificateValidator::Verdict::Expired, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));

    certificate_validator.disable_time_checks(true);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));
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
    DefaultLocationChecker checker = DefaultLocationChecker::without_countries();
    checker.accept_unresolvable_identified_regions(false);
    certificate_validator.use_location_checker(&checker);
    auto validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion, validity);

    checker.accept_unresolvable_identified_regions(true);
    validity = certificate_validator.valid_for_signing(cert, vanetza::aid::CA);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, validity);
}

TEST_F(DefaultCertificateValidatorTest, chain_verdict_is_reported)
{
    Certificate cert = authorization_ticket();
    certificate_validator.disable_location_checks(true);
    chain_validator.result.verdict = CertificateValidator::Verdict::Revoked;
    EXPECT_EQ(CertificateValidator::Verdict::Revoked, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, expiry_reported_before_chain_verdict)
{
    Certificate cert = authorization_ticket();
    certificate_validator.disable_location_checks(true);
    chain_validator.result.verdict = CertificateValidator::Verdict::Revoked;
    runtime.trigger(Clock::at("2099-01-01 00:00"));
    EXPECT_EQ(CertificateValidator::Verdict::Expired, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, location_is_checked_against_inherited_region)
{
    DefaultLocationChecker checker = DefaultLocationChecker::without_countries();
    certificate_validator.use_location_checker(&checker);
    auto authority = std::make_shared<Certificate>(aa_certificate());
    restrict_region(*authority, 49.014420, 8.404417, 1000.0);
    chain_validator.result.region_certificate = authority;
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        certificate_validator.valid_for_signing(authorization_ticket(), vanetza::aid::CA));

    restrict_region(*authority, 50.0, 8.404417, 1000.0);
    EXPECT_EQ(CertificateValidator::Verdict::OutsideRegion,
        certificate_validator.valid_for_signing(authorization_ticket(), vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, own_region_takes_precedence_over_inherited_region)
{
    DefaultLocationChecker checker = DefaultLocationChecker::without_countries();
    certificate_validator.use_location_checker(&checker);
    auto authority = std::make_shared<Certificate>(aa_certificate());
    restrict_region(*authority, 50.0, 8.404417, 1000.0);
    chain_validator.result.region_certificate = authority;
    Certificate cert = authorization_ticket();
    restrict_region(cert, 49.014420, 8.404417, 1000.0);
    EXPECT_EQ(CertificateValidator::Verdict::Valid, certificate_validator.valid_for_signing(cert, vanetza::aid::CA));
}

TEST_F(DefaultCertificateValidatorTest, worldwide_certificate_is_valid_anywhere)
{
    DenyLocationChecker checker;
    certificate_validator.use_location_checker(&checker);
    EXPECT_EQ(CertificateValidator::Verdict::Valid,
        certificate_validator.valid_for_signing(authorization_ticket(), vanetza::aid::CA));
}
