#include <gtest/gtest.h>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/certificate_cache.hpp>
#include <vanetza/security/crypto_provider.hpp>

using namespace vanetza;
using namespace vanetza::security;

// implicit certificate (IEEE 1609.2 clause 6.4.5) with a dummy reconstruction value
inline v3::Certificate fake_implicit_certificate()
{
  v3::Certificate cert;
    cert->version = 3;
    cert->type = Vanetza_Security2_CertificateType_implicit;
    cert->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest;
    std::array<char, 8> issuer_digest = { 1, 2, 3, 4, 5, 6, 7, 8 };
    OCTET_STRING_fromBuf(&cert->issuer.choice.sha256AndDigest, issuer_digest.data(), issuer_digest.size());
    cert->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_none;
    std::array<char, 3> craca_id = { 0, 0, 0 };
    OCTET_STRING_fromBuf(&cert->toBeSigned.cracaId, craca_id.data(), craca_id.size());
    cert->toBeSigned.crlSeries = 0;
    cert->toBeSigned.validityPeriod.start = 0;
    cert->toBeSigned.validityPeriod.duration.present = Vanetza_Security2_Duration_PR_minutes;
    cert->toBeSigned.validityPeriod.duration.choice.minutes = 10080;
    cert->toBeSigned.verifyKeyIndicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_reconstructionValue;
    cert->toBeSigned.verifyKeyIndicator.choice.reconstructionValue.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
    std::array<char, 32> dummy_point {};
    OCTET_STRING_fromBuf(
        &cert->toBeSigned.verifyKeyIndicator.choice.reconstructionValue.choice.compressed_y_0,
        dummy_point.data(), dummy_point.size()
    );
    cert.add_app_permission(aid::CA, ByteBuffer({ 1, 0, 0 }));
    return cert;
}

TEST(CertificateV3, cache)
{
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        GTEST_SKIP() << "no crypto provider built in";
    }
    v3::CertificateCache cache { *crypto };
    cache.store(v3::fake_certificate());
}

TEST(CertificateV3, implicit_certificate_digest)
{
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        GTEST_SKIP() << "no crypto provider built in";
    }
    v3::Certificate cert = fake_implicit_certificate();
    ASSERT_TRUE(v3::is_canonical(*cert));

    // curve of a reconstructed key is unknown without the issuer certificate
    EXPECT_EQ(KeyType::Unspecified, cert.get_verification_key_type());
    // ECQV public key reconstruction is not supported
    EXPECT_FALSE(v3::get_public_key(*cert));

    // IEEE 1609.2 clause 5.3.2: SHA-256 over the canonical encoding
    const ByteBuffer encoded = cert.encode();
    const HashedId8 expected = create_hashed_id8(crypto->calculate_sha256_hash(encoded.data(), encoded.size()));
    auto digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_EQ(expected, *digest);
}

TEST(CertificateV3, public_keys)
{
    const v3::CertificateView empty { nullptr };
    EXPECT_FALSE(empty.get_public_key());
    EXPECT_FALSE(empty.get_public_encryption_key());

    v3::Certificate cert = fake_implicit_certificate();
    EXPECT_FALSE(cert.get_public_key());
    EXPECT_FALSE(cert.get_public_encryption_key());

    auto& indicator = cert->toBeSigned.verifyKeyIndicator;
    ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_VerificationKeyIndicator, &indicator);
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    indicator.choice.verificationKey.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1;
    auto& point = indicator.choice.verificationKey.choice.ecdsaBrainpoolP256r1;
    point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
    const std::array<char, 32> x { 0x42 };
    OCTET_STRING_fromBuf(&point.choice.compressed_y_0, x.data(), x.size());
    const boost::optional<PublicKey> verification_key = cert.get_public_key();
    ASSERT_TRUE(verification_key);
    EXPECT_EQ(KeyType::BrainpoolP256r1, verification_key->type);
    EXPECT_EQ(KeyCompression::Y0, verification_key->compression);
    EXPECT_EQ(ByteBuffer(x.begin(), x.end()), verification_key->x);

    cert->toBeSigned.encryptionKey = vanetza::asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
    cert->toBeSigned.encryptionKey->supportedSymmAlg = Vanetza_Security2_SymmAlgorithm_aes128Ccm;
    auto& enc_key = cert->toBeSigned.encryptionKey->publicKey;
    enc_key.present = Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256;
    enc_key.choice.eciesNistP256.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1;
    OCTET_STRING_fromBuf(&enc_key.choice.eciesNistP256.choice.compressed_y_1, x.data(), x.size());
    const boost::optional<PublicKey> encryption_key = cert.get_public_encryption_key();
    ASSERT_TRUE(encryption_key);
    EXPECT_EQ(KeyType::NistP256, encryption_key->type);
    EXPECT_EQ(KeyCompression::Y1, encryption_key->compression);
    EXPECT_EQ(ByteBuffer(x.begin(), x.end()), encryption_key->x);
}

TEST(CertificateV3, uncompressed_encryption_key_is_canonicalized)
{
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        GTEST_SKIP() << "no crypto provider built in";
    }
    v3::Certificate cert = fake_implicit_certificate();
    cert->toBeSigned.encryptionKey = vanetza::asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
    cert->toBeSigned.encryptionKey->supportedSymmAlg = Vanetza_Security2_SymmAlgorithm_aes128Ccm;
    auto& key = cert->toBeSigned.encryptionKey->publicKey;
    key.present = Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256;
    key.choice.eciesNistP256.present = Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256;
    std::array<char, 32> x {};
    std::array<char, 32> y {};
    y.back() = 1;
    OCTET_STRING_fromBuf(&key.choice.eciesNistP256.choice.uncompressedP256.x, x.data(), x.size());
    OCTET_STRING_fromBuf(&key.choice.eciesNistP256.choice.uncompressedP256.y, y.data(), y.size());

    // IEEE 1609.2 clause 6.4.8: encryption key is compressed in canonical form
    EXPECT_FALSE(v3::is_canonical(*cert));
    const boost::optional<v3::Certificate> canonical = cert.canonicalize();
    ASSERT_TRUE(canonical);
    EXPECT_TRUE(v3::is_canonical(*canonical->content()));
    EXPECT_EQ(Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1,
        (*canonical)->toBeSigned.encryptionKey->publicKey.choice.eciesNistP256.present);

    const ByteBuffer encoded = canonical->encode();
    const HashedId8 expected = create_hashed_id8(crypto->calculate_sha256_hash(encoded.data(), encoded.size()));
    auto digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_EQ(expected, *digest);
}

// explicit certificate with an uncompressed NIST P-384 verification key
inline v3::Certificate fake_nist_p384_certificate()
{
    v3::Certificate cert = fake_implicit_certificate();
    cert->type = Vanetza_Security2_CertificateType_explicit;
    auto& indicator = cert->toBeSigned.verifyKeyIndicator;
    ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_VerificationKeyIndicator, &indicator);
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    indicator.choice.verificationKey.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP384;
    auto& point = indicator.choice.verificationKey.choice.ecdsaNistP384;
    point.present = Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384;
    std::array<char, 48> x {};
    std::array<char, 48> y {};
    y.back() = 1;
    OCTET_STRING_fromBuf(&point.choice.uncompressedP384.x, x.data(), x.size());
    OCTET_STRING_fromBuf(&point.choice.uncompressedP384.y, y.data(), y.size());
    return cert;
}

TEST(CertificateV3, uncompressed_nist_p384_key_is_canonicalized)
{
    std::unique_ptr<CryptoProvider> crypto = create_crypto_provider();
    if (!crypto) {
        GTEST_SKIP() << "no crypto provider built in";
    }
    v3::Certificate cert = fake_nist_p384_certificate();

    // IEEE 1609.2 clause 6.4.8: verification key is compressed in canonical form
    EXPECT_FALSE(v3::is_canonical(*cert));
    const boost::optional<v3::Certificate> canonical = cert.canonicalize();
    ASSERT_TRUE(canonical);
    EXPECT_TRUE(v3::is_canonical(*canonical->content()));
    EXPECT_EQ(Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1,
        (*canonical)->toBeSigned.verifyKeyIndicator.choice.verificationKey.choice.ecdsaNistP384.present);

    // IEEE 1609.2 clause 6.4.3: SHA-384 for P-384 verification keys
    const ByteBuffer encoded = canonical->encode();
    const HashedId8 expected = create_hashed_id8(crypto->calculate_sha384_hash(encoded.data(), encoded.size()));
    auto digest = cert.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_EQ(expected, *digest);
}

TEST(CertificateV3, nist_p384_signature_is_canonicalized)
{
    v3::Certificate cert = fake_implicit_certificate();
    cert->signature = vanetza::asn1::allocate<Vanetza_Security2_Signature_t>();
    cert->signature->present = Vanetza_Security2_Signature_PR_ecdsaNistP384Signature;
    auto& sig = cert->signature->choice.ecdsaNistP384Signature;
    sig.rSig.present = Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384;
    std::array<char, 48> octets {};
    OCTET_STRING_fromBuf(&sig.rSig.choice.uncompressedP384.x, octets.data(), octets.size());
    OCTET_STRING_fromBuf(&sig.rSig.choice.uncompressedP384.y, octets.data(), octets.size());
    OCTET_STRING_fromBuf(&sig.sSig, octets.data(), octets.size());

    // IEEE 1609.2 clause 6.4.8: rSig is x-only in canonical form
    EXPECT_FALSE(v3::is_canonical(*cert));
    const boost::optional<v3::Certificate> canonical = cert.canonicalize();
    ASSERT_TRUE(canonical);
    EXPECT_TRUE(v3::is_canonical(*canonical->content()));
    EXPECT_EQ(Vanetza_Security2_EccP384CurvePoint_PR_x_only,
        (*canonical)->signature->choice.ecdsaNistP384Signature.rSig.present);
}

TEST(CertificateV3, sm2_key_is_not_canonical)
{
    v3::Certificate cert = fake_implicit_certificate();
    auto& indicator = cert->toBeSigned.verifyKeyIndicator;
    ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_VerificationKeyIndicator, &indicator);
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    indicator.choice.verificationKey.present = Vanetza_Security2_PublicVerificationKey_PR_ecsigSm2;
    auto& point = indicator.choice.verificationKey.choice.ecsigSm2;
    point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
    std::array<char, 32> x {};
    OCTET_STRING_fromBuf(&point.choice.compressed_y_0, x.data(), x.size());

    // TS 103 097 does not permit SM2, thus no canonical form and no digest
    EXPECT_FALSE(v3::is_canonical(*cert));
    EXPECT_FALSE(cert.canonicalize());
    EXPECT_FALSE(cert.calculate_digest());
}

// build a certificate whose validity period starts at `start` and lasts for the given duration
inline v3::Certificate make_validity_duration(v3::Time32 start, Vanetza_Security2_Duration_PR unit, long value)
{
    v3::Certificate cert = fake_implicit_certificate();
    auto& period = cert->toBeSigned.validityPeriod;
    period.start = start;
    period.duration.present = unit;
    switch (unit)
    {
    case Vanetza_Security2_Duration_PR_microseconds:
        period.duration.choice.microseconds = value;
        break;
    case Vanetza_Security2_Duration_PR_milliseconds:
        period.duration.choice.milliseconds = value;
        break;
    case Vanetza_Security2_Duration_PR_seconds:
        period.duration.choice.seconds = value;
        break;
    case Vanetza_Security2_Duration_PR_minutes:
        period.duration.choice.minutes = value;
        break;
    case Vanetza_Security2_Duration_PR_hours:
        period.duration.choice.hours = value;
        break;
    case Vanetza_Security2_Duration_PR_sixtyHours:
        period.duration.choice.sixtyHours = value;
        break;
    case Vanetza_Security2_Duration_PR_years:
        period.duration.choice.years = value;
        break;
    default:
        break;
    }
    return cert;
}

TEST(CertificateV3, validity_duration_units)
{
    const v3::Time32 start = 1000;
    auto end = [start](Vanetza_Security2_Duration_PR unit, long value) {
        return make_validity_duration(start, unit, value).get_start_and_end_validity().end_validity;
    };

    EXPECT_EQ(start, end(Vanetza_Security2_Duration_PR_NOTHING, 0));
    EXPECT_EQ(start + 500, end(Vanetza_Security2_Duration_PR_seconds, 500));
    EXPECT_EQ(start + 10 * 60, end(Vanetza_Security2_Duration_PR_minutes, 10));
    EXPECT_EQ(start + 2 * 60 * 60, end(Vanetza_Security2_Duration_PR_hours, 2));
    EXPECT_EQ(start + 60 * 60 * 60, end(Vanetza_Security2_Duration_PR_sixtyHours, 1));
    // IEEE 1609.2 clause 6.4.16: a year is 31556952 seconds
    EXPECT_EQ(start + 31556952, end(Vanetza_Security2_Duration_PR_years, 1));

    // sub-second units truncate towards zero
    EXPECT_EQ(start + 5, end(Vanetza_Security2_Duration_PR_milliseconds, 5000));
    EXPECT_EQ(start + 2, end(Vanetza_Security2_Duration_PR_microseconds, 2000000));

    // huge durations overflow Time32 but are not undefined behaviour
    EXPECT_EQ(start + 1560992576, end(Vanetza_Security2_Duration_PR_years, 8760));
}

TEST(CertificateV3, validity_period)
{
    const v3::Time32 start = 1000;
    v3::Certificate cert = make_validity_duration(start, Vanetza_Security2_Duration_PR_years, 2);
    const Clock::time_point since { std::chrono::seconds(start) };
    const Clock::time_point until = since + 2 * std::chrono::seconds(31556952);
    EXPECT_EQ(since, cert.valid_since());
    EXPECT_EQ(until, cert.valid_until());

    // validity period is half-open: [since, until)
    EXPECT_FALSE(cert.valid_at_timepoint(since - std::chrono::seconds(1)));
    EXPECT_TRUE(cert.valid_at_timepoint(since));
    EXPECT_TRUE(cert.valid_at_timepoint(until - std::chrono::seconds(1)));
    EXPECT_FALSE(cert.valid_at_timepoint(until));

    // end of validity agrees with Time32 representation
    EXPECT_EQ(until, Clock::time_point { std::chrono::seconds(cert.get_start_and_end_validity().end_validity) });
}

TEST(CertificateV3, name)
{
    v3::Certificate cert = fake_implicit_certificate();
    EXPECT_EQ("", cert.name());

    ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_CertificateId, &cert->toBeSigned.id);
    cert->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_name;
    ASSERT_EQ(0, OCTET_STRING_fromString(&cert->toBeSigned.id.choice.name, "Vanetza CA"));
    EXPECT_EQ("Vanetza CA", cert.name());
}

namespace
{

// certificate issued by another certificate (issuer digest) or self-issued, with application permissions
v3::Certificate make_role_certificate(bool self_issued, std::initializer_list<ItsAid> app_permissions)
{
    v3::Certificate cert = fake_implicit_certificate();
    if (self_issued) {
        ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_IssuerIdentifier, &cert->issuer);
        cert->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
        cert->issuer.choice.self = Vanetza_Security2_HashAlgorithm_sha256;
    }
    ASN_STRUCT_FREE(asn_DEF_Vanetza_Security2_SequenceOfPsidSsp, cert->toBeSigned.appPermissions);
    cert->toBeSigned.appPermissions = nullptr;
    for (ItsAid aid : app_permissions) {
        cert.add_app_permission(aid, ByteBuffer({ 1 }));
    }
    return cert;
}

// grant issuing of all applications or of the given applications only
void add_issue_permissions(v3::Certificate& cert, std::initializer_list<ItsAid> aids)
{
    auto* group = vanetza::asn1::allocate<Vanetza_Security2_PsidGroupPermissions_t>();
    if (aids.size() == 0) {
        group->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_all;
    } else {
        group->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_explicit;
        for (ItsAid aid : aids) {
            auto* range = vanetza::asn1::allocate<Vanetza_Security2_PsidSspRange_t>();
            range->psid = aid;
            ASN_SEQUENCE_ADD(&group->subjectPermissions.choice.Explicit, range);
        }
    }
    cert.add_cert_issue_permission(group);
}

} // namespace

TEST(CertificateV3, role)
{
    using v3::CertificateRole;

    v3::Certificate root = make_role_certificate(true, { aid::CTL, aid::CRL });
    add_issue_permissions(root, {});
    EXPECT_EQ(CertificateRole::RootCa, root.role());

    v3::Certificate tlm = make_role_certificate(true, { aid::CTL });
    EXPECT_EQ(CertificateRole::TrustListManager, tlm.role());

    v3::Certificate self_issued = make_role_certificate(true, { aid::CA });
    EXPECT_EQ(CertificateRole::Unknown, self_issued.role());

    v3::Certificate ea = make_role_certificate(false, { aid::SCR });
    add_issue_permissions(ea, { aid::SCR });
    EXPECT_EQ(CertificateRole::EnrolmentAuthority, ea.role());

    v3::Certificate aa = make_role_certificate(false, { aid::CRL });
    add_issue_permissions(aa, { aid::CA, aid::DEN });
    EXPECT_EQ(CertificateRole::AuthorizationAuthority, aa.role());

    v3::Certificate at = make_role_certificate(false, { aid::CA });
    EXPECT_EQ(CertificateRole::AuthorizationTicket, at.role());

    v3::Certificate ec = make_role_certificate(false, { aid::SCR });
    ASN_STRUCT_RESET(asn_DEF_Vanetza_Security2_CertificateId, &ec->toBeSigned.id);
    ec->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_name;
    ASSERT_EQ(0, OCTET_STRING_fromString(&ec->toBeSigned.id.choice.name, "station"));
    EXPECT_EQ(CertificateRole::EnrolmentCredential, ec.role());
}
