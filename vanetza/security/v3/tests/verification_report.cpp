#include <gtest/gtest.h>
#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <vanetza/security/v3/verification_report.hpp>
#include <boost/optional/optional.hpp>

using namespace vanetza;
using namespace vanetza::security;
using Verdict = v3::CertificateValidator::Verdict;

// TS 102 723-8 reports revoked certificates and inconsistent chains by their own codes
TEST(VerificationReportV3, certificate_verdicts)
{
    struct Expectation
    {
        const char* name;
        Verdict verdict;
        VerificationReport report;
        boost::optional<CertificateInvalidReason> reason;
    };
    const Expectation expectations[] = {
        { "Revoked", Verdict::Revoked, VerificationReport::Revoked_Certificate, boost::none },
        { "InconsistentChain", Verdict::InconsistentChain, VerificationReport::Inconsistent_Chain,
            CertificateInvalidReason::Inconsistent_With_Signer },
        { "Misconfiguration", Verdict::Misconfiguration, VerificationReport::Configuration_Problem, boost::none },
        { "Expired", Verdict::Expired, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Off_Time_Period },
        { "Untrusted", Verdict::Untrusted, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Unknown_Signer },
        { "OutsideRegion", Verdict::OutsideRegion, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Off_Region },
        { "InsufficientPermission", Verdict::InsufficientPermission, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Insufficient_ITS_AID },
        { "InvalidSignature", Verdict::InvalidSignature, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Invalid_Signature },
        { "MissingSignature", Verdict::MissingSignature, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Missing_Signature },
        { "UnsupportedSignature", Verdict::UnsupportedSignature, VerificationReport::Invalid_Certificate,
            CertificateInvalidReason::Invalid_Signer },
        { "NonCanonicalCertificate", Verdict::NonCanonicalCertificate, VerificationReport::Incompatible_Protocol,
            boost::none },
        { "UnusableIssuerKey", Verdict::UnusableIssuerKey, VerificationReport::Configuration_Problem,
            CertificateInvalidReason::Unusable_Signer_Key },
        { "Unknown", Verdict::Unknown, VerificationReport::Invalid_Certificate, boost::none },
    };
    for (const Expectation& expectation : expectations) {
        SCOPED_TRACE(expectation.name);
        EXPECT_EQ(expectation.report, v3::certificate_report(expectation.verdict));
        const CertificateValidity validity = v3::certificate_validity(expectation.verdict);
        if (expectation.reason) {
            ASSERT_FALSE(validity);
            EXPECT_EQ(*expectation.reason, validity.reason());
        } else {
            EXPECT_TRUE(validity);
        }
    }
}

TEST(VerificationReportV3, signature_results)
{
    EXPECT_EQ(VerificationReport::Success, v3::signature_report(true));
    EXPECT_EQ(VerificationReport::False_Signature, v3::signature_report(false));
}

TEST(VerificationReportV3, signature_errors)
{
    // unusable key of the signer's ticket
    EXPECT_EQ(VerificationReport::Invalid_Certificate,
        v3::signature_report(make_error_code(v3::SignedDataError::MissingSignerKey)));
    EXPECT_EQ(VerificationReport::Invalid_Certificate,
        v3::signature_report(make_error_code(SecurityModuleError::InvalidPublicKey)));
    // malformed or unsupported message
    EXPECT_EQ(VerificationReport::Incompatible_Protocol,
        v3::signature_report(make_error_code(v3::SignedDataError::UnsupportedHashAlgorithm)));
    EXPECT_EQ(VerificationReport::Incompatible_Protocol,
        v3::signature_report(make_error_code(SecurityModuleError::UnsupportedKeyType)));
    // failure of the crypto provider itself
    EXPECT_EQ(VerificationReport::Configuration_Problem,
        v3::signature_report(make_error_code(SecurityModuleError::ModuleFailure)));
}
