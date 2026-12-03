#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <vanetza/security/v3/verification_report.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

VerificationReport certificate_report(CertificateValidator::Verdict verdict)
{
    using Verdict = CertificateValidator::Verdict;
    switch (verdict) {
        case Verdict::Revoked:
            return VerificationReport::Revoked_Certificate;
        case Verdict::InconsistentChain:
            return VerificationReport::Inconsistent_Chain;
        case Verdict::Misconfiguration:
        case Verdict::UnusableIssuerKey:
            return VerificationReport::Configuration_Problem;
        case Verdict::NonCanonicalCertificate:
            return VerificationReport::Incompatible_Protocol;
        default:
            return VerificationReport::Invalid_Certificate;
    }
}

CertificateValidity certificate_validity(CertificateValidator::Verdict verdict)
{
    using Verdict = CertificateValidator::Verdict;
    switch (verdict) {
        case Verdict::InconsistentChain:
            return CertificateInvalidReason::Inconsistent_With_Signer;
        case Verdict::Expired:
            return CertificateInvalidReason::Off_Time_Period;
        case Verdict::Untrusted:
            return CertificateInvalidReason::Unknown_Signer;
        case Verdict::OutsideRegion:
            return CertificateInvalidReason::Off_Region;
        case Verdict::InsufficientPermission:
            return CertificateInvalidReason::Insufficient_ITS_AID;
        case Verdict::InvalidSignature:
            return CertificateInvalidReason::Invalid_Signature;
        case Verdict::MissingSignature:
            return CertificateInvalidReason::Missing_Signature;
        case Verdict::UnsupportedSignature:
            return CertificateInvalidReason::Invalid_Signer;
        case Verdict::UnusableIssuerKey:
            return CertificateInvalidReason::Unusable_Signer_Key;
        default:
            return CertificateValidity::valid();
    }
}

VerificationReport signature_report(const expected<bool>& verified)
{
    if (verified.has_value()) {
        return *verified ? VerificationReport::Success : VerificationReport::False_Signature;
    }

    const std::error_code& error = verified.error();
    if (error == SignedDataError::MissingSignerKey || error == SecurityModuleError::InvalidPublicKey) {
        // signer's ticket carries an unusable key
        return VerificationReport::Invalid_Certificate;
    } else if (error.category() == signed_data_category() || error == SecurityModuleError::UnsupportedKeyType) {
        // malformed or unsupported message, e.g. an unknown hash algorithm or a signer without canonical form
        return VerificationReport::Incompatible_Protocol;
    } else {
        return VerificationReport::Configuration_Problem;
    }
}

} // namespace v3
} // namespace security
} // namespace vanetza
