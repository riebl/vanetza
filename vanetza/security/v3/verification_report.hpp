#pragma once
#include <vanetza/common/expected.hpp>
#include <vanetza/security/certificate_validity.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/verify_service.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Report of a signer certificate rejected by a certificate validator (TS 102 723-8 SN-VERIFY.confirm)
 * \param verdict verdict other than valid
 * \return report, e.g. Revoked_Certificate or Invalid_Certificate
 */
VerificationReport certificate_report(CertificateValidator::Verdict verdict);

/**
 * Reason of a signer certificate rejected by a certificate validator
 * \param verdict verdict other than valid
 * \return reason, valid for reports needing none, e.g. Revoked_Certificate
 */
CertificateValidity certificate_validity(CertificateValidator::Verdict verdict);

/**
 * Report of a message's signature verified by its signer's certificate
 * \param verified result of v3::verify_signature
 * \return report, e.g. Success or False_Signature
 */
VerificationReport signature_report(const expected<bool>& verified);

} // namespace v3
} // namespace security
} // namespace vanetza
