#pragma once
#include <vanetza/common/expected.hpp>
#include <vanetza/security/signature.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <boost/optional/optional.hpp>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{

// forward declaration
class CryptoProvider;

namespace v3
{

// forward declaration
class CertificateView;

/**
 * Convert an ASN.1 signature of an ECDSA curve supported by IEEE 1609.2
 * \param signature ASN.1 signature
 * \return signature, none for other signature types
 */
boost::optional<Signature> from_asn1(const asn1::Signature& signature);

/**
 * Assign an ECDSA signature of a curve supported by IEEE 1609.2, components are left-padded to the curve's length
 * \param asn ASN.1 signature, left untouched on failure
 * \param signature ECDSA signature
 * \return false for other key types or components exceeding the curve's length
 */
bool assign(asn1::Signature& asn, const Signature& signature);

/**
 * Reasons why a certificate's signature cannot be verified
 */
enum class CertificateSignatureError
{
    MissingSignature = 1, // certificate carries no signature
    UnsupportedSignature, // signature is no ECDSA signature of a supported curve
    MissingIssuerKey, // issuer certificate carries no usable verification key
    NonCanonicalCertificate, // certificate or its issuer has no canonical encoding
};

const std::error_category& certificate_signature_category() noexcept;
std::error_code make_error_code(CertificateSignatureError) noexcept;

/**
 * Verify a certificate's signature by its issuer's key (IEEE 1609.2 clause 5.3.1)
 *
 * Neither the issuer identifier nor the certificate chain or validity are checked.
 * \param crypto crypto provider verifying the signature
 * \param certificate signed certificate
 * \param issuer issuer certificate, nullptr for a self-signed certificate
 * \return true for a valid, false for an invalid signature,
 *         or error, e.g. CertificateSignatureError or of the crypto provider
 */
expected<bool> verify_certificate_signature(
    CryptoProvider& crypto, const CertificateView& certificate, const CertificateView* issuer);

} // namespace v3
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::v3::CertificateSignatureError> : true_type {};

} // namespace std
