#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/pqc/fndsa512.hpp>
#include <vanetza/security/sha.hpp>
#include <boost/optional/optional.hpp>
#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace security
{

class CryptoProvider;
class SecurityModule;

namespace v3
{
class Certificate;
class CertificateView;
} // namespace v3

namespace pqc
{

/** The two nested certificate signatures used by the experimental profile. */
enum class SignatureLayer
{
    Alternative,
    Primary,
};

/** Shape of the optional alternative material carried by a certificate. */
enum class MaterialState
{
    None,
    Authority,
    EndEntity,
    Inconsistent,
};

/**
 * Reasons why a hybrid certificate cannot be signed
 */
enum class HybridCertificateError
{
    MissingIssuer = 1, // issuer certificate is required but missing
    MissingIssuerKey, // issuer certificate lacks the verification key
    KeyMismatch, // signing key does not match the issuer certificate
    UncomputableHash, // certificate hash is not computable
    MalformedMaterial, // key or signature of invalid size or type
};

const std::error_category& hybrid_certificate_category() noexcept;
std::error_code make_error_code(HybridCertificateError) noexcept;

boost::optional<PublicKey> get_alternative_public_key(const v3::CertificateView&);
boost::optional<Signature> get_alternative_signature(const v3::CertificateView&);
MaterialState alternative_material_state(const v3::CertificateView&);

std::error_code set_alternative_public_key(v3::Certificate&, const PublicKey&);
std::error_code set_alternative_signature(v3::Certificate&, const Signature&);
void clear_alternative_public_key(v3::Certificate&);
void clear_alternative_signature(v3::Certificate&);

/**
 * Calculate the certificate signature hash.
 *
 * The construction follows the IEEE 1609.2 certificate signature input:
 * H(H(COER(toBeSigned)) || H(COER(canonical issuer certificate))). For a
 * self-signed certificate the issuer input is empty. The alternative layer
 * omits altSignatureValue from toBeSigned; the primary layer includes it.
 * \return hash, none for an unsupported algorithm, a missing or non-matching issuer
 *         or certificates without canonical encoding
 */
boost::optional<SomeHash> calculate_certificate_hash(
    CryptoProvider&, HashAlgorithm, const v3::CertificateView& subject,
    const v3::CertificateView* issuer, SignatureLayer);

/** Sign or verify the outer, classical certificate signature. */
std::error_code sign_primary_certificate(
    v3::Certificate&, const v3::CertificateView* issuer, CryptoProvider&, SecurityModule&,
    const KeyReference& issuer_key);
bool verify_primary_certificate(
    const v3::CertificateView&, const v3::CertificateView* issuer, CryptoProvider&);

/** Sign or verify the inner FN-DSA-512 certificate signature. */
std::error_code sign_alternative_certificate(
    v3::Certificate&, const v3::CertificateView* issuer, CryptoProvider&, Backend&, const KeyReference& issuer_key);
bool verify_alternative_certificate(
    const v3::CertificateView&, const v3::CertificateView* issuer, CryptoProvider&, Backend&);

} // namespace pqc
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::pqc::HybridCertificateError> : true_type {};

} // namespace std
