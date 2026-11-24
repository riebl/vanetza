#include <vanetza/security/pqc/hybrid_certificate.hpp>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(PublicVerificationKey.h)
#include VANETZA_ASN1_SECURITY_HEADER(Signature.h)
#include VANETZA_ASN1_SECURITY_HEADER(ToBeSignedCertificate.h)
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <string>
#include <utility>

namespace vanetza
{
namespace security
{
namespace pqc
{

using v3::Certificate;
using v3::CertificateView;

namespace
{

// copy of a view's certificate, none for a malformed or empty view
boost::optional<Certificate> copy_certificate(const CertificateView& view)
{
    vanetza::asn1::asn1c_error error;
    const ByteBuffer encoded = view.encode(error);
    Certificate certificate;
    if (!error && certificate.decode(encoded)) {
        return certificate;
    }
    return boost::none;
}

boost::optional<PublicKey> extract_alternative_public_key(const Certificate& certificate)
{
    const auto* key = certificate->toBeSigned.altVerificationKey;
    if (!key || key->present != Vanetza_Security2_PublicVerificationKey_PR_fnDsa512) {
        return boost::none;
    }

    PublicKey result { vanetza::asn1::to_byte_buffer(key->choice.fnDsa512) };
    return result.bytes.size() == fndsa512_public_key_size ?
        boost::optional<PublicKey> { std::move(result) } : boost::none;
}

boost::optional<Signature> extract_alternative_signature(const Certificate& certificate)
{
    const auto* signature = certificate->toBeSigned.altSignatureValue;
    if (!signature || signature->present != Vanetza_Security2_Signature_PR_fnDsa512Signature) {
        return boost::none;
    }

    Signature result { vanetza::asn1::to_byte_buffer(signature->choice.fnDsa512Signature) };
    return result.bytes.size() == fndsa512_signature_size ?
        boost::optional<Signature> { std::move(result) } : boost::none;
}

std::error_code set_primary_signature(
    Certificate& certificate, const ::vanetza::security::Signature& signature)
{
    // reject before modifying the certificate, key_length is zero for unsupported types
    const std::size_t length = key_length(signature.type);
    if (length == 0 || signature.r.size() != length || signature.s.size() != length) {
        return make_error_code(HybridCertificateError::MalformedMaterial);
    }

    if (certificate->signature) {
        vanetza::asn1::free(asn_DEF_Vanetza_Security2_Signature, certificate->signature);
    }
    certificate->signature = vanetza::asn1::allocate<v3::asn1::Signature>();

    v3::asn1::EccP256CurvePoint* r256 = nullptr;
    v3::asn1::EccP384CurvePoint* r384 = nullptr;
    OCTET_STRING_t* s = nullptr;
    switch (signature.type) {
        case KeyType::NistP256:
            certificate->signature->present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
            r256 = &certificate->signature->choice.ecdsaNistP256Signature.rSig;
            s = &certificate->signature->choice.ecdsaNistP256Signature.sSig;
            break;
        case KeyType::BrainpoolP256r1:
            certificate->signature->present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature;
            r256 = &certificate->signature->choice.ecdsaBrainpoolP256r1Signature.rSig;
            s = &certificate->signature->choice.ecdsaBrainpoolP256r1Signature.sSig;
            break;
        case KeyType::BrainpoolP384r1:
            certificate->signature->present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature;
            r384 = &certificate->signature->choice.ecdsaBrainpoolP384r1Signature.rSig;
            s = &certificate->signature->choice.ecdsaBrainpoolP384r1Signature.sSig;
            break;
        default:
            return make_error_code(HybridCertificateError::MalformedMaterial);
    }

    if (r256) {
        r256->present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
        vanetza::asn1::assign(r256->choice.x_only, signature.r);
    } else {
        r384->present = Vanetza_Security2_EccP384CurvePoint_PR_x_only;
        vanetza::asn1::assign(r384->choice.x_only, signature.r);
    }
    vanetza::asn1::assign(*s, signature.s);
    return {};
}

// certificate whose key signs subject, nullptr if a non-self-signed subject lacks its issuer
const CertificateView* signing_certificate(const CertificateView& subject, const CertificateView* issuer)
{
    return subject.issuer_is_self() ? &subject : issuer;
}

// true if issuer is the certificate named by subject's issuer identifier
bool is_issuer_of(CryptoProvider& crypto, const CertificateView& issuer, const CertificateView& subject)
{
    const boost::optional<HashedId8> expected_digest = subject.issuer_digest();
    const boost::optional<HashedId8> actual_digest = issuer.calculate_digest(crypto);
    return expected_digest && actual_digest && *expected_digest == *actual_digest;
}

// canonical toBeSigned of subject, the alternative layer excludes altSignatureValue
boost::optional<ByteBuffer> canonical_tbs(const CertificateView& subject, SignatureLayer layer)
{
    // canonicalization leaves altSignatureValue untouched, thus it can be cleared afterwards
    boost::optional<Certificate> canonical = subject.canonicalize();
    if (!canonical) {
        return boost::none;
    }
    if (layer == SignatureLayer::Alternative) {
        clear_alternative_signature(*canonical);
    }

    vanetza::asn1::asn1c_error error;
    ByteBuffer tbs = vanetza::asn1::encode_oer(
        asn_DEF_Vanetza_Security2_ToBeSignedCertificate, &canonical->content()->toBeSigned, error);
    if (error) {
        return boost::none;
    }
    return tbs;
}

} // namespace

boost::optional<PublicKey> get_alternative_public_key(const CertificateView& view)
{
    auto certificate = copy_certificate(view);
    return certificate ? extract_alternative_public_key(*certificate) : boost::none;
}

boost::optional<Signature> get_alternative_signature(const CertificateView& view)
{
    auto certificate = copy_certificate(view);
    return certificate ? extract_alternative_signature(*certificate) : boost::none;
}

MaterialState alternative_material_state(const CertificateView& view)
{
    auto certificate = copy_certificate(view);
    if (!certificate) {
        return MaterialState::Inconsistent;
    }

    const bool key_present = certificate->content()->toBeSigned.altVerificationKey;
    const bool signature_present = certificate->content()->toBeSigned.altSignatureValue;
    const bool has_key = static_cast<bool>(extract_alternative_public_key(*certificate));
    const bool has_signature = static_cast<bool>(extract_alternative_signature(*certificate));
    if (!key_present && !signature_present) {
        return MaterialState::None;
    }
    if (key_present != has_key || signature_present != has_signature) {
        return MaterialState::Inconsistent;
    }
    if (view.is_at_certificate()) {
        return !has_key && has_signature ? MaterialState::EndEntity : MaterialState::Inconsistent;
    }
    if (view.issuer_is_self() || view.is_ca_certificate()) {
        return has_key && has_signature ? MaterialState::Authority : MaterialState::Inconsistent;
    }
    return MaterialState::Inconsistent;
}

std::error_code set_alternative_public_key(Certificate& certificate, const PublicKey& key)
{
    if (key.bytes.size() != fndsa512_public_key_size) {
        return make_error_code(HybridCertificateError::MalformedMaterial);
    }
    clear_alternative_public_key(certificate);
    certificate->toBeSigned.altVerificationKey =
        vanetza::asn1::allocate<v3::asn1::PublicVerificationKey>();
    certificate->toBeSigned.altVerificationKey->present =
        Vanetza_Security2_PublicVerificationKey_PR_fnDsa512;
    vanetza::asn1::assign(certificate->toBeSigned.altVerificationKey->choice.fnDsa512, key.bytes);
    return {};
}

std::error_code set_alternative_signature(Certificate& certificate, const Signature& signature)
{
    if (signature.bytes.size() != fndsa512_signature_size) {
        return make_error_code(HybridCertificateError::MalformedMaterial);
    }
    clear_alternative_signature(certificate);
    certificate->toBeSigned.altSignatureValue =
        vanetza::asn1::allocate<v3::asn1::Signature>();
    certificate->toBeSigned.altSignatureValue->present =
        Vanetza_Security2_Signature_PR_fnDsa512Signature;
    vanetza::asn1::assign(certificate->toBeSigned.altSignatureValue->choice.fnDsa512Signature, signature.bytes);
    return {};
}

void clear_alternative_public_key(Certificate& certificate)
{
    if (certificate->toBeSigned.altVerificationKey) {
        vanetza::asn1::free(
            asn_DEF_Vanetza_Security2_PublicVerificationKey,
            certificate->toBeSigned.altVerificationKey);
        certificate->toBeSigned.altVerificationKey = nullptr;
    }
}

void clear_alternative_signature(Certificate& certificate)
{
    if (certificate->toBeSigned.altSignatureValue) {
        vanetza::asn1::free(
            asn_DEF_Vanetza_Security2_Signature,
            certificate->toBeSigned.altSignatureValue);
        certificate->toBeSigned.altSignatureValue = nullptr;
    }
}

boost::optional<SomeHash> calculate_certificate_hash(
    CryptoProvider& crypto, HashAlgorithm algorithm,
    const CertificateView& subject,
    const CertificateView* issuer, SignatureLayer layer)
{
    const CertificateView* signer = nullptr;
    if (!subject.issuer_is_self()) {
        if (!issuer || !is_issuer_of(crypto, *issuer, subject)) {
            return boost::none;
        }
        signer = issuer;
    }

    const boost::optional<ByteBuffer> tbs = canonical_tbs(subject, layer);
    if (!tbs) {
        return boost::none;
    }
    return v3::calculate_message_hash(crypto, algorithm, *tbs, signer);
}

std::error_code sign_primary_certificate(
    Certificate& subject, const CertificateView* issuer, CryptoProvider& crypto, SecurityModule& module,
    const KeyReference& issuer_key)
{
    const CertificateView* signer = signing_certificate(subject, issuer);
    if (!signer) {
        return make_error_code(HybridCertificateError::MissingIssuer);
    }
    const boost::optional<::vanetza::security::PublicKey> public_key = signer->get_public_key();
    if (!public_key) {
        return make_error_code(HybridCertificateError::MissingIssuerKey);
    }
    const expected<::vanetza::security::PublicKey> issuer_public_key = module.public_key(issuer_key);
    if (!issuer_public_key) {
        return issuer_public_key.error();
    } else if (public_key->type != issuer_public_key->type) {
        return make_error_code(HybridCertificateError::KeyMismatch);
    }

    const HashAlgorithm algorithm = v3::specified_hash_algorithm(public_key->type);
    const boost::optional<SomeHash> digest = calculate_certificate_hash(
        crypto, algorithm, subject, issuer, SignatureLayer::Primary);
    if (!digest) {
        return make_error_code(HybridCertificateError::UncomputableHash);
    }
    const expected<::vanetza::security::Signature> signature = module.sign(octets(*digest), issuer_key);
    if (!signature) {
        return signature.error();
    }
    // the signing key has to be the issuer certificate's key
    const expected<bool> verified = verify_hash(crypto, *digest, *signature, *public_key);
    if (!verified.has_value()) {
        return verified.error();
    } else if (!*verified) {
        return make_error_code(HybridCertificateError::KeyMismatch);
    }
    return set_primary_signature(subject, *signature);
}

bool verify_primary_certificate(
    const CertificateView& subject, const CertificateView* issuer, CryptoProvider& crypto)
{
    // the primary layer is an IEEE 1609.2 certificate signature by the issuer named by the subject
    const CertificateView* signer = subject.issuer_is_self() ? nullptr : issuer;
    if (!subject.issuer_is_self() && (!issuer || !is_issuer_of(crypto, *issuer, subject))) {
        return false;
    }
    return v3::verify_certificate_signature(crypto, subject, signer).value_or(false);
}

std::error_code sign_alternative_certificate(
    Certificate& subject, const CertificateView* issuer, CryptoProvider& crypto, Backend& backend,
    const KeyReference& issuer_key)
{
    const CertificateView* signer = signing_certificate(subject, issuer);
    if (!signer) {
        return make_error_code(HybridCertificateError::MissingIssuer);
    }
    const boost::optional<PublicKey> public_key = get_alternative_public_key(*signer);
    if (!public_key) {
        return make_error_code(HybridCertificateError::MissingIssuerKey);
    }

    const boost::optional<SomeHash> digest = calculate_certificate_hash(
        crypto, HashAlgorithm::SHA256, subject, issuer, SignatureLayer::Alternative);
    if (!digest) {
        return make_error_code(HybridCertificateError::UncomputableHash);
    }
    const expected<Signature> signature = backend.sign(issuer_key, octets(*digest));
    if (!signature) {
        return signature.error();
    }
    // the signing key has to be the issuer certificate's alternative key
    const expected<bool> verified = backend.verify(*public_key, octets(*digest), *signature);
    if (!verified.has_value()) {
        return verified.error();
    } else if (!*verified) {
        return make_error_code(HybridCertificateError::KeyMismatch);
    }
    return set_alternative_signature(subject, *signature);
}

bool verify_alternative_certificate(
    const CertificateView& subject, const CertificateView* issuer, CryptoProvider& crypto, Backend& backend)
{
    const CertificateView* signer = signing_certificate(subject, issuer);
    if (!signer) {
        return false;
    }
    const auto public_key = get_alternative_public_key(*signer);
    const auto signature = get_alternative_signature(subject);
    if (!public_key || !signature) {
        return false;
    }

    const boost::optional<SomeHash> digest = calculate_certificate_hash(
        crypto, HashAlgorithm::SHA256, subject, issuer, SignatureLayer::Alternative);
    if (!digest) {
        return false;
    }
    return backend.verify(*public_key, octets(*digest), *signature).value_or(false);
}

namespace
{

class HybridCertificateCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.hybrid_certificate";
    }

    std::string message(int value) const override
    {
        switch (static_cast<HybridCertificateError>(value)) {
            case HybridCertificateError::MissingIssuer:
                return "issuer certificate is required for a non-self-signed certificate";
            case HybridCertificateError::MissingIssuerKey:
                return "issuer certificate lacks the key to verify the signature";
            case HybridCertificateError::KeyMismatch:
                return "signing key does not match the issuer certificate";
            case HybridCertificateError::UncomputableHash:
                return "certificate hash is not computable";
            case HybridCertificateError::MalformedMaterial:
                return "key or signature of invalid size or unsupported type";
            default:
                return "unknown hybrid certificate error";
        }
    }
};

} // namespace

const std::error_category& hybrid_certificate_category() noexcept
{
    static const HybridCertificateCategory category {};
    return category;
}

std::error_code make_error_code(HybridCertificateError error) noexcept
{
    return std::error_code(static_cast<int>(error), hybrid_certificate_category());
}

} // namespace pqc
} // namespace security
} // namespace vanetza
