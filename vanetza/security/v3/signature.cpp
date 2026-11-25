#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Signature.h)
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <string>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

ByteBuffer get_x_coordinate(const asn1::EccP256CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0:
            return vanetza::asn1::to_byte_buffer(point.choice.compressed_y_0);
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1:
            return vanetza::asn1::to_byte_buffer(point.choice.compressed_y_1);
        case Vanetza_Security2_EccP256CurvePoint_PR_x_only:
            return vanetza::asn1::to_byte_buffer(point.choice.x_only);
        case Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256:
            return vanetza::asn1::to_byte_buffer(point.choice.uncompressedP256.x);
        default:
            return ByteBuffer {};
    }
}


ByteBuffer get_x_coordinate(const asn1::EccP384CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0:
            return vanetza::asn1::to_byte_buffer(point.choice.compressed_y_0);
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1:
            return vanetza::asn1::to_byte_buffer(point.choice.compressed_y_1);
        case Vanetza_Security2_EccP384CurvePoint_PR_x_only:
            return vanetza::asn1::to_byte_buffer(point.choice.x_only);
        case Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384:
            return vanetza::asn1::to_byte_buffer(point.choice.uncompressedP384.x);
        default:
            return ByteBuffer {};
    }
}


} // namespace

bool assign(asn1::Signature& asn, const Signature& signature)
{
    const std::size_t length = key_length(signature.type);
    if (length == 0 || signature.r.size() > length || signature.s.size() > length) {
        return false;
    }

    vanetza::asn1::reset(asn);
    OCTET_STRING_t* r = nullptr;
    OCTET_STRING_t* s = nullptr;
    switch (signature.type) {
        case KeyType::NistP256:
            asn.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
            asn.choice.ecdsaNistP256Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            r = &asn.choice.ecdsaNistP256Signature.rSig.choice.x_only;
            s = &asn.choice.ecdsaNistP256Signature.sSig;
            break;
        case KeyType::BrainpoolP256r1:
            asn.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature;
            asn.choice.ecdsaBrainpoolP256r1Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            r = &asn.choice.ecdsaBrainpoolP256r1Signature.rSig.choice.x_only;
            s = &asn.choice.ecdsaBrainpoolP256r1Signature.sSig;
            break;
        case KeyType::BrainpoolP384r1:
            asn.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature;
            asn.choice.ecdsaBrainpoolP384r1Signature.rSig.present = Vanetza_Security2_EccP384CurvePoint_PR_x_only;
            r = &asn.choice.ecdsaBrainpoolP384r1Signature.rSig.choice.x_only;
            s = &asn.choice.ecdsaBrainpoolP384r1Signature.sSig;
            break;
        default:
            return false;
    }
    // lengths are checked already
    vanetza::asn1::assign_left_padded(*r, create_byte_view(signature.r), length);
    vanetza::asn1::assign_left_padded(*s, create_byte_view(signature.s), length);
    return true;
}

boost::optional<Signature> from_asn1(const asn1::Signature& asn)
{
    Signature signature;
    switch (asn.present) {
        case Vanetza_Security2_Signature_PR_ecdsaNistP256Signature:
            signature.type = KeyType::NistP256;
            signature.r = get_x_coordinate(asn.choice.ecdsaNistP256Signature.rSig);
            signature.s = vanetza::asn1::to_byte_buffer(asn.choice.ecdsaNistP256Signature.sSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature:
            signature.type = KeyType::BrainpoolP256r1;
            signature.r = get_x_coordinate(asn.choice.ecdsaBrainpoolP256r1Signature.rSig);
            signature.s = vanetza::asn1::to_byte_buffer(asn.choice.ecdsaBrainpoolP256r1Signature.sSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature:
            signature.type = KeyType::BrainpoolP384r1;
            signature.r = get_x_coordinate(asn.choice.ecdsaBrainpoolP384r1Signature.rSig);
            signature.s = vanetza::asn1::to_byte_buffer(asn.choice.ecdsaBrainpoolP384r1Signature.sSig);
            break;
        default:
            return boost::none;
    }
    return signature;
}


expected<bool> verify_certificate_signature(
    CryptoProvider& crypto, const CertificateView& certificate, const CertificateView* issuer)
{
    if (!certificate.has_signature()) {
        return make_error_code(CertificateSignatureError::MissingSignature);
    }
    const boost::optional<Signature> signature = certificate.get_signature();
    if (!signature) {
        return make_error_code(CertificateSignatureError::UnsupportedSignature);
    }
    const boost::optional<PublicKey> key = issuer ? issuer->get_public_key() : certificate.get_public_key();
    if (!key) {
        return make_error_code(CertificateSignatureError::MissingIssuerKey);
    }

    // a usable key implies a supported hash algorithm, thus only the canonical encodings can fail
    const boost::optional<SomeHash> hash =
        calculate_certificate_hash(crypto, specified_hash_algorithm(key->type), certificate, issuer);
    if (!hash) {
        return make_error_code(CertificateSignatureError::NonCanonicalCertificate);
    }
    return verify_hash(crypto, *hash, *signature, *key);
}

namespace
{

class CertificateSignatureCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.certificate_signature";
    }

    std::string message(int value) const override
    {
        switch (static_cast<CertificateSignatureError>(value)) {
            case CertificateSignatureError::MissingSignature:
                return "certificate carries no signature";
            case CertificateSignatureError::UnsupportedSignature:
                return "unsupported certificate signature";
            case CertificateSignatureError::MissingIssuerKey:
                return "issuer certificate carries no usable verification key";
            case CertificateSignatureError::NonCanonicalCertificate:
                return "certificate has no canonical encoding";
            default:
                return "unknown certificate signature error";
        }
    }
};

} // namespace

const std::error_category& certificate_signature_category() noexcept
{
    static const CertificateSignatureCategory category {};
    return category;
}

std::error_code make_error_code(CertificateSignatureError error) noexcept
{
    return std::error_code(static_cast<int>(error), certificate_signature_category());
}

} // namespace v3
} // namespace security
} // namespace vanetza
