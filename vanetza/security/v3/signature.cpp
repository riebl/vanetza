#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Signature.h)
#include <vanetza/security/v3/signature.hpp>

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


} // namespace v3
} // namespace security
} // namespace vanetza
