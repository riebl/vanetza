#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EccP256CurvePoint.h)
#include VANETZA_ASN1_SECURITY_HEADER(EccP384CurvePoint.h)
#include VANETZA_ASN1_SECURITY_HEADER(PublicEncryptionKey.h)
#include VANETZA_ASN1_SECURITY_HEADER(PublicVerificationKey.h)
#include <vanetza/security/v3/public_key.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

bool assign(asn1::EccP256CurvePoint& point, const PublicKey& key)
{
    switch (key.compression) {
        case KeyCompression::NoCompression:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256;
            return vanetza::asn1::assign_left_padded(point.choice.uncompressedP256.x, create_byte_view(key.x), 32) &&
                   vanetza::asn1::assign_left_padded(point.choice.uncompressedP256.y, create_byte_view(key.y), 32);
        case KeyCompression::Y0:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
            return vanetza::asn1::assign_left_padded(point.choice.compressed_y_0, create_byte_view(key.x), 32);
        case KeyCompression::Y1:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1;
            return vanetza::asn1::assign_left_padded(point.choice.compressed_y_1, create_byte_view(key.x), 32);
        default:
            return false;
    }
}


bool assign(asn1::EccP384CurvePoint& point, const PublicKey& key)
{
    switch (key.compression) {
        case KeyCompression::NoCompression:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384;
            return vanetza::asn1::assign_left_padded(point.choice.uncompressedP384.x, create_byte_view(key.x), 48) &&
                   vanetza::asn1::assign_left_padded(point.choice.uncompressedP384.y, create_byte_view(key.y), 48);
        case KeyCompression::Y0:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0;
            return vanetza::asn1::assign_left_padded(point.choice.compressed_y_0, create_byte_view(key.x), 48);
        case KeyCompression::Y1:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1;
            return vanetza::asn1::assign_left_padded(point.choice.compressed_y_1, create_byte_view(key.x), 48);
        default:
            return false;
    }
}


bool assign(asn1::PublicVerificationKey& verification_key, const PublicKey& key)
{
    switch (key.type) {
        case KeyType::NistP256:
            verification_key.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256;
            return assign(verification_key.choice.ecdsaNistP256, key);
        case KeyType::BrainpoolP256r1:
            verification_key.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1;
            return assign(verification_key.choice.ecdsaBrainpoolP256r1, key);
        case KeyType::BrainpoolP384r1:
            verification_key.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1;
            return assign(verification_key.choice.ecdsaBrainpoolP384r1, key);
        default:
            return false;
    }
}


bool assign(asn1::PublicEncryptionKey& encryption_key, const PublicKey& key)
{
    encryption_key.supportedSymmAlg = Vanetza_Security2_SymmAlgorithm_aes128Ccm;
    switch (key.type) {
        case KeyType::NistP256:
            encryption_key.publicKey.present = Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256;
            return assign(encryption_key.publicKey.choice.eciesNistP256, key);
        case KeyType::BrainpoolP256r1:
            encryption_key.publicKey.present = Vanetza_Security2_BasePublicEncryptionKey_PR_eciesBrainpoolP256r1;
            return assign(encryption_key.publicKey.choice.eciesBrainpoolP256r1, key);
        default:
            return false;
    }
}


} // namespace v3
} // namespace security
} // namespace vanetza
