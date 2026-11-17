#include <vanetza/security/ec_named_curve.hpp>
#include <array>
#include <cstdint>

namespace vanetza
{
namespace security
{

namespace
{

// RFC 5480: id-ecPublicKey OBJECT IDENTIFIER ::= { 1.2.840.10045.2.1 }
const std::array<uint8_t, 9> oid_ec_public_key = {{
    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01
}};

// RFC 5480: secp256r1 (NIST P-256) OID 1.2.840.10045.3.1.7
const std::array<uint8_t, 10> oid_secp256r1 = {{
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
}};

// RFC 5639: brainpoolP256r1 OID 1.3.36.3.3.2.8.1.1.7
const std::array<uint8_t, 11> oid_brainpoolP256r1 = {{
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07
}};

// RFC 5639: brainpoolP384r1 OID 1.3.36.3.3.2.8.1.1.11
const std::array<uint8_t, 11> oid_brainpoolP384r1 = {{
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B
}};

} // namespace

byte_view_range ec_public_key_oid()
{
    return create_byte_view(oid_ec_public_key);
}

byte_view_range named_curve_oid(KeyType type)
{
    switch (type) {
        case KeyType::NistP256:
            return create_byte_view(oid_secp256r1);
        case KeyType::BrainpoolP256r1:
            return create_byte_view(oid_brainpoolP256r1);
        case KeyType::BrainpoolP384r1:
            return create_byte_view(oid_brainpoolP384r1);
        default:
            return byte_view_range { byte_view_iterator {}, byte_view_iterator {} };
    }
}

boost::optional<KeyType> named_curve_key_type(const byte_view_range& oid)
{
    for (KeyType candidate : { KeyType::NistP256, KeyType::BrainpoolP256r1, KeyType::BrainpoolP384r1 }) {
        if (oid == named_curve_oid(candidate)) {
            return candidate;
        }
    }
    return boost::none;
}

} // namespace security
} // namespace vanetza
