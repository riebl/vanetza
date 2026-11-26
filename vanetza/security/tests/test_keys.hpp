#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/hexstring.hpp>
#include <vanetza/security/ec_private_key.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/signature.hpp>
#include <stdexcept>
#include <string>

namespace vanetza
{
namespace security
{

namespace detail
{

struct TestKey
{
    KeyType type;
    unsigned index;
    const char* private_key;
    const char* x;
    const char* y;
};

// key pairs whose public keys OpenSSL computed from their private keys
const TestKey test_keys[] = {
    { KeyType::NistP256, 0,
        "1111111111111111111111111111111111111111111111111111111111111111",
        "0217E617F0B6443928278F96999E69A23A4F2C152BDF6D6CDF66E5B80282D4ED",
        "194A7DEBCB97712D2DDA3CA85AA8765A56F45FC758599652F2897C65306E5794" },
    { KeyType::NistP256, 1,
        "2222222222222222222222222222222222222222222222222222222222222222",
        "D65A93977CAA3D1B081852FF57A79E465F1660577304BAEAD505DD3A48589CF3",
        "50185E895372DF6221EA3A137557E473FDDB6755F05BD507C3C533FCE9C91285" },
    { KeyType::NistP256, 2,
        "3333333333333333333333333333333333333333333333333333333333333333",
        "51A7580833898EA1B183CBD7350A4099078C6EF1C1E18E970CD7683035F25E7D",
        "0110522712B0B5A7CFF081685486984A94E6831EDAC46E7360FA9D834A7A81A1" },
    { KeyType::NistP256, 3,
        "4444444444444444444444444444444444444444444444444444444444444444",
        "5B36890DACBD7C9A96BB74A1EE28B3D2D75B72E09A20EF25CF8E6FD8A9F0350D",
        "0E14BED8D4682A34D83538BDFF5B96E89A6666EC0DB5745D02FA1210072DF75A" },
    { KeyType::BrainpoolP256r1, 0,
        "1111111111111111111111111111111111111111111111111111111111111111",
        "0117A18051447117D2D529054EF0136E8FF6BD2602F2F8ABA5AB3D74E72AAA70",
        "60BC4EFA21F12BF007EE36DAE9720975E2F54CDA9CEB403A241FA977124B1AA2" },
    { KeyType::BrainpoolP256r1, 1,
        "2222222222222222222222222222222222222222222222222222222222222222",
        "6674461D273A4EE6D2CEDEDA425696DDFDD8CBBE0E36CE9244EC611FE027B531",
        "2E6D0798F28B235C9BDBC96AE40E4C5695F1F07F2489CACEA981EC0E83BB9DE5" },
    { KeyType::BrainpoolP256r1, 2,
        "3333333333333333333333333333333333333333333333333333333333333333",
        "7C781D84AFB634AA61D5220068754F2C6432AFE6F78AEFAEB7383C70BF4D6D68",
        "4533C46667357AD82CB5181D05AC3053CF27E6A1FCAB528008F9B5E7950BAEE8" },
    { KeyType::BrainpoolP256r1, 3,
        "4444444444444444444444444444444444444444444444444444444444444444",
        "A0AA745F779C88EC52952D5876E6B38AA275485F1E810079C9E0D4EBA5196F86",
        "4F91A5B2E179C16DF60386A283878B94B54BD147EC8B52DD47C1C80E4DE08366" },
    { KeyType::BrainpoolP384r1, 0,
        "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
        "488B808872A8313E91AC8C6AC15B32837EDFBF6513864D5B01C0B10A8054BAE3F07C60A718D862857004B83D04664F71",
        "37B41EF3B1982BF576056387A9699FB492401C024B58F77ADB96ECF876A191F781010129C32F5DED2142CA08EDC2423D" },
    { KeyType::BrainpoolP384r1, 1,
        "222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222",
        "52F7B2411607B7A16E58F2B89BC198E9544DA9536629ADBAD9CC49EDF0DAB4C171B894FA0991263951085FE750642E3F",
        "0F7BD21D5AEAC9E2DDB677A6DEDB4D1E7AE9D2A9A14680BBD88D12AC82C55011C7CB7BCA4A38C76B383909CF23FAA9D4" },
};

inline ByteBuffer from_hex(const char* hex)
{
    return parse_hexstring(hex).value();
}

} // namespace detail

/**
 * Fixed key pair for tests, its public key is uncompressed
 * \param index distinguishes key pairs of a type: four of NistP256 and BrainpoolP256r1, two of BrainpoolP384r1
 */
inline EcKeyPair test_key_pair(KeyType type, unsigned index = 0)
{
    for (const detail::TestKey& key : detail::test_keys) {
        if (key.type == type && key.index == index) {
            PublicKey public_key;
            public_key.type = type;
            public_key.compression = KeyCompression::NoCompression;
            public_key.x = detail::from_hex(key.x);
            public_key.y = detail::from_hex(key.y);
            return EcKeyPair { PrivateKey { type, detail::from_hex(key.private_key) }, public_key };
        }
    }
    throw std::out_of_range("no test key pair of this type and index");
}

inline PublicKey test_public_key(KeyType type, unsigned index = 0)
{
    return test_key_pair(type, index).public_key;
}

// compressed form of an uncompressed public key, like certificates carry their keys
inline PublicKey compress(PublicKey key)
{
    key.compression = key.y.back() % 2 == 0 ? KeyCompression::Y0 : KeyCompression::Y1;
    key.y.clear();
    return key;
}

// ECDSA signature of zeros, e.g. for test data whose signature is not verified
inline Signature zero_signature(KeyType type = KeyType::NistP256)
{
    return Signature { ByteBuffer(key_length(type), 0x00), ByteBuffer(key_length(type), 0x00), type };
}

} // namespace security
} // namespace vanetza
