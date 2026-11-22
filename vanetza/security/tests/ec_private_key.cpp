#include <vanetza/security/ec_private_key.hpp>
#include <vanetza/security/pem.hpp>
#include <boost/algorithm/hex.hpp>
#include <gtest/gtest.h>
#include <string>

using vanetza::ByteBuffer;
using namespace vanetza::security;

namespace
{

ByteBuffer from_hex(const std::string& hex)
{
    ByteBuffer buffer;
    boost::algorithm::unhex(hex, std::back_inserter(buffer));
    return buffer;
}

ByteBuffer der(const std::string& label, const std::string& pem)
{
    return decode_pem(label, pem).value();
}

// test vectors written by OpenSSL (via Python's cryptography package) for fixed scalars
struct Vector
{
    KeyType type;
    std::string scalar;
    std::string public_point; // uncompressed
    std::string pkcs8;
    std::string sec1;
};

const Vector nist_p256 {
    KeyType::NistP256,
    "1111111111111111111111111111111111111111111111111111111111111111",
    "040217E617F0B6443928278F96999E69A23A4F2C152BDF6D6CDF66E5B80282D4ED"
    "194A7DEBCB97712D2DDA3CA85AA8765A56F45FC758599652F2897C65306E5794",
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgERERERERERERERER\n"
    "ERERERERERERERERERERERERERGhRANCAAQCF+YX8LZEOSgnj5aZnmmiOk8sFSvf\n"
    "bWzfZuW4AoLU7RlKfevLl3EtLdo8qFqodlpW9F/HWFmWUvKJfGUwbleU\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIBERERERERERERERERERERERERERERERERERERERERERoAoGCCqGSM49\n"
    "AwEHoUQDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dx\n"
    "LS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==\n"
    "-----END EC PRIVATE KEY-----\n",
};

// scalar with leading zero octet, contents of more than 127 octets need long-form lengths
const Vector brainpool_p384 {
    KeyType::BrainpoolP384r1,
    "005A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A",
    "0412285E748E04AC01951BC262A49D3869777DE3ACD610C952C954E21AC32982CA0763B39D25B79BA21EAE9DDAE08FC375"
    "1B8359FA512E389ADE60FFE0A5B8EB30E9DF6A3B8CB5D8A9C2FB5729E83CD5536491AA46EA56D6A733CC99E23DCF2A10",
    "-----BEGIN PRIVATE KEY-----\n"
    "MIG6AgEAMBQGByqGSM49AgEGCSskAwMCCAEBCwSBnjCBmwIBAQQwAFpaWlpaWlpa\n"
    "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaoWQDYgAEEihe\n"
    "dI4ErAGVG8JipJ04aXd946zWEMlSyVTiGsMpgsoHY7OdJbeboh6undrgj8N1G4NZ\n"
    "+lEuOJreYP/gpbjrMOnfajuMtdipwvtXKeg81VNkkapG6lbWpzPMmeI9zyoQ\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MIGoAgEBBDAAWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\n"
    "WlpaWlpaWlqgCwYJKyQDAwIIAQELoWQDYgAEEihedI4ErAGVG8JipJ04aXd946zW\n"
    "EMlSyVTiGsMpgsoHY7OdJbeboh6undrgj8N1G4NZ+lEuOJreYP/gpbjrMOnfajuM\n"
    "tdipwvtXKeg81VNkkapG6lbWpzPMmeI9zyoQ\n"
    "-----END EC PRIVATE KEY-----\n",
};

EcKeyPair key_pair(const Vector& vector)
{
    return EcKeyPair { PrivateKey { vector.type, from_hex(vector.scalar) },
        decode_ec_point(vector.type, from_hex(vector.public_point)).value() };
}

void expect_key_pair(const Vector& vector, const boost::optional<EcKeyPair>& keys)
{
    ASSERT_TRUE(keys);
    EXPECT_EQ(vector.type, keys->private_key.type);
    EXPECT_EQ(from_hex(vector.scalar), keys->private_key.key);
    EXPECT_EQ(from_hex(vector.public_point), encode_ec_point(keys->public_key));
}

} // namespace

TEST(EcPrivateKey, private_key_info_of_openssl_is_decoded)
{
    for (const Vector& vector : { nist_p256, brainpool_p384 }) {
        SCOPED_TRACE(vector.scalar);
        expect_key_pair(vector, decode_private_key_info_der(der("PRIVATE KEY", vector.pkcs8)));
    }
}

TEST(EcPrivateKey, ec_private_key_of_openssl_is_decoded)
{
    for (const Vector& vector : { nist_p256, brainpool_p384 }) {
        SCOPED_TRACE(vector.scalar);
        expect_key_pair(vector, decode_ec_private_key_der(der("EC PRIVATE KEY", vector.sec1)));
    }
}

TEST(EcPrivateKey, private_key_info_is_encoded_like_openssl)
{
    for (const Vector& vector : { nist_p256, brainpool_p384 }) {
        SCOPED_TRACE(vector.scalar);
        EXPECT_EQ(der("PRIVATE KEY", vector.pkcs8), encode_private_key_info_der(key_pair(vector)));
    }
}

TEST(EcPrivateKey, compressed_public_key_is_kept)
{
    EcKeyPair keys = key_pair(nist_p256);
    keys.public_key.compression = KeyCompression::Y0; // y of this point is even
    keys.public_key.y.clear();

    const boost::optional<EcKeyPair> decoded = decode_private_key_info_der(encode_private_key_info_der(keys));
    ASSERT_TRUE(decoded);
    EXPECT_EQ(KeyCompression::Y0, decoded->public_key.compression);
    EXPECT_EQ(canonical_hexstring(keys.public_key), canonical_hexstring(decoded->public_key));
}

TEST(EcPrivateKey, stripped_leading_zeros_of_private_key_are_restored)
{
    EcKeyPair keys = key_pair(brainpool_p384);
    keys.private_key.key.erase(keys.private_key.key.begin()); // leading zero octet stripped
    EXPECT_EQ(der("PRIVATE KEY", brainpool_p384.pkcs8), encode_private_key_info_der(keys));
}

TEST(EcPrivateKey, malformed_keys_are_not_encoded)
{
    EcKeyPair mismatch = key_pair(nist_p256);
    mismatch.private_key.type = KeyType::BrainpoolP256r1;
    EXPECT_TRUE(encode_private_key_info_der(mismatch).empty());

    EcKeyPair oversized = key_pair(nist_p256);
    oversized.private_key.key.insert(oversized.private_key.key.begin(), 0x01);
    EXPECT_TRUE(encode_private_key_info_der(oversized).empty());

    EcKeyPair unsupported = key_pair(nist_p256);
    unsupported.private_key.type = KeyType::Unspecified;
    unsupported.public_key.type = KeyType::Unspecified;
    EXPECT_TRUE(encode_private_key_info_der(unsupported).empty());
}

TEST(EcPrivateKey, key_without_public_key_is_rejected)
{
    // SEC 1 ECPrivateKey of NIST P-256 vector without its optional public key
    ByteBuffer without_public_key { 0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20 };
    const ByteBuffer private_key(32, 0x11);
    without_public_key.insert(without_public_key.end(), private_key.begin(), private_key.end());
    const ByteBuffer parameters { 0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    without_public_key.insert(without_public_key.end(), parameters.begin(), parameters.end());

    ASSERT_TRUE(decode_ec_private_key_der(der("EC PRIVATE KEY", nist_p256.sec1)));
    EXPECT_FALSE(decode_ec_private_key_der(without_public_key));
}

TEST(EcPrivateKey, malformed_encodings_are_rejected)
{
    const ByteBuffer pkcs8 = der("PRIVATE KEY", nist_p256.pkcs8);
    EXPECT_FALSE(decode_private_key_info_der(ByteBuffer {}));
    EXPECT_FALSE(decode_private_key_info_der(ByteBuffer(pkcs8.begin(), pkcs8.end() - 1))); // truncated

    ByteBuffer trailing = pkcs8;
    trailing.push_back(0x00);
    EXPECT_FALSE(decode_private_key_info_der(trailing));

    ByteBuffer wrong_version = pkcs8;
    wrong_version[5] = 0x01; // PrivateKeyInfo version
    EXPECT_FALSE(decode_private_key_info_der(wrong_version));

    ByteBuffer unknown_curve = pkcs8;
    unknown_curve[25] ^= 0xFF; // last octet of named curve OID
    EXPECT_FALSE(decode_private_key_info_der(unknown_curve));

    // enclosed SEC 1 ECPrivateKey without parameters lacks its curve on its own
    const ByteBuffer enclosed(pkcs8.begin() + 29, pkcs8.end());
    ASSERT_EQ(0x30, enclosed.front());
    EXPECT_FALSE(decode_ec_private_key_der(enclosed));
}
