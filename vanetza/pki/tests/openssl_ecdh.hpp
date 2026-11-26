#pragma once

// OpenSSL serves as reference implementation of the ECIES recipient side, which pki itself does not need
#if defined VANETZA_WITH_OPENSSL

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/obj_mac.h>
#include <memory>
#include <stdexcept>

namespace vanetza
{
namespace pki
{

/**
 * Derive the ECDH shared secret of a private key and another party's public key like a recipient does
 * \throws std::runtime_error if a key is unusable
 */
inline ByteBuffer ecdh_shared_secret(const security::PrivateKey& private_key, const security::PublicKey& public_key)
{
    int nid = NID_undef;
    switch (private_key.type) {
        case security::KeyType::NistP256:
            nid = NID_X9_62_prime256v1;
            break;
        case security::KeyType::BrainpoolP256r1:
            nid = NID_brainpoolP256r1;
            break;
        case security::KeyType::BrainpoolP384r1:
            nid = NID_brainpoolP384r1;
            break;
        default:
            throw std::runtime_error("unsupported key type");
    }

    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> key { EC_KEY_new_by_curve_name(nid), &EC_KEY_free };
    std::unique_ptr<BIGNUM, decltype(&BN_free)> scalar {
        BN_bin2bn(private_key.key.data(), private_key.key.size(), nullptr), &BN_free };
    if (!key || !scalar || EC_KEY_set_private_key(key.get(), scalar.get()) != 1) {
        throw std::runtime_error("unusable private key");
    }

    const EC_GROUP* group = EC_KEY_get0_group(key.get());
    std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> point { EC_POINT_new(group), &EC_POINT_free };
    const ByteBuffer encoded = security::encode_ec_point(public_key);
    if (!point || encoded.empty() ||
        EC_POINT_oct2point(group, point.get(), encoded.data(), encoded.size(), nullptr) != 1) {
        throw std::runtime_error("unusable public key");
    }

    ByteBuffer secret(security::key_length(private_key.type));
    if (ECDH_compute_key(secret.data(), secret.size(), point.get(), key.get(), nullptr) !=
        static_cast<int>(secret.size())) {
        throw std::runtime_error("ECDH failed");
    }
    return secret;
}

} // namespace pki
} // namespace vanetza

#endif // VANETZA_WITH_OPENSSL
