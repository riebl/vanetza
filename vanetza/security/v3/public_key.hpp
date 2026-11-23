#pragma once
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/v3/asn1_types.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Assign a public key to an ASN.1 curve point, coordinates are left-padded to the field length
 * \return false for an unknown key compression or coordinates exceeding the field length
 */
bool assign(asn1::EccP256CurvePoint& point, const PublicKey& key);
bool assign(asn1::EccP384CurvePoint& point, const PublicKey& key);

/**
 * Assign a public key to an ASN.1 verification key
 * \return false for an unsupported key type or a malformed key
 */
bool assign(asn1::PublicVerificationKey& verification_key, const PublicKey& key);

/**
 * Assign a public key to an ASN.1 encryption key, its symmetric algorithm is AES-128-CCM
 * \return false for an unsupported key type or a malformed key
 */
bool assign(asn1::PublicEncryptionKey& encryption_key, const PublicKey& key);

} // namespace v3
} // namespace security
} // namespace vanetza
