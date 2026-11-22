#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/ec_private_key.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/signature.hpp>

// forward declarations
struct Vanetza_Security2_Signature;
struct Vanetza_Security2_PublicVerificationKey;
struct Vanetza_Security2_PublicEncryptionKey;

namespace vanetza
{
namespace pki
{

using security::EcKeyPair;
using security::KeyCompression;
using security::KeyReference;
using security::KeyType;
using security::PrivateKey;
using security::PublicKey;
using security::Signature;

security::Signature make_signature(const struct Vanetza_Security2_Signature&);

/**
 * Populate an ASN.1 PublicVerificationKey CHOICE from a PublicKey.
 *
 * \return false for an unsupported key type or a malformed key
 */
bool set_verification_key(struct Vanetza_Security2_PublicVerificationKey&, const security::PublicKey&);

/**
 * Populate an ASN.1 PublicEncryptionKey from a PublicKey.
 * Sets supportedSymmAlg to AES-128-CCM.
 *
 * \return false for an unsupported key type or a malformed key
 */
bool set_encryption_key(struct Vanetza_Security2_PublicEncryptionKey&, const security::PublicKey&);

} // namespace pki
} // namespace vanetza
