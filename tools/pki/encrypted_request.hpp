#pragma once

#include <vanetza/security/aes.hpp>
#include <vanetza/security/v3/encrypted_data.hpp>

namespace vanetza
{
namespace pki
{

/**
 * Encrypted request to a PKI authority and the AES key for decrypting its response
 *
 * The authority encrypts its response with the request's key referenced via pskRecipInfo
 * (TS 102 941 §6.2.3.2.2 for EC, §6.2.3.3.2 for AT), thus the requester keeps the key until then.
 */
struct EncryptedRequest
{
    security::v3::EncryptedData message;
    security::Aes128Key key;
};

} // namespace pki
} // namespace vanetza
