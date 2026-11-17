#pragma once
#include <vanetza/common/expected.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/private_key.hpp>

namespace vanetza
{
namespace security
{

/**
 * Feature of security modules releasing private keys, e.g. for backup
 */
class SigningKeyExport
{
public:
    /**
     * Export a referenced private key
     * \param key reference to private key
     * \return private key or error, e.g. InvalidKeyReference
     */
    virtual expected<PrivateKey> export_signing_key(const KeyReference& key) = 0;

protected:
    ~SigningKeyExport() = default;
};

} // namespace security
} // namespace vanetza
