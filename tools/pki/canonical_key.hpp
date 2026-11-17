#pragma once

#include "keys.hpp"
#include "main.hpp"

namespace vanetza
{
namespace pki
{

// The station's canonical key pair: its private key is held by the security module, its public key by station state.
// Replacing a canonical key requires `force`; the replaced private key stays in the security module.

/**
 * Create a canonical key pair in the security module
 * \throws UsageError if the station has a canonical key already and replacing it is not forced
 */
PublicKey create_canonical_key(const MainConfig&, KeyType, bool force);

/**
 * Import a canonical key pair into the security module; importing the current canonical key is no replacement
 * \throws UsageError if the module cannot import keys, replacing another canonical key is not forced
 *         or the key pair's public key does not belong to its private key
 */
PublicKey import_canonical_key(const MainConfig&, const EcKeyPair&, bool force);

/**
 * Find the canonical private key in the security module
 * \throws UsageError if the station has no canonical key or the module does not hold its private key
 */
KeyReference find_canonical_private_key(const MainConfig&);

/**
 * Export the canonical private key from the security module
 * \throws UsageError if the station has no canonical key or the module cannot export it
 */
PrivateKey export_canonical_private_key(const MainConfig&);

/**
 * Check if the security module can export keys at all, e.g. before creating a key meant for export
 */
bool can_export_keys(const MainConfig&);

} // namespace pki
} // namespace vanetza
