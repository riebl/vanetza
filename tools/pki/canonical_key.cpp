#include "canonical_key.hpp"
#include "exception.hpp"
#include "security_module.hpp"
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/signing_key_export.hpp>
#include <vanetza/security/signing_key_import.hpp>
#include <boost/optional/optional.hpp>
#include <iostream>
#include <system_error>

namespace vanetza
{
namespace pki
{

namespace
{

bool same_key(const PublicKey& a, const PublicKey& b)
{
    return a.type == b.type && security::canonical_hexstring(a) == security::canonical_hexstring(b);
}

void check_replaceable(const MainConfig& cfg, const PublicKey& key, bool force)
{
    const boost::optional<PublicKey> current = cfg.station->get_canonical_key();
    if (current && !same_key(*current, key) && !force) {
        throw UsageError("station has another canonical key already", "pass --force to replace it");
    }
}

// Store key as station's canonical key; a replaced key is reported as it stays in the security module
void adopt(const MainConfig& cfg, const PublicKey& key)
{
    const boost::optional<PublicKey> previous = cfg.station->get_canonical_key();
    if (std::error_code error = cfg.station->set_canonical_key(key)) {
        throw std::system_error(error, "could not set canonical key");
    }
    if (previous && !same_key(*previous, key)) {
        std::cout << "Replaced canonical key " << security::canonical_hexstring(*previous)
                  << ", its private key stays in the security module\n";
    }
}

} // namespace

PublicKey create_canonical_key(const MainConfig& cfg, KeyType type, bool force)
{
    if (cfg.station->get_canonical_key() && !force) {
        throw UsageError("station has a canonical key already", "pass --force to replace it");
    }

    SecurityModule& module = *cfg.security;
    ScopedKeyPair key(module, module.create_signing_key(type).value());
    const PublicKey pub = module.public_key(key.reference()).value();
    adopt(cfg, pub);
    key.commit();
    return pub;
}

PublicKey import_canonical_key(const MainConfig& cfg, const EcKeyPair& keys, bool force)
{
    auto key_import = dynamic_cast<security::SigningKeyImport*>(cfg.security.get());
    if (!key_import) {
        throw UsageError("security module cannot import keys", "create a canonical key by 'pki key generate'");
    }
    const PublicKey& pub = keys.public_key;
    check_replaceable(cfg, pub, force);

    // a key held by the module before, e.g. a replaced canonical key, must survive a failed import
    SecurityModule& module = *cfg.security;
    const bool held = module.find_signing_key(pub).has_value();
    const KeyReference reference = key_import->import_signing_key(keys.private_key).value();
    boost::optional<ScopedKeyPair> scope;
    if (!held) {
        scope.emplace(module, reference);
    }
    // key files carry the public key as encoded, the module derives it from the private key
    if (!same_key(module.public_key(reference).value(), pub)) {
        throw UsageError("public key of key file does not belong to its private key");
    }
    adopt(cfg, pub);
    if (scope) {
        scope->commit();
    }
    return pub;
}

KeyReference find_canonical_private_key(const MainConfig& cfg)
{
    const boost::optional<PublicKey> pub = cfg.station->get_canonical_key();
    if (!pub) {
        throw UsageError("station has no canonical key", "create one by 'pki key generate'");
    }
    const expected<KeyReference> reference = cfg.security->find_signing_key(*pub);
    if (!reference) {
        const bool can_import = dynamic_cast<security::SigningKeyImport*>(cfg.security.get()) != nullptr;
        throw UsageError("canonical private key is not held by the security module", can_import ?
            "restore it by 'pki key import' from a PEM copy, or replace it by 'pki key generate --force'" :
            "replace it by 'pki key generate --force' and register the new public key");
    }
    return *reference;
}

PrivateKey export_canonical_private_key(const MainConfig& cfg)
{
    auto key_export = dynamic_cast<security::SigningKeyExport*>(cfg.security.get());
    if (!key_export) {
        throw UsageError("security module cannot export keys");
    }
    return key_export->export_signing_key(find_canonical_private_key(cfg)).value();
}

bool can_export_keys(const MainConfig& cfg)
{
    return dynamic_cast<security::SigningKeyExport*>(cfg.security.get()) != nullptr;
}

} // namespace pki
} // namespace vanetza
