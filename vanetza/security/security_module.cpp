#include <vanetza/security/credential_storage.hpp>
#include <vanetza/security/security_module.hpp>
#if defined VANETZA_WITH_CRYPTOPP
#   include <vanetza/security/cryptopp_security_module.hpp>
#endif
#if defined VANETZA_WITH_OPENSSL
#   include <vanetza/security/openssl_security_module.hpp>
#endif
#if defined VANETZA_WITH_PSA
#   include <vanetza/security/psa_security_module.hpp>
#endif

namespace vanetza
{
namespace security
{

namespace
{

SecurityModuleRegistry build_builtin_security_modules()
{
    SecurityModuleRegistry registry;
    // Crypto++ is the least preferred module
#if defined VANETZA_WITH_CRYPTOPP
    registry.add("Crypto++", [](const SecurityModuleDependencies& dependencies) {
        return std::unique_ptr<SecurityModule> { new CryptoppSecurityModule(dependencies.credential_storage.create()) };
    });
    registry.configure_default("Crypto++");
#endif
#if defined VANETZA_WITH_PSA
    // PSA persists keys natively
    registry.add("PSA", [](const SecurityModuleDependencies&) {
        return std::unique_ptr<SecurityModule> { new PsaSecurityModule() };
    });
    registry.configure_default("PSA");
#endif
    // OpenSSL is preferred over PSA if both are available
#if defined VANETZA_WITH_OPENSSL
    registry.add("OpenSSL", [](const SecurityModuleDependencies& dependencies) {
        return std::unique_ptr<SecurityModule> { new OpenSslSecurityModule(dependencies.credential_storage.create()) };
    });
    registry.configure_default("OpenSSL");
#endif
    return registry;
}

} // namespace

const SecurityModuleRegistry& builtin_security_modules()
{
    static const SecurityModuleRegistry registry = build_builtin_security_modules();
    return registry;
}

std::unique_ptr<SecurityModule> create_security_module(const std::string& name,
    const SecurityModuleDependencies& dependencies, const SecurityModuleRegistry& registry)
{
    if (name == "default") {
        return registry.create(dependencies);
    } else {
        return registry.create(name, dependencies);
    }
}

} // namespace security
} // namespace vanetza
