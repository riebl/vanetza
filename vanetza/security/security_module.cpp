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

SecurityModuleFactory build_builtin_security_modules()
{
    SecurityModuleFactory factory;
    // Crypto++ is the least preferred module
#if defined VANETZA_WITH_CRYPTOPP
    factory.add("Crypto++", [](const SecurityModuleDependencies& dependencies) {
        return std::unique_ptr<SecurityModule> { new CryptoppSecurityModule(dependencies.credential_storage.create()) };
    });
    factory.configure_default("Crypto++");
#endif
#if defined VANETZA_WITH_PSA
    // PSA persists keys natively
    factory.add("PSA", [](const SecurityModuleDependencies&) {
        return std::unique_ptr<SecurityModule> { new PsaSecurityModule() };
    });
    factory.configure_default("PSA");
#endif
    // OpenSSL is preferred over PSA if both are available
#if defined VANETZA_WITH_OPENSSL
    factory.add("OpenSSL", [](const SecurityModuleDependencies& dependencies) {
        return std::unique_ptr<SecurityModule> { new OpenSslSecurityModule(dependencies.credential_storage.create()) };
    });
    factory.configure_default("OpenSSL");
#endif
    return factory;
}

} // namespace

const SecurityModuleFactory& builtin_security_modules()
{
    static const SecurityModuleFactory factory = build_builtin_security_modules();
    return factory;
}

std::unique_ptr<SecurityModule> create_security_module(const std::string& name,
    const SecurityModuleDependencies& dependencies, const SecurityModuleFactory& factory)
{
    if (name == "default") {
        return factory.create(dependencies);
    } else {
        return factory.create(name, dependencies);
    }
}

} // namespace security
} // namespace vanetza
