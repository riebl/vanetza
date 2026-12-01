#include <vanetza/di/registry.hpp>
#include <vanetza/security/backend.hpp>
#include <cassert>
#include <stdexcept>

namespace
{

static vanetza::di::Registry<vanetza::security::Backend> backend_registry;

template<typename T>
class BackendRegistrar
{
public:
    explicit BackendRegistrar(const std::string& name)
    {
        auto f = []() { return std::unique_ptr<vanetza::security::Backend> { new T() }; };
        bool success = backend_registry.add(name, f) && backend_registry.configure_default(name);
        assert(success);
    }
};

} // namespace

// order of VANETZA_REGISTER_CRYPTO_BACKEND invocation defines priority: last registered one will be default
#define VANETZA_REGISTER_CRYPTO_BACKEND(clazz) \
    namespace { \
        using namespace vanetza::security; \
        static const BackendRegistrar<clazz> clazz##Factory(clazz::backend_name); \
    }

#include <vanetza/security/backend_null.hpp>
VANETZA_REGISTER_CRYPTO_BACKEND(BackendNull)

#ifdef VANETZA_WITH_CRYPTOPP
#   include <vanetza/security/backend_cryptopp.hpp>
    VANETZA_REGISTER_CRYPTO_BACKEND(BackendCryptoPP)
#endif

#ifdef VANETZA_WITH_OPENSSL
#   include <vanetza/security/backend_openssl.hpp>
    VANETZA_REGISTER_CRYPTO_BACKEND(BackendOpenSsl)
#endif

namespace vanetza
{
namespace security
{

const di::Registry<Backend>& builtin_backends()
{
    return backend_registry;
}

std::unique_ptr<Backend> create_backend(const std::string& name, const di::Registry<Backend>& registry)
{
    if (name == "default") {
        return registry.create();
    } else {
        return registry.create(name);
    }
}

std::unique_ptr<Backend> create_backend_or_throw(const std::string& name)
{
    auto backend = create_backend(name);
    if (!backend) {
        throw std::runtime_error("security backend unavailable");
    }
    return backend;
}

} // namespace security
} // namespace vanetza
