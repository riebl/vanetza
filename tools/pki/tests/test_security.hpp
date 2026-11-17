#pragma once

#include "security_module.hpp"
#include <vanetza/security/memory_credential_storage.hpp>
#include <memory>
#include <stdexcept>

namespace vanetza
{
namespace pki
{

// security module preferred by this build, it keeps its keys in memory
inline std::unique_ptr<SecurityModule> create_test_security_module()
{
    security::SecurityModuleDependencies dependencies;
    dependencies.credential_storage = []() { return std::make_unique<security::MemoryCredentialStorage>(); };
    std::unique_ptr<SecurityModule> module = security::create_security_module("default", dependencies);
    if (!module) {
        throw std::runtime_error("no security module is built in");
    }
    return module;
}

// crypto provider preferred by this build
inline std::unique_ptr<CryptoProvider> create_test_crypto_provider()
{
    std::unique_ptr<CryptoProvider> crypto = security::create_crypto_provider();
    if (!crypto) {
        throw std::runtime_error("no crypto provider is built in");
    }
    return crypto;
}

} // namespace pki
} // namespace vanetza
