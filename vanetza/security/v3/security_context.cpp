#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/crypto_provider_verify_service.hpp>
#include <vanetza/security/delegating_security_entity.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/certificate_cache.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/credential_provider.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/security_context.hpp>
#include <vanetza/security/v3/sign_header_policy.hpp>
#include <vanetza/security/v3/sign_service.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <string>
#include <utility>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

class SecurityContextCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.security_context";
    }

    std::string message(int value) const override
    {
        switch (static_cast<SecurityContextError>(value)) {
            case SecurityContextError::MissingCryptoProvider:
                return "crypto provider is unavailable";
            case SecurityContextError::MissingSecurityModule:
                return "security module is unavailable";
            case SecurityContextError::MissingTrustStore:
                return "trust store is unavailable";
            case SecurityContextError::MissingIssuerStore:
                return "issuer store is unavailable";
            case SecurityContextError::MissingRevocationLookup:
                return "revocation lookup is unavailable";
            case SecurityContextError::MissingLocationChecker:
                return "location checker is unavailable";
            case SecurityContextError::MissingCredentials:
                return "credentials are unavailable";
            case SecurityContextError::MissingSignatureVerifier:
                return "signature verifier is unavailable";
            case SecurityContextError::MissingChainValidator:
                return "chain validator is unavailable";
            case SecurityContextError::MissingCertificateValidator:
                return "certificate validator is unavailable";
            case SecurityContextError::MissingSignValidator:
                return "sign validator is unavailable";
            case SecurityContextError::MissingSignHeaderPolicy:
                return "sign header policy is unavailable";
            default:
                return "unknown security context error";
        }
    }
};

} // namespace

const std::error_category& security_context_category() noexcept
{
    static const SecurityContextCategory category {};
    return category;
}

std::error_code make_error_code(SecurityContextError error) noexcept
{
    return std::error_code(static_cast<int>(error), security_context_category());
}

SecurityContext::Dependencies::Dependencies(const Runtime& runtime, PositionProvider& positioning) :
    runtime(runtime), positioning(positioning)
{
}

SecurityContext::SecurityContext() = default;
SecurityContext::SecurityContext(SecurityContext&&) noexcept = default;
SecurityContext& SecurityContext::operator=(SecurityContext&&) noexcept = default;
SecurityContext::~SecurityContext() = default;

std::unique_ptr<CryptoProvider> SecurityContext::default_crypto_provider()
{
    return create_crypto_provider();
}

std::unique_ptr<SecurityModule> SecurityContext::default_security_module()
{
    return create_security_module();
}

std::unique_ptr<TrustStore> SecurityContext::default_trust_store(CryptoProvider& crypto)
{
    return std::make_unique<TrustMemoryStore>(crypto);
}

std::unique_ptr<IssuerStore> SecurityContext::default_issuer_store(CryptoProvider& crypto)
{
    return std::make_unique<IssuerMemoryStore>(crypto);
}

std::unique_ptr<RevocationLookup> SecurityContext::default_revocation_lookup()
{
    return std::make_unique<RevocationMemoryLookup>();
}

std::unique_ptr<DefaultLocationChecker> SecurityContext::default_location_checker()
{
    return std::make_unique<DefaultLocationChecker>(DefaultLocationChecker::with_embedded_countries());
}

std::unique_ptr<IssuerSignatureVerifier> SecurityContext::default_signature_verifier(CryptoProvider& crypto)
{
    return std::make_unique<DefaultSignatureVerifier>(crypto);
}

std::unique_ptr<IssuerSignatureVerifier> SecurityContext::default_own_signature_verifier(CryptoProvider&)
{
    return std::make_unique<NullSignatureVerifier>();
}

std::unique_ptr<DefaultChainValidator> SecurityContext::default_chain_validator(const Components& components)
{
    auto chain_validator = std::make_unique<DefaultChainValidator>(components.crypto, components.signature_verifier,
        components.trust_anchors, components.issuers, components.revocations);
    chain_validator->use_certificate_cache(&components.certificate_cache);
    return chain_validator;
}

std::unique_ptr<DefaultCertificateValidator> SecurityContext::default_certificate_validator(
    const Components& components, const ChainValidator& chain_validator)
{
    auto validator = std::make_unique<DefaultCertificateValidator>(chain_validator);
    validator->use_runtime(&components.runtime);
    validator->use_position_provider(&components.positioning);
    validator->use_location_checker(&components.location_checker);
    return validator;
}

std::unique_ptr<SignHeaderPolicy> SecurityContext::default_sign_header_policy(const Components& components)
{
    return std::make_unique<DefaultSignHeaderPolicy>(
        components.runtime, components.crypto, components.positioning, components.certificate_cache);
}

expected<SecurityContext> SecurityContext::create(const Dependencies& dependencies)
{
    SecurityContext context;

    context.m_crypto = dependencies.crypto.resolve();
    if (!context.m_crypto) {
        return SecurityContextError::MissingCryptoProvider;
    }
    CryptoProvider& crypto = *context.m_crypto;

    context.m_module = dependencies.module.resolve();
    if (!context.m_module) {
        return SecurityContextError::MissingSecurityModule;
    }

    context.m_trust_anchors = dependencies.trust_anchors.resolve(crypto);
    if (!context.m_trust_anchors) {
        return SecurityContextError::MissingTrustStore;
    }

    context.m_issuers = dependencies.issuers.resolve(crypto);
    if (!context.m_issuers) {
        return SecurityContextError::MissingIssuerStore;
    }

    context.m_revocations = dependencies.revocations.resolve();
    if (!context.m_revocations) {
        return SecurityContextError::MissingRevocationLookup;
    }

    context.m_location_checker = dependencies.location_checker.resolve();
    if (!context.m_location_checker) {
        return SecurityContextError::MissingLocationChecker;
    }

    context.m_credentials = dependencies.credentials.resolve(*context.m_module, crypto);
    if (!context.m_credentials) {
        return SecurityContextError::MissingCredentials;
    }

    context.m_certificate_cache = std::make_unique<CertificateCache>(crypto);

    context.m_signature_verifier = dependencies.signature_verifier.resolve(crypto);
    if (!context.m_signature_verifier) {
        return SecurityContextError::MissingSignatureVerifier;
    }

    const Components components { dependencies.runtime, dependencies.positioning, crypto,
        *context.m_signature_verifier, *context.m_trust_anchors, *context.m_issuers, *context.m_revocations,
        *context.m_location_checker, *context.m_certificate_cache };

    context.m_chain_validator = dependencies.chain_validator.resolve(components);
    if (!context.m_chain_validator) {
        return SecurityContextError::MissingChainValidator;
    }

    context.m_validator = dependencies.validator.resolve(components, *context.m_chain_validator);
    if (!context.m_validator) {
        return SecurityContextError::MissingCertificateValidator;
    }

    context.m_own_signature_verifier = dependencies.own_signature_verifier.resolve(crypto);
    if (!context.m_own_signature_verifier) {
        return SecurityContextError::MissingSignatureVerifier;
    }
    context.m_own_chain_validator = std::make_unique<DefaultChainValidator>(crypto,
        *context.m_own_signature_verifier, *context.m_trust_anchors, *context.m_issuers, *context.m_revocations);
    context.m_sign_validator = dependencies.sign_validator.resolve(components, *context.m_own_chain_validator);
    if (!context.m_sign_validator) {
        return SecurityContextError::MissingSignValidator;
    }

    context.m_sign_header_policy = dependencies.sign_header_policy.resolve(components);
    if (!context.m_sign_header_policy) {
        return SecurityContextError::MissingSignHeaderPolicy;
    }

    std::unique_ptr<SignService> sign_service { new SecurityModuleSignService(
        *context.m_module, crypto, *context.m_credentials, *context.m_sign_header_policy, *context.m_sign_validator) };
    std::unique_ptr<CryptoProviderVerifyService> verify_service { new CryptoProviderVerifyService(
        dependencies.runtime, crypto, dependencies.positioning) };
    verify_service->use_certificate_cache(context.m_certificate_cache.get());
    verify_service->use_certificate_validator(context.m_validator.get());
    verify_service->use_sign_header_policy(context.m_sign_header_policy.get());
    context.m_entity.reset(new DelegatingSecurityEntity(std::move(sign_service), std::move(verify_service)));

    return context;
}

EncapConfirm SecurityContext::encapsulate_packet(EncapRequest&& request)
{
    return m_entity->encapsulate_packet(std::move(request));
}

DecapConfirm SecurityContext::decapsulate_packet(DecapRequest&& request)
{
    return m_entity->decapsulate_packet(std::move(request));
}

CryptoProvider& SecurityContext::crypto()
{
    return *m_crypto;
}

SecurityModule& SecurityContext::security_module()
{
    return *m_module;
}

TrustStore& SecurityContext::trust_anchors()
{
    return *m_trust_anchors;
}

IssuerStore& SecurityContext::issuers()
{
    return *m_issuers;
}

CertificateCache& SecurityContext::certificate_cache()
{
    return *m_certificate_cache;
}

CredentialProvider& SecurityContext::credentials()
{
    return *m_credentials;
}

} // namespace v3
} // namespace security
} // namespace vanetza
