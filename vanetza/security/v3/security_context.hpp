#pragma once
#include <vanetza/common/expected.hpp>
#include <vanetza/di/dependency.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_entity.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/credential_provider.hpp>
#include <vanetza/security/v3/issuer_signature_verifier.hpp>
#include <vanetza/security/v3/issuer_store.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/sign_header_policy.hpp>
#include <vanetza/security/v3/trust_store.hpp>
#include <memory>
#include <system_error>

namespace vanetza
{

class PositionProvider;
class Runtime;

namespace security
{
namespace v3
{

class CertificateCache;

/**
 * Reasons why a security context cannot be created
 */
enum class SecurityContextError
{
    MissingCryptoProvider = 1,
    MissingSecurityModule,
    MissingTrustStore,
    MissingIssuerStore,
    MissingRevocationLookup,
    MissingLocationChecker,
    MissingCredentials,
    MissingSignatureVerifier,
    MissingChainValidator,
    MissingCertificateValidator,
    MissingSignValidator,
    MissingSignHeaderPolicy,
};

const std::error_category& security_context_category() noexcept;
std::error_code make_error_code(SecurityContextError) noexcept;

/**
 * Security entity owning and wiring the services of IEEE 1609.2 / TS 103 097 secured messages
 *
 * Messages are verified up to a trusted Root CA by default, deviations require replacing components explicitly,
 * e.g. a NullChainValidator for stations without provisioned trust material.
 *
 * Certificates enter the context's certificate cache only if their chain has been authenticated by its chain validator
 * or if they are trusted explicitly, e.g. the station's own chain. The default chain validator relies on this.
 * Own tickets are checked when signing, their chain has to be trusted. By default, the signatures of the own chain are
 * not verified again since they are checked when provisioned.
 */
class SecurityContext : public SecurityEntity
{
public:
    // components available to factories of validators and sign header policy
    struct Components
    {
        const Runtime& runtime;
        PositionProvider& positioning;
        CryptoProvider& crypto;
        const IssuerSignatureVerifier& signature_verifier;
        const TrustStore& trust_anchors;
        const IssuerLookup& issuers;
        const RevocationLookup& revocations;
        const LocationChecker& location_checker;
        CertificateCache& certificate_cache;
    };

    // dependencies of the context, bound to standard compliant defaults except for credentials
    struct Dependencies
    {
        Dependencies(const Runtime& runtime, PositionProvider& positioning);

        // application services used by the context, they have to outlive it
        const Runtime& runtime;
        PositionProvider& positioning;

        // credentials have to use the context's security module and crypto provider
        di::Dependency<CredentialProvider, SecurityModule&, CryptoProvider&> credentials;

        di::Dependency<CryptoProvider> crypto { &default_crypto_provider };
        di::Dependency<SecurityModule> module { &default_security_module };
        di::Dependency<TrustStore, CryptoProvider&> trust_anchors { &default_trust_store };
        di::Dependency<IssuerStore, CryptoProvider&> issuers { &default_issuer_store };
        di::Dependency<RevocationLookup> revocations { &default_revocation_lookup };
        di::Dependency<LocationChecker> location_checker { &default_location_checker };
        di::Dependency<IssuerSignatureVerifier, CryptoProvider&> signature_verifier { &default_signature_verifier };
        di::Dependency<ChainValidator, const Components&> chain_validator { &default_chain_validator };
        di::Dependency<CertificateValidator, const Components&, const ChainValidator&> validator {
            &default_certificate_validator };
        // verifier of the own chain's signatures when signing, they are checked when provisioned by default
        di::Dependency<IssuerSignatureVerifier, CryptoProvider&> own_signature_verifier {
            &default_own_signature_verifier };
        // validator of own tickets when signing, its chain validator verifies by the own signature verifier
        di::Dependency<CertificateValidator, const Components&, const ChainValidator&> sign_validator {
            &default_certificate_validator };
        di::Dependency<SignHeaderPolicy, const Components&> sign_header_policy { &default_sign_header_policy };
    };

    static std::unique_ptr<CryptoProvider> default_crypto_provider(); ///< built-in crypto provider
    static std::unique_ptr<SecurityModule> default_security_module(); ///< built-in security module
    static std::unique_ptr<TrustStore> default_trust_store(CryptoProvider&); ///< empty in-memory store
    static std::unique_ptr<IssuerStore> default_issuer_store(CryptoProvider&); ///< empty in-memory store
    static std::unique_ptr<RevocationLookup> default_revocation_lookup(); ///< nothing is revoked
    static std::unique_ptr<DefaultLocationChecker> default_location_checker(); ///< with embedded countries
    static std::unique_ptr<IssuerSignatureVerifier> default_signature_verifier(CryptoProvider&); ///< ECDSA verification
    static std::unique_ptr<IssuerSignatureVerifier> default_own_signature_verifier(CryptoProvider&); ///< accepts any
    static std::unique_ptr<DefaultChainValidator> default_chain_validator(const Components&); ///< uses the cache
    static std::unique_ptr<DefaultCertificateValidator> default_certificate_validator(
        const Components&, const ChainValidator&);
    static std::unique_ptr<SignHeaderPolicy> default_sign_header_policy(const Components&);

    /**
     * Create context from its dependencies
     * \return context or SecurityContextError naming a dependency which is unbound or cannot be created
     */
    static expected<SecurityContext> create(const Dependencies& dependencies);

    SecurityContext(SecurityContext&&) noexcept;
    SecurityContext& operator=(SecurityContext&&) noexcept;
    ~SecurityContext() override;

    EncapConfirm encapsulate_packet(EncapRequest&& request) override;
    DecapConfirm decapsulate_packet(DecapRequest&& request) override;

    CryptoProvider& crypto();
    SecurityModule& security_module();
    TrustStore& trust_anchors();
    IssuerStore& issuers();
    CertificateCache& certificate_cache();
    CredentialProvider& credentials();

private:
    SecurityContext();

    di::Injected<CryptoProvider> m_crypto;
    di::Injected<SecurityModule> m_module;
    di::Injected<TrustStore> m_trust_anchors;
    di::Injected<IssuerStore> m_issuers;
    di::Injected<RevocationLookup> m_revocations;
    di::Injected<LocationChecker> m_location_checker;
    di::Injected<CredentialProvider> m_credentials;
    std::unique_ptr<CertificateCache> m_certificate_cache;
    di::Injected<IssuerSignatureVerifier> m_signature_verifier;
    di::Injected<ChainValidator> m_chain_validator;
    di::Injected<CertificateValidator> m_validator;
    di::Injected<IssuerSignatureVerifier> m_own_signature_verifier;
    std::unique_ptr<DefaultChainValidator> m_own_chain_validator;
    di::Injected<CertificateValidator> m_sign_validator;
    di::Injected<SignHeaderPolicy> m_sign_header_policy;
    std::unique_ptr<SecurityEntity> m_entity; ///< refers to the components above
};

} // namespace v3
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::v3::SecurityContextError> : true_type {};

} // namespace std
