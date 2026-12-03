#include "certificate_validation_v3.hpp"
#include <vanetza/security/pqc/fndsa512.hpp>
#include <vanetza/security/pqc/hybrid_signature_verifier.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <boost/program_options.hpp>
#include <stdexcept>

namespace po = boost::program_options;

namespace
{

class HybridCertificateValidationV3 : public CertificateValidationV3
{
public:
    HybridCertificateValidationV3(
        const vanetza::Runtime& runtime, vanetza::security::CryptoProvider& crypto,
        vanetza::PositionProvider& positioning, const vanetza::security::v3::LocationChecker& location_checker) :
        m_pqc_backend(vanetza::security::pqc::create_fndsa512_backend()),
        m_issuer_lookup(crypto),
        m_trust_store(crypto),
        m_signature_verifier(crypto, *m_pqc_backend,
            vanetza::security::pqc::HybridSignatureVerifier::Policy::HybridIfPresent),
        m_chain_validator(crypto, m_signature_verifier, m_trust_store, m_issuer_lookup, m_revocations),
        m_certificate_validator(m_chain_validator)
    {
        m_certificate_validator.use_runtime(&runtime);
        m_certificate_validator.use_position_provider(&positioning);
        m_certificate_validator.use_location_checker(&location_checker);
    }

    vanetza::security::v3::CertificateValidator& validator() override
    {
        return m_certificate_validator;
    }

    void add_chain_certificate(const vanetza::security::v3::Certificate& certificate) override
    {
        if (m_issuer_lookup.insert(certificate)) {
            throw std::invalid_argument(
                "V3 certificate chain contains a certificate that cannot act as an issuer");
        }
        if (certificate.issuer_is_self() && m_trust_store.insert(certificate)) {
            throw std::invalid_argument(
                "V3 certificate chain contains a root certificate that cannot act as trust anchor");
        }
    }

private:
    std::unique_ptr<vanetza::security::pqc::Backend> m_pqc_backend;
    vanetza::security::v3::IssuerMemoryStore m_issuer_lookup;
    vanetza::security::v3::TrustMemoryStore m_trust_store;
    vanetza::security::v3::RevocationMemoryLookup m_revocations;
    vanetza::security::pqc::HybridSignatureVerifier m_signature_verifier;
    vanetza::security::v3::DefaultChainValidator m_chain_validator;
    vanetza::security::v3::DefaultCertificateValidator m_certificate_validator;
};

} // namespace

std::unique_ptr<CertificateValidationV3> create_certificate_validation_v3(
    const po::variables_map& options, const vanetza::Runtime& runtime,
    vanetza::security::CryptoProvider& crypto, vanetza::PositionProvider& positioning,
    const vanetza::security::v3::LocationChecker& location_checker)
{
    if (!options["enable-pqc-verification"].as<bool>()) {
        return create_default_certificate_validation_v3(runtime, crypto, positioning, location_checker);
    }
    if (!options.count("certificate") || !options.count("certificate-chain")) {
        throw std::invalid_argument(
            "--enable-pqc-verification requires --certificate, --certificate-key, "
            "and a trusted --certificate-chain");
    }

    return std::make_unique<HybridCertificateValidationV3>(
        runtime, crypto, positioning, location_checker);
}

void add_certificate_validation_v3_options(po::options_description& options)
{
    options.add_options()
        ("enable-pqc-verification", po::bool_switch()->default_value(false),
            "Verify hybrid PQC certificate signatures in an external V3 chain.");
}
