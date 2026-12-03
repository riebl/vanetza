#pragma once
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/v3/location_checker.hpp>

namespace vanetza
{

// forward declarations
class PositionProvider;
class Runtime;

namespace security
{
namespace v3
{

// forward declarations
class CertificateView;
class ChainValidator;

class CertificateValidator
{
public:
    enum class Verdict
    {
        Unknown,
        Valid,
        Expired,
        Revoked,
        Untrusted,
        InconsistentChain,
        OutsideRegion,
        InsufficientPermission,
        Misconfiguration,
        InvalidSignature, // issuer's signature of a certificate is invalid
        MissingSignature, // certificate carries no signature
        UnsupportedSignature, // certificate's signature is of an unsupported kind
        NonCanonicalCertificate, // certificate or its issuer has no canonical encoding
        UnusableIssuerKey, // issuer's verification key cannot be used
    };

    /**
     * Check if a certificate can be used for signing a message
     * \param certificate pre-validated AT certificate
     * \param app ITS-AID of the message to be signed
     */
    virtual Verdict valid_for_signing(const CertificateView& certificate, ItsAid app) = 0;

    virtual ~CertificateValidator() = default;
};

/**
 * Checks permissions, validity period and region of a certificate, its chain is validated by a ChainValidator
 */
class DefaultCertificateValidator : public CertificateValidator
{
public:
    /**
     * \param chain validator of the certificate's chain of issuers
     */
    explicit DefaultCertificateValidator(const ChainValidator& chain);

    Verdict valid_for_signing(const CertificateView&, ItsAid) override;

    void use_runtime(const Runtime* runtime);
    void use_position_provider(PositionProvider* provider);
    void use_location_checker(const LocationChecker* checker);

    void disable_time_checks(bool flag);
    void disable_location_checks(bool flag);

private:
    const ChainValidator& m_chain;
    const Runtime* m_runtime = nullptr;
    PositionProvider* m_position_provider = nullptr;
    const LocationChecker* m_location_checker = nullptr;
    bool m_disable_time_checks = false;
    bool m_disable_location_checks = false;
};

class NullCertificateValidator : public CertificateValidator
{
public:
    Verdict valid_for_signing(const CertificateView&, ItsAid) override
    {
        return Verdict::Valid;
    }
};

} // namespace v3
} // namespace security
} // namespace vanetza
