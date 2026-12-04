#pragma once
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/issuer_signature_verifier.hpp>
#include <memory>

namespace vanetza
{
namespace security
{

// forward declaration
class CryptoProvider;

namespace v3
{

// forward declarations
class CertificateCache;
class CertificateView;
class IssuerLookup;
class RevocationLookup;
class TrustStore;

/**
 * Validates the chain of issuers of a certificate up to a trust anchor
 */
class ChainValidator
{
public:
    using Verdict = CertificateValidator::Verdict;

    struct Result
    {
        Verdict verdict = Verdict::Unknown;

        // certificate defining the inherited validity region, nullptr for an own region or worldwide validity
        std::shared_ptr<const CertificateView> region_certificate;
    };

    virtual ~ChainValidator() = default;

    /**
     * \param certificate certificate whose chain is validated
     * \param its_aid application the certificate is used for
     * \return verdict and inherited validity region
     */
    virtual Result validate_chain(const CertificateView& certificate, ItsAid its_aid) const = 0;
};

/**
 * Chain validation of IEEE 1609.2 clause 5.1 up to a trust anchor
 *
 * Each issued certificate of the chain is checked for consistency with its issuer, revocation and its issuer's
 * signature. The chain ends at the first certificate of the trust store, i.e. a trusted Root CA or any other trusted
 * CA (TS 102 941 clause 7.1). Trust anchors are trusted by provisioning, i.e. their signatures are not verified.
 * Issuers of a trusted CA are only consulted for its revocation and inherited validity region.
 */
class DefaultChainValidator : public ChainValidator
{
public:
    DefaultChainValidator(CryptoProvider&, const IssuerSignatureVerifier& signature_verifier,
        const TrustStore& trust_anchors, const IssuerLookup& issuers, const RevocationLookup& revocations);

    // chains of certificates in this cache are assumed to be authenticated, their signatures are not verified again
    void use_certificate_cache(const CertificateCache* cache);

    // region consistency with issuers, e.g. for identified regions which cannot be compared
    void disable_region_consistency_checks(bool flag);

    Result validate_chain(const CertificateView& certificate, ItsAid its_aid) const override;

protected:
    /**
     * Check consistency of a certificate with its issuer (IEEE 1609.2 clause 5.1.2.4)
     * \param issuer_region certificate defining the issuer's validity region, nullptr if valid worldwide
     */
    virtual bool is_consistent(const CertificateView& subject, const CertificateView& issuer,
        const CertificateView* issuer_region, ItsAid its_aid) const;

private:
    Result validate_chain(const CertificateView& subject, ItsAid its_aid, bool authenticated, int depth) const;
    Result validate_anchor(const CertificateView& anchor, const HashedId8& anchor_digest) const;
    std::shared_ptr<const CertificateView> inherited_region(const CertificateView& certificate, int depth) const;

    CryptoProvider& m_crypto;
    const IssuerSignatureVerifier& m_signature_verifier;
    const TrustStore& m_trust_anchors;
    const IssuerLookup& m_issuers;
    const RevocationLookup& m_revocations;
    const CertificateCache* m_certificate_cache = nullptr;
    bool m_disable_region_consistency_checks = false;
};

/**
 * Chain validator accepting any chain, e.g. for stations without provisioned trust material
 */
class NullChainValidator : public ChainValidator
{
public:
    Result validate_chain(const CertificateView&, ItsAid) const override
    {
        return { Verdict::Valid, nullptr };
    }
};

} // namespace v3
} // namespace security
} // namespace vanetza
