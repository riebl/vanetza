#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/certificate_cache.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/issuer_lookup.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <vanetza/security/v3/trust_store.hpp>
#include <cstdint>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

// C-ITS chains are AT -> AA -> RCA (depth 3). The bound is defense against IssuerLookup cycles.
constexpr int max_chain_depth = 8;

bool check_time_consistency(const CertificateView& subject, const CertificateView& issuer)
{
    const auto subject_time = subject.get_start_and_end_validity();
    const auto issuer_time = issuer.get_start_and_end_validity();
    return issuer_time.start_validity <= subject_time.start_validity &&
        issuer_time.end_validity >= subject_time.end_validity;
}

bool check_permission_consistency(const CertificateView& subject, const CertificateView& issuer, ItsAid its_aid)
{
    if (subject.is_ca_certificate() && !subject.is_allowed_to_issue(its_aid)) {
        return false;
    } else if (subject.is_at_certificate() && !subject.valid_for_application(its_aid)) {
        return false;
    }

    return issuer.is_allowed_to_issue(its_aid);
}

bool check_assurance_consistency(const CertificateView& subject, const CertificateView& issuer)
{
    const auto subject_assurance = subject.assurance_level();
    const auto issuer_assurance = issuer.assurance_level();
    if (!subject_assurance) {
        return true;
    } else if (!issuer_assurance) {
        return false;
    }

    const auto subject_value = *subject_assurance;
    const auto issuer_value = *issuer_assurance;
    const std::uint8_t subject_level = (subject_value >> 5) & 0x07;
    const std::uint8_t issuer_level = (issuer_value >> 5) & 0x07;
    const std::uint8_t subject_confidence = (subject_value >> 2) & 0x07;
    const std::uint8_t issuer_confidence = (issuer_value >> 2) & 0x07;

    return subject_level < issuer_level ||
        (subject_level == issuer_level && subject_confidence <= issuer_confidence);
}

// subject's own region lies within the issuer's validity region (nullptr if valid worldwide)
bool check_region_consistency(const CertificateView& subject, const CertificateView* issuer_region)
{
    // a subject without own region inherits the issuer's validity region (IEEE 1609.2 clause 6.4.8)
    return !subject.has_region_restriction() || !issuer_region || subject.region_is_within(*issuer_region);
}

} // namespace

DefaultChainValidator::DefaultChainValidator(CryptoProvider& crypto, const IssuerSignatureVerifier& signature_verifier,
    const TrustStore& trust_anchors, const IssuerLookup& issuers, const RevocationLookup& revocations) :
    m_crypto(crypto), m_signature_verifier(signature_verifier), m_trust_anchors(trust_anchors), m_issuers(issuers),
    m_revocations(revocations)
{
}

void DefaultChainValidator::use_certificate_cache(const CertificateCache* cache)
{
    m_certificate_cache = cache;
}

void DefaultChainValidator::disable_region_consistency_checks(bool flag)
{
    m_disable_region_consistency_checks = flag;
}

auto DefaultChainValidator::validate_chain(const CertificateView& certificate, ItsAid its_aid) const -> Result
{
    return validate_chain(certificate, its_aid, false, 0);
}

auto DefaultChainValidator::validate_chain(
    const CertificateView& subject, ItsAid its_aid, bool authenticated, int depth) const -> Result
{
    const auto subject_digest = subject.calculate_digest(m_crypto);
    if (!subject_digest) {
        return { Verdict::Untrusted, nullptr };
    } else if (m_trust_anchors.contains(*subject_digest)) {
        return validate_anchor(subject, *subject_digest);
    } else if (subject.issuer_is_self()) {
        return { Verdict::Untrusted, nullptr };
    }

    const auto issuer_digest = subject.issuer_digest();
    if (depth >= max_chain_depth || !issuer_digest) {
        return { Verdict::Untrusted, nullptr };
    }
    const std::shared_ptr<const CertificateView> issuer = m_issuers.find_issuer(*issuer_digest);
    if (!issuer) {
        return { Verdict::Untrusted, nullptr };
    }

    // signatures are verified once the chain above is valid
    authenticated = authenticated || (m_certificate_cache && m_certificate_cache->lookup(*subject_digest));
    const Result issuer_result = validate_chain(*issuer, its_aid, authenticated, depth + 1);
    if (issuer_result.verdict != Verdict::Valid) {
        return issuer_result;
    }

    std::shared_ptr<const CertificateView> issuer_region =
        issuer->has_region_restriction() ? issuer : issuer_result.region_certificate;
    Verdict verdict = Verdict::Valid;
    if (!is_consistent(subject, *issuer, issuer_region.get(), its_aid)) {
        verdict = Verdict::InconsistentChain;
    } else if (m_revocations.is_revoked(*issuer_digest, *subject_digest)) {
        verdict = Verdict::Revoked;
    } else if (!authenticated) {
        verdict = m_signature_verifier.verify(subject, *issuer);
    }

    if (verdict != Verdict::Valid || subject.has_region_restriction()) {
        issuer_region.reset();
    }
    return { verdict, std::move(issuer_region) };
}

auto DefaultChainValidator::validate_anchor(const CertificateView& anchor, const HashedId8& anchor_digest) const
    -> Result
{
    const auto issuer_digest = anchor.issuer_digest();
    if (anchor.issuer_is_self() || !issuer_digest) {
        // Root CAs without own region are valid worldwide (IEEE 1609.2 clause 6.4.8)
        return { Verdict::Valid, nullptr };
    } else if (m_revocations.is_revoked(*issuer_digest, anchor_digest)) {
        return { Verdict::Revoked, nullptr };
    } else if (anchor.has_region_restriction()) {
        return { Verdict::Valid, nullptr };
    } else {
        return { Verdict::Valid, inherited_region(anchor, 0) };
    }
}

// certificate defining the region inherited from known issuers, nullptr if worldwide or issuers are unknown
std::shared_ptr<const CertificateView> DefaultChainValidator::inherited_region(
    const CertificateView& certificate, int depth) const
{
    const auto issuer_digest = certificate.issuer_digest();
    if (depth >= max_chain_depth || certificate.issuer_is_self() || !issuer_digest) {
        return nullptr;
    }
    const std::shared_ptr<const CertificateView> issuer = m_issuers.find_issuer(*issuer_digest);
    if (!issuer || issuer->has_region_restriction()) {
        return issuer;
    }
    return inherited_region(*issuer, depth + 1);
}

bool DefaultChainValidator::is_consistent(const CertificateView& subject, const CertificateView& issuer,
    const CertificateView* issuer_region, ItsAid its_aid) const
{
    return check_time_consistency(subject, issuer) && check_permission_consistency(subject, issuer, its_aid) &&
        check_assurance_consistency(subject, issuer) &&
        (m_disable_region_consistency_checks || check_region_consistency(subject, issuer_region));
}

} // namespace v3
} // namespace security
} // namespace vanetza
