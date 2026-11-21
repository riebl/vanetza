#include "vanetza/asn1/asn1c_error.hpp"
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/v3/asn1_conversions.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/distance.hpp>
#include <vanetza/security/v3/geometry.hpp>
#include <boost/optional/optional.hpp>
#include <cassert>
#include <cstdlib>
#include <cstring>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{
HashAlgorithm digest_hash_algorithm(const asn1::EtsiTs103097Certificate& cert);
bool copy_curve_point(PublicKey& to, const asn1::EccP256CurvePoint& from);
bool copy_curve_point(PublicKey& to, const asn1::EccP384CurvePoint& from);
ByteBuffer fetch_octets(const OCTET_STRING_t& octets);
ByteBuffer get_x_coordinate(const asn1::EccP256CurvePoint& point);
ByteBuffer get_x_coordinate(const asn1::EccP384CurvePoint& point);

bool is_compressed(const Vanetza_Security2_EccP256CurvePoint& point);
bool is_compressed(const Vanetza_Security2_EccP384CurvePoint& point);
bool is_signature_x_only(const Vanetza_Security2_Signature_t& sig);
bool compress(Vanetza_Security2_EccP256CurvePoint&);
bool compress(Vanetza_Security2_EccP384CurvePoint&);
bool contains_permission(const Vanetza_Security2_SequenceOfPsidSspRange_t& permissions, ItsAid aid);
bool equal(const asn1::TwoDLocation& lhs, const asn1::TwoDLocation& rhs);
bool equal(const asn1::RectangularRegion& lhs, const asn1::RectangularRegion& rhs);
bool equal(const asn1::SequenceOfRectangularRegion& lhs, const asn1::SequenceOfRectangularRegion& rhs);
bool is_within(const asn1::GeographicRegion& inner, const asn1::CircularRegion& outer);
bool is_within(const asn1::GeographicRegion& inner, const asn1::SequenceOfRectangularRegion& outer);
bool is_within(const asn1::GeographicRegion& inner, const asn1::PolygonalRegion& outer);
bool is_within(const asn1::GeographicRegion& inner, const asn1::GeographicRegion& outer);
bool make_x_only(Vanetza_Security2_EccP256CurvePoint&);
bool make_x_only(Vanetza_Security2_EccP384CurvePoint&);
bool make_signature_x_only(Vanetza_Security2_Signature_t& sig);

// duration of validity, a year is 31556952 s (IEEE 1609.2 clause 6.4.16), zero for unknown units
Clock::duration validity_duration(const Vanetza_Security2_Duration_t& duration)
{
    switch (duration.present) {
        case Vanetza_Security2_Duration_PR_microseconds:
            return std::chrono::microseconds(duration.choice.microseconds);
        case Vanetza_Security2_Duration_PR_milliseconds:
            return std::chrono::milliseconds(duration.choice.milliseconds);
        case Vanetza_Security2_Duration_PR_seconds:
            return std::chrono::seconds(duration.choice.seconds);
        case Vanetza_Security2_Duration_PR_minutes:
            return std::chrono::minutes(duration.choice.minutes);
        case Vanetza_Security2_Duration_PR_hours:
            return std::chrono::hours(duration.choice.hours);
        case Vanetza_Security2_Duration_PR_sixtyHours:
            return std::chrono::hours(60) * duration.choice.sixtyHours;
        case Vanetza_Security2_Duration_PR_years:
            return std::chrono::seconds(31556952) * duration.choice.years;
        default:
            return Clock::duration::zero();
    }
}

} // namespace

CertificateView::CertificateView(const asn1::EtsiTs103097Certificate* cert) :
    m_cert(cert)
{
}

Certificate::Certificate() :
    Wrapper(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate),
    CertificateView { content() }
{
    assert(CertificateView::m_cert == Wrapper::m_struct);
}

Certificate::Certificate(const asn1::EtsiTs103097Certificate& cert) :
    Wrapper(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, &cert),
    CertificateView { content() }
{
    assert(CertificateView::m_cert == Wrapper::m_struct);
}

Certificate::Certificate(const Certificate& other) :
    Wrapper(other), CertificateView(content())
{
    assert(CertificateView::m_cert == Wrapper::m_struct);
}

Certificate& Certificate::operator=(const Certificate& other)
{
    Wrapper::operator=(other);
    CertificateView::m_cert = content();
    assert(CertificateView::m_cert == Wrapper::m_struct);
    return *this;
}

Certificate::Certificate(Certificate&& other) noexcept :
    Wrapper(std::move(other)), CertificateView(content())
{
    assert(CertificateView::m_cert == Wrapper::m_struct);
}

Certificate& Certificate::operator=(Certificate&& other) noexcept
{
    Wrapper::operator=(std::move(other));
    CertificateView::m_cert = content();
    assert(CertificateView::m_cert == Wrapper::m_struct);
    return *this;
}

boost::optional<HashedId8> CertificateView::calculate_digest(CryptoProvider& crypto) const
{
    return m_cert ? v3::calculate_digest(crypto, *m_cert) : boost::none;
}

boost::optional<HashedId8> CertificateView::calculate_digest() const
{
    return m_cert ? v3::calculate_digest(*m_cert) : boost::none;
}

KeyType CertificateView::get_verification_key_type() const
{
    return m_cert ? v3::get_verification_key_type(*m_cert) : KeyType::Unspecified;
}

boost::optional<PublicKey> CertificateView::get_public_key() const
{
    return m_cert ? v3::get_public_key(*m_cert) : boost::none;
}

boost::optional<PublicKey> CertificateView::get_public_encryption_key() const
{
    return m_cert ? v3::get_public_encryption_key(*m_cert) : boost::none;
}

bool CertificateView::valid_at_location(const PositionFix& location, const LocationChecker* lc) const
{
    return m_cert ? lc ? lc->valid_at_location(*m_cert, location) : false :  false;
}

bool CertificateView::valid_at_timepoint(const Clock::time_point& timepoint) const
{
    return m_cert ? v3::valid_at_timepoint(*m_cert, timepoint) : false;
}

Clock::time_point CertificateView::valid_since() const
{
    return m_cert ? v3::valid_since(*m_cert) : Clock::time_point {};
}

Clock::time_point CertificateView::valid_until() const
{
    return m_cert ? v3::valid_until(*m_cert) : Clock::time_point {};
}

std::string CertificateView::name() const
{
    return m_cert ? v3::get_name(*m_cert) : std::string {};
}

CertificateRole CertificateView::role() const
{
    return m_cert ? v3::certificate_role(*m_cert) : CertificateRole::Unknown;
}

bool valid_at_timepoint(const asn1::EtsiTs103097Certificate& cert, const Clock::time_point& timepoint)
{
    // an unknown duration yields an empty range, i.e. the certificate is never valid
    return timepoint >= valid_since(cert) && timepoint < valid_until(cert);
}

Clock::time_point valid_since(const asn1::EtsiTs103097Certificate& cert)
{
    return Clock::time_point { std::chrono::seconds(cert.toBeSigned.validityPeriod.start) };
}

Clock::time_point valid_until(const asn1::EtsiTs103097Certificate& cert)
{
    return valid_since(cert) + validity_duration(cert.toBeSigned.validityPeriod.duration);
}

std::string get_name(const asn1::EtsiTs103097Certificate& cert)
{
    std::string name;
    if (cert.toBeSigned.id.present == Vanetza_Security2_CertificateId_PR_name) {
        const UTF8String_t& hostname = cert.toBeSigned.id.choice.name;
        name.assign(hostname.buf, hostname.buf + hostname.size);
    }
    return name;
}

CertificateRole certificate_role(const asn1::EtsiTs103097Certificate& cert)
{
    const auto& tbs = cert.toBeSigned;
    const bool self_issued = cert.issuer.present == Vanetza_Security2_IssuerIdentifier_PR_self;
    const bool can_issue = tbs.certIssuePermissions && tbs.certIssuePermissions->list.count > 0;

    if (self_issued) {
        if (can_issue && valid_for_application(cert, aid::CTL) && valid_for_application(cert, aid::CRL)) {
            return CertificateRole::RootCa;
        } else if (!can_issue && valid_for_application(cert, aid::CTL)) {
            return CertificateRole::TrustListManager;
        } else {
            return CertificateRole::Unknown;
        }
    } else if (can_issue) {
        // TS 102 941 Table 1: EA issues enrolment credentials (SCR), AA issues authorization tickets
        return CertificateView { &cert }.is_allowed_to_issue(aid::SCR) ?
            CertificateRole::EnrolmentAuthority : CertificateRole::AuthorizationAuthority;
    }

    switch (tbs.id.present) {
        case Vanetza_Security2_CertificateId_PR_name:
            return CertificateRole::EnrolmentCredential;
        case Vanetza_Security2_CertificateId_PR_none:
            return CertificateRole::AuthorizationTicket;
        default:
            return CertificateRole::Unknown;
    }
}

bool CertificateView::valid_for_application(ItsAid aid) const
{
    return m_cert ? v3::valid_for_application(*m_cert, aid) : false;
}

bool CertificateView::is_allowed_to_issue(ItsAid aid) const
{
    if (!m_cert) {
        return false;
    }

    if (const auto* seq = m_cert->toBeSigned.certIssuePermissions) {
        for (int i = 0; i < seq->list.count; ++i) {
            const auto* group = seq->list.array[i];
            if (!group) {
                continue;
            }

            const auto& subject_permissions = group->subjectPermissions;
            if (subject_permissions.present == Vanetza_Security2_SubjectPermissions_PR_all) {
                return true;
            } else if (
                    subject_permissions.present == Vanetza_Security2_SubjectPermissions_PR_explicit &&
                    contains_permission(subject_permissions.choice.Explicit, aid)) {
                return true;
            }
        }
    }

    return false;
}

boost::optional<std::uint8_t> CertificateView::assurance_level() const
{
    if (!m_cert || !m_cert->toBeSigned.assuranceLevel || m_cert->toBeSigned.assuranceLevel->size < 1) {
        return boost::none;
    }

    return m_cert->toBeSigned.assuranceLevel->buf[0];
}

bool CertificateView::region_is_within(const CertificateView& issuer) const
{
    if (!m_cert || !issuer.m_cert) {
        return false;
    }

    const auto* issuer_region = issuer.m_cert->toBeSigned.region;
    const auto* subject_region = m_cert->toBeSigned.region;
    if (!issuer_region) {
        return true;
    } else if (!subject_region) {
        return false;
    } else {
        return is_within(*subject_region, *issuer_region);
    }
}

bool valid_for_application(const asn1::EtsiTs103097Certificate& cert, ItsAid aid)
{
    const asn1::SequenceOfPsidSsp* permissions = cert.toBeSigned.appPermissions;
    if (permissions) {
        for (int i = 0; i < permissions->list.count; ++i) {
            if (permissions->list.array[i]->psid == aid) {
                return true;
            }
        }
    }

    // only explicitly allowed applications are valid
    return false;
}

boost::optional<HashedId8> CertificateView::issuer_digest() const
{
    boost::optional<HashedId8> digest;
    if (m_cert != nullptr) {
        switch (m_cert->issuer.present)
        {
            case Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest:
                digest = create_hashed_id8(m_cert->issuer.choice.sha256AndDigest);
                break;
            case Vanetza_Security2_IssuerIdentifier_PR_sha384AndDigest:
                digest = create_hashed_id8(m_cert->issuer.choice.sha384AndDigest);
                break;
            default:
                break;
        }
    }
    return digest;
}

bool CertificateView::issuer_is_self() const
{
    return m_cert->issuer.present == Vanetza_Security2_IssuerIdentifier_PR_self;
}

bool CertificateView::has_region_restriction() const
{
    return m_cert ? m_cert->toBeSigned.region != nullptr : false;
}

bool CertificateView::is_ca_certificate() const
{
    return m_cert && m_cert->toBeSigned.certIssuePermissions != nullptr;
}

bool CertificateView::is_at_certificate() const
{
    return m_cert && m_cert->toBeSigned.certIssuePermissions == nullptr && m_cert->toBeSigned.appPermissions != nullptr;
}

bool CertificateView::is_canonical() const
{
    return m_cert ? v3::is_canonical(*m_cert) : false;
}

StartAndEndValidity CertificateView::get_start_and_end_validity() const
{
    StartAndEndValidity start_and_end;
    start_and_end.start_validity = Time32(m_cert->toBeSigned.validityPeriod.start);
    // conversion to unsigned Time32 wraps around for durations beyond its range
    const auto duration = std::chrono::duration_cast<std::chrono::seconds>(validity_duration(m_cert->toBeSigned.validityPeriod.duration));
    start_and_end.end_validity = start_and_end.start_validity + static_cast<Time32>(duration.count());
    return start_and_end;
}

bool is_canonical(const asn1::EtsiTs103097Certificate& cert)
{
    bool compressed_point = true;
    const Vanetza_Security2_VerificationKeyIndicator& indicator = cert.toBeSigned.verifyKeyIndicator;
    if (indicator.present == Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey) {
        const Vanetza_Security2_PublicVerificationKey& pubkey = indicator.choice.verificationKey;
        switch (pubkey.present) {
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256:
                compressed_point = is_compressed(pubkey.choice.ecdsaNistP256);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1:
                compressed_point = is_compressed(pubkey.choice.ecdsaBrainpoolP256r1);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1:
                compressed_point = is_compressed(pubkey.choice.ecdsaBrainpoolP384r1);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP384:
                compressed_point = is_compressed(pubkey.choice.ecdsaNistP384);
                break;
            default:
                // not permitted by TS 103 097, e.g. ecsigSm2
                compressed_point = false;
                break;
        }
    } else if (indicator.present == Vanetza_Security2_VerificationKeyIndicator_PR_reconstructionValue) {
        compressed_point = is_compressed(indicator.choice.reconstructionValue);
    }

    if (compressed_point && cert.toBeSigned.encryptionKey) {
        const Vanetza_Security2_BasePublicEncryptionKey& pubkey = cert.toBeSigned.encryptionKey->publicKey;
        switch (pubkey.present) {
            case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256:
                compressed_point = is_compressed(pubkey.choice.eciesNistP256);
                break;
            case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesBrainpoolP256r1:
                compressed_point = is_compressed(pubkey.choice.eciesBrainpoolP256r1);
                break;
            default:
                // not permitted by TS 103 097, e.g. ecencSm2
                compressed_point = false;
                break;
        }
    }

    if (!compressed_point) {
        return false;
    } else if (cert.signature && !is_signature_x_only(*cert.signature)) {
        return false;
    } else {
        return true;
    }
}

ByteBuffer CertificateView::encode() const
{
    return m_cert ? asn1::encode_oer(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, m_cert) : ByteBuffer {};
}

ByteBuffer CertificateView::encode(vanetza::asn1::asn1c_error& error) const
{
    error = vanetza::asn1::asn1c_error();
    return m_cert ? asn1::encode_oer(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, m_cert, error) : ByteBuffer {};
}

ByteBuffer Certificate::encode() const
{
    return Wrapper::encode();
}

ByteBuffer Certificate::encode(vanetza::asn1::asn1c_error& error) const
{
    return Wrapper::encode(error);
}

boost::optional<Certificate> CertificateView::canonicalize() const
{
    return m_cert ? v3::canonicalize(*m_cert) : boost::none;
}

boost::optional<ByteBuffer> CertificateView::encode_canonical() const
{
    return m_cert ? v3::encode_canonical(*m_cert) : boost::none;
}

static boost::optional<Certificate> canonicalize(Certificate&& canonical)
{
    bool success = true;

    if (canonical->toBeSigned.verifyKeyIndicator.present == Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey) {
        Vanetza_Security2_PublicVerificationKey& pubkey = canonical->toBeSigned.verifyKeyIndicator.choice.verificationKey;
        switch (pubkey.present) {
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256:
                success &= compress(pubkey.choice.ecdsaNistP256);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1:
                success &= compress(pubkey.choice.ecdsaBrainpoolP256r1);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1:
                success &= compress(pubkey.choice.ecdsaBrainpoolP384r1);
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP384:
                success &= compress(pubkey.choice.ecdsaNistP384);
                break;
            default:
                success = false;
                break;
        }
    } else if (canonical->toBeSigned.verifyKeyIndicator.present == Vanetza_Security2_VerificationKeyIndicator_PR_reconstructionValue) {
        success &= compress(canonical->toBeSigned.verifyKeyIndicator.choice.reconstructionValue);
    }

    if (canonical->toBeSigned.encryptionKey) {
        Vanetza_Security2_BasePublicEncryptionKey& pubkey = canonical->toBeSigned.encryptionKey->publicKey;
        switch (pubkey.present) {
            case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256:
                success &= compress(pubkey.choice.eciesNistP256);
                break;
            case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesBrainpoolP256r1:
                success &= compress(pubkey.choice.eciesBrainpoolP256r1);
                break;
            default:
                success = false;
                break;
        }
    }

    if (canonical->signature) {
        success &= make_signature_x_only(*canonical->signature);
    }

    if (success) {
        assert(is_canonical(*canonical));
        return canonical;
    } else {
        return boost::none;
    }
}

boost::optional<Certificate> canonicalize(const asn1::EtsiTs103097Certificate& cert)
{
    try {
        Certificate copy { cert };
        return canonicalize(std::move(copy));
    } catch (const std::exception&) {
        return boost::none;
    }
}

// OER encoding of a certificate, none if it cannot be encoded
boost::optional<ByteBuffer> encode_for_digest(const asn1::EtsiTs103097Certificate& cert)
{
    asn1::asn1c_error error;
    auto encoded = asn1::encode_oer(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, &cert, error);
    if (!error) {
        return encoded;
    } else {
        // cannot calculate digest of non-encodable certificate
        return boost::none;
    }
}

boost::optional<ByteBuffer> encode_canonical(const asn1::EtsiTs103097Certificate& cert)
{
    if (is_canonical(cert)) {
        return encode_for_digest(cert);
    }
    auto maybe_canonical_cert = canonicalize(cert);
    if (maybe_canonical_cert) {
        return encode_for_digest(*maybe_canonical_cert.value());
    }
    return boost::none;
}

boost::optional<HashedId8> calculate_digest(CryptoProvider& crypto, const asn1::EtsiTs103097Certificate& cert)
{
    const HashAlgorithm hash_algo = digest_hash_algorithm(cert);
    const boost::optional<ByteBuffer> encoded =
        hash_algo != HashAlgorithm::Unspecified ? encode_canonical(cert) : boost::none;
    if (!encoded) {
        return boost::none;
    }

    switch (hash_algo) {
        case HashAlgorithm::SHA256:
            return create_hashed_id8(crypto.calculate_sha256_hash(encoded->data(), encoded->size()));
        case HashAlgorithm::SHA384:
            return create_hashed_id8(crypto.calculate_sha384_hash(encoded->data(), encoded->size()));
        default:
            return boost::none;
    }
}

boost::optional<HashedId8> calculate_digest(const asn1::EtsiTs103097Certificate& cert)
{
    const HashAlgorithm hash_algo = digest_hash_algorithm(cert);
    const boost::optional<ByteBuffer> encoded =
        hash_algo != HashAlgorithm::Unspecified ? encode_canonical(cert) : boost::none;
    if (!encoded) {
        return boost::none;
    }

    switch (hash_algo) {
        case HashAlgorithm::SHA256:
            return create_hashed_id8(calculate_sha256_digest(encoded->data(), encoded->size()));
        case HashAlgorithm::SHA384:
            return create_hashed_id8(calculate_sha384_digest(encoded->data(), encoded->size()));
        default:
            return boost::none;
    }
}

KeyType get_verification_key_type(const asn1::EtsiTs103097Certificate& cert)
{
    KeyType key_type = KeyType::Unspecified;

    if (cert.toBeSigned.verifyKeyIndicator.present == Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey)
    {
        switch (cert.toBeSigned.verifyKeyIndicator.choice.verificationKey.present)
        {
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256:
                key_type = KeyType::NistP256;
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1:
                key_type = KeyType::BrainpoolP256r1;
                break;
            case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1:
                key_type = KeyType::BrainpoolP384r1;
                break;
            default:
                break;
        }
    }

    return key_type;
}

boost::optional<PublicKey> get_public_key(const asn1::EtsiTs103097Certificate& cert)
{
  asn1::VerificationKeyIndicator indicator = cert.toBeSigned.verifyKeyIndicator;
    if (indicator.present != Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey) {
        return boost::none;
    }

    const asn1::PublicVerificationKey& input = cert.toBeSigned.verifyKeyIndicator.choice.verificationKey;
    PublicKey output;
    switch (input.present) {
        case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256:
            output.type = KeyType::NistP256;
            if (copy_curve_point(output, input.choice.ecdsaNistP256)) {
                return output;
            } else {
                return boost::none;
            }
            break;
        case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1:
            output.type = KeyType::BrainpoolP256r1;
            if (copy_curve_point(output, input.choice.ecdsaBrainpoolP256r1)) {
                return output;
            } else {
                return boost::none;
            }
            break;
        case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1:
            output.type = KeyType::BrainpoolP384r1;
            if (copy_curve_point(output, input.choice.ecdsaBrainpoolP384r1)) {
                return output;
            } else {
                return boost::none;
            }
            break;
        default:
            return boost::none;
            break;
    }
}

boost::optional<PublicKey> get_public_encryption_key(const asn1::EtsiTs103097Certificate& cert)
{
    const asn1::PublicEncryptionKey* enc_key = cert.toBeSigned.encryptionKey;
    if (!enc_key || enc_key->supportedSymmAlg != Vanetza_Security2_SymmAlgorithm_aes128Ccm) {
        return boost::none;
    }

    PublicKey output;
    switch (enc_key->publicKey.present) {
        case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesNistP256:
            output.type = KeyType::NistP256;
            if (copy_curve_point(output, enc_key->publicKey.choice.eciesNistP256)) {
                return output;
            } else {
                return boost::none;
            }
            break;
        case Vanetza_Security2_BasePublicEncryptionKey_PR_eciesBrainpoolP256r1:
            output.type = KeyType::BrainpoolP256r1;
            if (copy_curve_point(output, enc_key->publicKey.choice.eciesBrainpoolP256r1)) {
                return output;
            } else {
                return boost::none;
            }
            break;
        default:
            return boost::none;
            break;
    }
}

boost::optional<Signature> get_signature(const asn1::EtsiTs103097Certificate& cert)
{
    if (!cert.signature) {
        return boost::none;
    }

    const asn1::Signature* asn = cert.signature;
    Signature sig;
    switch (asn->present) {
        case Vanetza_Security2_Signature_PR_ecdsaNistP256Signature:
            sig.type = KeyType::NistP256;
            sig.r = get_x_coordinate(asn->choice.ecdsaNistP256Signature.rSig);
            sig.s = fetch_octets(asn->choice.ecdsaNistP256Signature.sSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature:
            sig.type = KeyType::BrainpoolP256r1;
            sig.r = get_x_coordinate(asn->choice.ecdsaBrainpoolP256r1Signature.rSig);
            sig.s = fetch_octets(asn->choice.ecdsaBrainpoolP256r1Signature.sSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature:
            sig.type = KeyType::BrainpoolP384r1;
            sig.r = get_x_coordinate(asn->choice.ecdsaBrainpoolP384r1Signature.rSig);
            sig.s = fetch_octets(asn->choice.ecdsaBrainpoolP384r1Signature.sSig);
            break;
        default:
            return boost::none;
    }

    return sig;
}

std::list<ItsAid> get_aids(const asn1::EtsiTs103097Certificate& cert)
{
    std::list<ItsAid> aids;
    const asn1::SequenceOfPsidSsp* seq = cert.toBeSigned.appPermissions;
    if (seq) {
        for (int i = 0; i < seq->list.count; ++i) {
            aids.push_back(seq->list.array[i]->psid);
        }
    }
    return aids;
}

ByteBuffer get_app_permissions(const asn1::EtsiTs103097Certificate& cert, ItsAid aid)
{
    ByteBuffer perms;
    const asn1::SequenceOfPsidSsp* seq = cert.toBeSigned.appPermissions;
    if (seq) {
        for (int i = 0; i < seq->list.count; ++i) {
            if (seq->list.array[i]->psid == aid && seq->list.array[i]->ssp != nullptr) {
                const asn1::ServiceSpecificPermissions& ssp = *seq->list.array[i]->ssp;
                if (ssp.present == Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp) {
                    const asn1::BitmapSsp& bitmap = ssp.choice.bitmapSsp;
                    perms.assign(bitmap.buf, bitmap.buf + bitmap.size);
                    break;
                } else if (ssp.present == Vanetza_Security2_ServiceSpecificPermissions_PR_opaque) {
                    const asn1::Opaque& opaque = ssp.choice.opaque;
                    perms.assign(opaque.buf, opaque.buf + opaque.size);
                    break;
                }
            }
        }
    }
    return perms;
}

void add_psid_group_permission(asn1::PsidGroupPermissions* group_permission, ItsAid aid, const ByteBuffer& ssp, const ByteBuffer& bitmask)
{
    auto psid_range_scr = asn1::allocate<asn1::PsidSspRange>();
    psid_range_scr->psid = aid;
    psid_range_scr->sspRange = asn1::allocate<asn1::SspRange>();
    psid_range_scr->sspRange->present = Vanetza_Security2_SspRange_PR_bitmapSspRange;
    OCTET_STRING_fromBuf(
        &psid_range_scr->sspRange->choice.bitmapSspRange.sspValue,
        reinterpret_cast<const char*>(ssp.data()),
        ssp.size()
    );
    OCTET_STRING_fromBuf(
        &psid_range_scr->sspRange->choice.bitmapSspRange.sspBitmask,
        reinterpret_cast<const char*>(bitmask.data()),
        bitmask.size()
    );
    ASN_SEQUENCE_ADD(&group_permission->subjectPermissions.choice.Explicit, psid_range_scr);
}

void Certificate::add_app_permission(ItsAid aid, const ByteBuffer& ssp)
{
    asn1::SequenceOfPsidSsp* seq = m_struct->toBeSigned.appPermissions;
    if (!seq) {
        seq = asn1::allocate<asn1::SequenceOfPsidSsp>();
        m_struct->toBeSigned.appPermissions = seq;
    }

    auto psid_ptr = asn1::allocate<asn1::PsidSsp>();
    psid_ptr->psid = aid;
    if (!ssp.empty()) {
        psid_ptr->ssp = asn1::allocate<asn1::ServiceSpecificPermissions>();
        psid_ptr->ssp->present = Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp;
        OCTET_STRING_fromBuf(
            &psid_ptr->ssp->choice.bitmapSsp,
            reinterpret_cast<const char *>(ssp.data()),
            ssp.size()
        );
    }
    ASN_SEQUENCE_ADD(seq, psid_ptr);
}

void Certificate::add_cert_issue_permission(asn1::PsidGroupPermissions* group_permission)
{
    asn1::SequenceOfPsidGroupPermissions* seq = m_struct->toBeSigned.certIssuePermissions;
    if (!seq) {
        seq = asn1::allocate<asn1::SequenceOfPsidGroupPermissions>();
        m_struct->toBeSigned.certIssuePermissions = seq;
    }
    ASN_SEQUENCE_ADD(seq, group_permission);
}

void Certificate::set_signature(const SomeEcdsaSignature& signature)
{
    if (!m_struct->signature) {
        m_struct->signature = asn1::allocate<asn1::Signature>();
    } else {
        asn1::reset(m_struct->signature);
    }

    struct signature_visitor : public boost::static_visitor<>
    {
        asn1::Signature* sig;

        explicit signature_visitor(asn1::Signature* s) : sig(s)
        {
        }

        void operator()(const EcdsaSignature& signature) const
        {
            sig->present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
            assign(&sig->choice.ecdsaNistP256Signature.sSig, signature.s);
            sig->choice.ecdsaNistP256Signature.rSig = to_asn1(signature.R);
        }

        void operator()(const EcdsaSignatureFuture& signature) const
        {
            this->operator()(signature.get());
        }
    };

    boost::apply_visitor(signature_visitor(m_struct->signature), signature);
}

Certificate fake_certificate()
{
    Certificate cert;
    cert->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
    cert->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_none;
    std::array<char, 3> craca_id = { 0, 0, 0};
    OCTET_STRING_fromBuf(&cert->toBeSigned.cracaId, craca_id.data(), craca_id.size());
    cert->version = 3;
    cert->toBeSigned.crlSeries = 0;
    cert->toBeSigned.validityPeriod.start = 0;
    cert->toBeSigned.validityPeriod.duration.present = Vanetza_Security2_Duration_PR_minutes;
    cert->toBeSigned.validityPeriod.duration.choice.minutes = 10080;
    cert->toBeSigned.verifyKeyIndicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    cert->toBeSigned.verifyKeyIndicator.choice.verificationKey.present = Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256;
    cert->toBeSigned.verifyKeyIndicator.choice.verificationKey.choice.ecdsaNistP256.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
    std::array<char, 32> dummy_r {}; // 32 octets for P256 signature
    OCTET_STRING_fromBuf(
        &cert->toBeSigned.verifyKeyIndicator.choice.verificationKey.choice.ecdsaNistP256.choice.x_only,
        dummy_r.data(), dummy_r.size()
    );
    cert.add_app_permission(aid::CA, ByteBuffer({ 1, 0, 0 }));
    return cert;
}

void serialize(OutputArchive& ar, const Certificate& certificate)
{
    ByteBuffer buffer = certificate.encode();
    ar.save_binary(buffer.data(), buffer.size());
}

namespace
{

bool contains_permission(const Vanetza_Security2_SequenceOfPsidSspRange_t& permissions, ItsAid aid)
{
    for (int i = 0; i < permissions.list.count; ++i) {
        const auto* permission = permissions.list.array[i];
        if (permission && permission->psid == aid) {
            return true;
        }
    }

    return false;
}

bool equal(const asn1::TwoDLocation& lhs, const asn1::TwoDLocation& rhs)
{
    return lhs.latitude == rhs.latitude && lhs.longitude == rhs.longitude;
}

bool equal(const asn1::RectangularRegion& lhs, const asn1::RectangularRegion& rhs)
{
    return equal(lhs.northWest, rhs.northWest) && equal(lhs.southEast, rhs.southEast);
}

bool equal(const asn1::SequenceOfRectangularRegion& lhs, const asn1::SequenceOfRectangularRegion& rhs)
{
    if (lhs.list.count != rhs.list.count) {
        return false;
    }

    for (int i = 0; i < lhs.list.count; ++i) {
        if (!lhs.list.array[i] || !rhs.list.array[i] || !equal(*lhs.list.array[i], *rhs.list.array[i])) {
            return false;
        }
    }

    return true;
}

bool is_within(const asn1::GeographicRegion& inner, const asn1::CircularRegion& outer)
{
    if (inner.present != Vanetza_Security2_GeographicRegion_PR_circularRegion) {
        return false;
    }

    const auto& circle = inner.choice.circularRegion;
    if (!is_valid(circle.center) || !is_valid(outer.center) || circle.radius < 0 || outer.radius < 0) {
        return false;
    }

    PositionFix inner_center;
    inner_center.latitude = convert_latitude(circle.center.latitude);
    inner_center.longitude = convert_longitude(circle.center.longitude);
    return distance(inner_center, outer.center) + circle.radius * units::si::meter <= outer.radius * units::si::meter;
}

bool is_within(const asn1::GeographicRegion& inner, const asn1::SequenceOfRectangularRegion& outer)
{
    return inner.present == Vanetza_Security2_GeographicRegion_PR_rectangularRegion &&
        equal(inner.choice.rectangularRegion, outer);
}

bool is_within(const asn1::GeographicRegion&, const asn1::PolygonalRegion&)
{
    return false;
}

bool is_within(const asn1::GeographicRegion& inner, const asn1::GeographicRegion& outer)
{
    switch (outer.present) {
        case Vanetza_Security2_GeographicRegion_PR_circularRegion:
            return is_within(inner, outer.choice.circularRegion);
        case Vanetza_Security2_GeographicRegion_PR_rectangularRegion:
            return is_within(inner, outer.choice.rectangularRegion);
        case Vanetza_Security2_GeographicRegion_PR_polygonalRegion:
            return is_within(inner, outer.choice.polygonalRegion);
        case Vanetza_Security2_GeographicRegion_PR_NOTHING:
            return true;
        default:
            return false;
    }
}

bool copy_curve_point(PublicKey& to, const asn1::EccP256CurvePoint& from)
{
    bool copied = true;
    switch (from.present) {
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0:
            to.compression = KeyCompression::Y0;
            to.x = fetch_octets(from.choice.compressed_y_0);
            break;
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1:
            to.compression = KeyCompression::Y1;
            to.x = fetch_octets(from.choice.compressed_y_1);
            break;
        case Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256:
            to.compression = KeyCompression::NoCompression;
            to.x = fetch_octets(from.choice.uncompressedP256.x);
            to.y = fetch_octets(from.choice.uncompressedP256.y);
            break;
        default:
            copied = false;
            break;
    }

    return copied;
}

bool copy_curve_point(PublicKey& to, const asn1::EccP384CurvePoint& from)
{
    bool copied = true;
    switch (from.present) {
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0:
            to.compression = KeyCompression::Y0;
            to.x = fetch_octets(from.choice.compressed_y_0);
            break;
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1:
            to.compression = KeyCompression::Y1;
            to.x = fetch_octets(from.choice.compressed_y_1);
            break;
        case Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384:
            to.compression = KeyCompression::NoCompression;
            to.x = fetch_octets(from.choice.uncompressedP384.x);
            to.y = fetch_octets(from.choice.uncompressedP384.y);
            break;
        default:
            copied = false;
            break;
    }

    return copied;
}

HashAlgorithm digest_hash_algorithm(const asn1::EtsiTs103097Certificate& cert)
{
    // IEEE 1609.2 clause 6.4.3: hash algorithm depends on the verification key indicator;
    // a reconstruction value (implicit certificate) is always an EccP256CurvePoint and
    // clause 5.3.2 mandates SHA-256 for implicit certificates
    const asn1::VerificationKeyIndicator& indicator = cert.toBeSigned.verifyKeyIndicator;
    switch (indicator.present) {
        case Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey:
            switch (indicator.choice.verificationKey.present) {
                case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP256:
                case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP256r1:
                    return HashAlgorithm::SHA256;
                case Vanetza_Security2_PublicVerificationKey_PR_ecdsaBrainpoolP384r1:
                case Vanetza_Security2_PublicVerificationKey_PR_ecdsaNistP384:
                    return HashAlgorithm::SHA384;
                default:
                    return HashAlgorithm::Unspecified;
            }
        case Vanetza_Security2_VerificationKeyIndicator_PR_reconstructionValue:
            return HashAlgorithm::SHA256;
        default:
            return HashAlgorithm::Unspecified;
    }
}

ByteBuffer fetch_octets(const OCTET_STRING_t& octets)
{
    ByteBuffer buffer(octets.size);
    std::memcpy(buffer.data(), octets.buf, octets.size);
    return buffer;
}

ByteBuffer get_x_coordinate(const asn1::EccP256CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0:
            return fetch_octets(point.choice.compressed_y_0);
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1:
            return fetch_octets(point.choice.compressed_y_1);
        case Vanetza_Security2_EccP256CurvePoint_PR_x_only:
            return fetch_octets(point.choice.x_only);
        case Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256:
            return fetch_octets(point.choice.uncompressedP256.x);
        default:
            return ByteBuffer {};
    }
}

ByteBuffer get_x_coordinate(const asn1::EccP384CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0:
            return fetch_octets(point.choice.compressed_y_0);
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1:
            return fetch_octets(point.choice.compressed_y_1);
        case Vanetza_Security2_EccP384CurvePoint_PR_x_only:
            return fetch_octets(point.choice.x_only);
        case Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384:
            return fetch_octets(point.choice.uncompressedP384.x);
        default:
            return ByteBuffer {};
    }
}

bool is_compressed(const Vanetza_Security2_EccP256CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0:
        case Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1:
            return true;
        default:
            return false;
    }
}

bool is_compressed(const Vanetza_Security2_EccP384CurvePoint& point)
{
    switch (point.present) {
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0:
        case Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1:
            return true;
        default:
            return false;
    }
}

bool is_signature_x_only(const Vanetza_Security2_Signature_t& sig)
{
    switch (sig.present) {
        case Vanetza_Security2_Signature_PR_ecdsaNistP256Signature:
            return sig.choice.ecdsaNistP256Signature.rSig.present == Vanetza_Security2_EccP256CurvePoint_PR_x_only;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature:
            return sig.choice.ecdsaBrainpoolP256r1Signature.rSig.present == Vanetza_Security2_EccP256CurvePoint_PR_x_only;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature:
            return sig.choice.ecdsaBrainpoolP384r1Signature.rSig.present == Vanetza_Security2_EccP384CurvePoint_PR_x_only;
        case Vanetza_Security2_Signature_PR_ecdsaNistP384Signature:
            return sig.choice.ecdsaNistP384Signature.rSig.present == Vanetza_Security2_EccP384CurvePoint_PR_x_only;
        default:
            // not permitted by TS 103 097, e.g. sm2Signature
            return false;
    }
}

bool compress(Vanetza_Security2_EccP256CurvePoint& point)
{
    if (point.present == Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256) {
        auto& unc = point.choice.uncompressedP256;
        const bool y_odd = unc.y.size > 0 && unc.y.buf[unc.y.size - 1] & 0x01;
        asn1::reset(&unc.y);
        std::free(unc._asn_ctx.ptr);
        unc._asn_ctx.ptr = nullptr;
        if (y_odd) {
            assert(&point.choice.uncompressedP256.x == &point.choice.compressed_y_1);
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1;
        } else {
            assert(&point.choice.uncompressedP256.x == &point.choice.compressed_y_0);
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
        }
        return true;
    } else if (point.present == Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0 || point.present == Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1) {
        return true;
    } else {
        return false;
    }
}

bool compress(Vanetza_Security2_EccP384CurvePoint& point)
{
    if (point.present == Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384) {
        auto& unc = point.choice.uncompressedP384;
        const bool y_odd = unc.y.size > 0 && unc.y.buf[unc.y.size - 1] & 0x01;
        asn1::reset(&unc.y);
        std::free(unc._asn_ctx.ptr);
        unc._asn_ctx.ptr = nullptr;
        if (y_odd) {
            assert(&point.choice.uncompressedP384.x == &point.choice.compressed_y_1);
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1;
        } else {
            assert(&point.choice.uncompressedP384.x == &point.choice.compressed_y_0);
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0;
        }
        return true;
    } else if (point.present == Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0 || point.present == Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1) {
        return true;
    } else {
        return false;
    }
}

bool make_x_only(Vanetza_Security2_EccP256CurvePoint& point)
{
    if (point.present == Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256) {
        auto& unc = point.choice.uncompressedP256;
        asn1::reset(&unc.y);
        std::free(unc._asn_ctx.ptr);
        unc._asn_ctx.ptr = nullptr;
        assert(&unc.x == &point.choice.x_only);
        point.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
        return true;
    } else if (point.present == Vanetza_Security2_EccP256CurvePoint_PR_x_only) {
        return true;
    } else {
        return false;
    }
}

bool make_x_only(Vanetza_Security2_EccP384CurvePoint& point)
{
    if (point.present == Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384) {
        auto& unc = point.choice.uncompressedP384;
        asn1::reset(&unc.y);
        std::free(unc._asn_ctx.ptr);
        unc._asn_ctx.ptr = nullptr;
        assert(&unc.x == &point.choice.x_only);
        point.present = Vanetza_Security2_EccP384CurvePoint_PR_x_only;
        return true;
    } else if (point.present == Vanetza_Security2_EccP384CurvePoint_PR_x_only) {
        return true;
    } else {
        return false;
    }
}

bool make_signature_x_only(Vanetza_Security2_Signature& sig)
{
    switch (sig.present) {
        case Vanetza_Security2_Signature_PR_ecdsaNistP256Signature:
            return make_x_only(sig.choice.ecdsaNistP256Signature.rSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature:
            return make_x_only(sig.choice.ecdsaBrainpoolP256r1Signature.rSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature:
            return make_x_only(sig.choice.ecdsaBrainpoolP384r1Signature.rSig);
            break;
        case Vanetza_Security2_Signature_PR_ecdsaNistP384Signature:
            return make_x_only(sig.choice.ecdsaNistP384Signature.rSig);
            break;
        default:
            return false;
            break;
    }
}

} // namespace

} // namespace v3
} // namespace security
} // namespace vanetza
