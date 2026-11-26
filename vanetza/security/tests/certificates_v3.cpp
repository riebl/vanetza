#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(PublicEncryptionKey.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <array>
#include <cstdint>
#include <stdexcept>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

// certificates of the security entity are compressed, thus canonical
const PublicKey& compressed(const PublicKey& key)
{
    if (key.compression != KeyCompression::Y0 && key.compression != KeyCompression::Y1) {
        throw std::invalid_argument("public key of certificate is not compressed");
    }
    return key;
}

// parameters of a certificate issued by a fictitious certificate
TestCertificateParameters issued(Clock::time_point start)
{
    TestCertificateParameters parameters;
    parameters.start = start;
    parameters.self_issued = false;
    return parameters;
}

} // namespace

Certificate make_test_certificate(const PublicKey& verification_key, const TestCertificateParameters& parameters)
{
    Certificate certificate;
    certificate->version = 3;
    certificate->type = Vanetza_Security2_CertificateType_explicit;
    if (parameters.self_issued) {
        certificate->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
        certificate->issuer.choice.self = Vanetza_Security2_HashAlgorithm_sha256;
    } else {
        certificate->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_sha256AndDigest;
        const std::array<std::uint8_t, 8> issuer_digest = { 1, 2, 3, 4, 5, 6, 7, 8 };
        vanetza::asn1::assign(certificate->issuer.choice.sha256AndDigest, issuer_digest);
    }
    certificate->toBeSigned.id.present = Vanetza_Security2_CertificateId_PR_none;
    const std::array<std::uint8_t, 3> craca_id = { 0, 0, 0 };
    vanetza::asn1::assign(certificate->toBeSigned.cracaId, craca_id);
    certificate->toBeSigned.crlSeries = 0;
    certificate->toBeSigned.validityPeriod.start = convert_time32(parameters.start);
    certificate->toBeSigned.validityPeriod.duration.present = Vanetza_Security2_Duration_PR_hours;
    certificate->toBeSigned.validityPeriod.duration.choice.hours = parameters.validity.count();

    auto& indicator = certificate->toBeSigned.verifyKeyIndicator;
    indicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    if (!assign(indicator.choice.verificationKey, verification_key)) {
        throw std::invalid_argument("unsupported verification key of certificate");
    }
    if (parameters.encryption_key) {
        certificate->toBeSigned.encryptionKey = vanetza::asn1::allocate<asn1::PublicEncryptionKey>();
        if (!assign(*certificate->toBeSigned.encryptionKey, *parameters.encryption_key)) {
            throw std::invalid_argument("unsupported encryption key of certificate");
        }
    }
    return certificate;
}

Certificate make_test_authorization_ticket(const PublicKey& key, Clock::time_point start)
{
    Certificate ticket = make_test_certificate(compressed(key), issued(start));
    ticket.add_app_permission(aid::DEN, ByteBuffer({ 1, 0xff, 0xff, 0xff }));
    return ticket;
}

Certificate make_test_authorization_authority(const PublicKey& key, Clock::time_point start)
{
    Certificate authority = make_test_certificate(compressed(key), issued(start));
    auto permissions = vanetza::asn1::allocate<asn1::PsidGroupPermissions>();
    permissions->subjectPermissions.present = Vanetza_Security2_SubjectPermissions_PR_all;
    authority.add_cert_issue_permission(permissions);
    return authority;
}

} // namespace v3
} // namespace security
} // namespace vanetza
