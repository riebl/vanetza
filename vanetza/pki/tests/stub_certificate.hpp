#pragma once

#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include <vanetza/common/clock.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/public_key.hpp>
#include <gtest/gtest.h>
#include <chrono>
#include <cstdlib>

namespace vanetza
{
namespace pki
{

// Minimal certificate built around a given verification key (and optional
// encryption key). Not TS-compliant (no issuer chain, no permissions, no
// signature) but just enough that get_public_key/get_public_encryption_key return our
// keys and the cert OER-encodes so calculate_digest is stable. Intended
// for unit tests where the cert only needs to act as a key holder + digest
// source.
inline security::v3::Certificate build_stub_certificate(const security::PublicKey& verify_key, const security::PublicKey* encryption_key = nullptr,
    Clock::time_point valid_since = Clock::time_point {}, std::chrono::hours validity = std::chrono::hours(24))
{
    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs103097Certificate_t>
        cert(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate);
    cert->version = 3;
    cert->type = Vanetza_Security2_CertificateType_explicit;
    cert->issuer.present = Vanetza_Security2_IssuerIdentifier_PR_self;
    cert->issuer.choice.self = Vanetza_Security2_HashAlgorithm_sha256;

    auto& tbs = cert->toBeSigned;
    tbs.id.present = Vanetza_Security2_CertificateId_PR_name;
    OCTET_STRING_fromBuf(&tbs.id.choice.name, "test-cert", 9);
    tbs.cracaId.buf = static_cast<uint8_t*>(std::calloc(3, 1));
    tbs.cracaId.size = 3;
    tbs.crlSeries = 0;
    tbs.validityPeriod.start = security::v3::convert_time32(valid_since);
    tbs.validityPeriod.duration.present = Vanetza_Security2_Duration_PR_hours;
    tbs.validityPeriod.duration.choice.hours = validity.count();
    tbs.verifyKeyIndicator.present = Vanetza_Security2_VerificationKeyIndicator_PR_verificationKey;
    EXPECT_TRUE(security::v3::assign(tbs.verifyKeyIndicator.choice.verificationKey, verify_key));

    if (encryption_key) {
        tbs.encryptionKey = asn1::allocate<Vanetza_Security2_PublicEncryptionKey_t>();
        EXPECT_TRUE(security::v3::assign(*tbs.encryptionKey, *encryption_key));
    }

    security::v3::Certificate result;
    ByteBuffer encoded = cert.encode();
    result.decode(encoded);
    return result;
}

} // namespace pki
} // namespace vanetza
