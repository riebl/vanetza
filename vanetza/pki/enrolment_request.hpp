#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/encrypted_request.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/public_key.hpp>
#include <string>

namespace vanetza
{

namespace security
{

class CryptoProvider;
class SecurityModule;

namespace v3
{
class CertificateView;
} // namespace v3

} // namespace security

namespace pki
{

/**
 * Parameters of an enrolment request (TS 102 941 §6.2.3.2.1)
 */
struct EnrolmentRequestParameters
{
    std::string its_id; // canonical id (initial) or current EC HashedId8 (re-enrolment), must not be empty
    security::PublicKey verification_key; // to be certified
    security::KeyReference pop_signer_key; // private key of verification_key, signs the proof of possession
    security::KeyReference outer_signer_key; // canonical key (initial) or current EC key (re-enrolment)
    const security::v3::CertificateView* outer_signer_certificate = nullptr; // nullptr for self-signed (initial)
    Clock::time_point generation_time; // of the signed data
};

/**
 * Build the signed enrolment request before its encryption
 *
 * The outer signed data (signed by outer_signer_key) carries EtsiTs102941Data with the InnerEcRequest
 * signed by verification_key as proof of possession.
 * \return encoded signed request, error InvalidRequest, errors of security module and signing pass through
 */
expected<ByteBuffer> build_signed_enrolment_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const EnrolmentRequestParameters& parameters);

/**
 * Build the enrolment request encrypted for the EA
 * \return request and its key for decrypting the response, errors like build_signed_enrolment_request or of encryption
 */
expected<EncryptedRequest> build_enrolment_request(security::SecurityModule& security,
    security::CryptoProvider& crypto, const EnrolmentRequestParameters& parameters,
    const security::v3::CertificateView& ea_certificate);

} // namespace pki
} // namespace vanetza
