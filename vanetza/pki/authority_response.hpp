#pragma once

#include <vanetza/common/byte_view.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/request_hash.hpp>
#include <vanetza/pki/response_codes.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{

namespace security
{
class CryptoProvider;
} // namespace security

namespace pki
{

// Enrolment response of an EA (TS 102 941 §6.2.3.2.2)
struct EnrolmentResponse
{
    EnrolmentResponseCode code; // parsing succeeds for any code
    RequestHash request_hash; // echo of the matching request
    boost::optional<security::v3::Certificate> certificate; // new EC, always present for an ok code
};

// Authorization response of an AA (TS 102 941 §6.2.3.3.2)
struct AuthorizationResponse
{
    AuthorizationResponseCode code; // parsing succeeds for any code
    RequestHash request_hash; // echo of the matching request
    boost::optional<security::v3::Certificate> certificate; // new AT, always present for an ok code
};

/**
 * Parse a decrypted response signed by its authority, i.e. signed data with the authority certificate's digest
 * as signer and SCR as PSID carrying management data of version v1
 * \param crypto crypto provider verifying the signature
 * \param decrypted decrypted response
 * \param authority certificate of the EA or AA, respectively
 * \return response or error: pki::Error or SignedDataError of a malformed response, other errors pass through
 */
expected<EnrolmentResponse> parse_enrolment_response(
    security::CryptoProvider& crypto, const byte_view_range& decrypted, const security::v3::CertificateView& authority);
expected<AuthorizationResponse> parse_authorization_response(
    security::CryptoProvider& crypto, const byte_view_range& decrypted, const security::v3::CertificateView& authority);

} // namespace pki
} // namespace vanetza
