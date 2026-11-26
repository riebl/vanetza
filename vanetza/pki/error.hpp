#pragma once

#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace pki
{

/**
 * Error conditions of PKI trust material and messages
 *
 * PKI operations report these directly via make_error_code().
 * Errors of storage operations pass through unchanged, a missing file is equivalent to NotFound
 * and malformed persistent content (PersistenceError::MalformedContent) is equivalent to DecodingFailure.
 */
enum class Error
{
    DecodingFailure = 1, // message cannot be decoded
    MissingPayload, // signed message carries no payload
    UnexpectedContent, // management data carries different content than expected
    MissingDigest, // no HashedId8 can be calculated
    NoTrustList, // no CTL is stored for the Root CA
    NoEnrolmentAuthority, // CTL lists no Enrolment Authority for the Root CA
    NoAuthorizationAuthority, // CTL lists no Authorization Authority for the Root CA
    MissingEncryptionKey, // certificate carries no encryption key
    NotFound, // no such item is stored, e.g. a missing file
    UnexpectedSigner, // message is not signed by the expected authority
    InvalidSignature, // message signature does not verify
    UnsupportedVersion, // management data is of an unsupported version
    MissingCertificate, // successful response carries no certificate
    InvalidRequest, // request cannot be built from its parameters
};

const std::error_category& pki_category() noexcept;
std::error_condition make_error_condition(Error) noexcept;
std::error_code make_error_code(Error) noexcept;

} // namespace pki
} // namespace vanetza

namespace std
{

template<>
struct is_error_condition_enum<vanetza::pki::Error> : true_type {};

} // namespace std
