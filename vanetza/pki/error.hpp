#pragma once

#include <system_error>
#include <type_traits>

namespace vanetza
{
namespace pki
{

/**
 * Errors of PKI trust material, failures of file operations are reported by codes of the generic category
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
    EncodingFailure, // message cannot be encoded
};

const std::error_category& pki_category() noexcept;
std::error_code make_error_code(Error) noexcept;

} // namespace pki
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::pki::Error> : true_type {};

} // namespace std
