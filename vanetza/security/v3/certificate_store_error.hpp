#pragma once
#include <system_error>

namespace vanetza
{
namespace security
{
namespace v3
{

/**
 * Reasons why a certificate store rejects a certificate
 */
enum class CertificateStoreError
{
    UnsuitableCertificate = 1, // certificate cannot take the role of the store's certificates, e.g. no Root CA
    UncomputableDigest, // digest identifying the certificate cannot be calculated
};

const std::error_category& certificate_store_category() noexcept;
std::error_code make_error_code(CertificateStoreError) noexcept;

} // namespace v3
} // namespace security
} // namespace vanetza

namespace std
{

template<>
struct is_error_code_enum<vanetza::security::v3::CertificateStoreError> : true_type {};

} // namespace std
