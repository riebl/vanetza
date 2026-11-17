#pragma once
#include <vanetza/common/expected.hpp>
#include <vanetza/security/ec_private_key.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <filesystem>
#include <system_error>

namespace vanetza
{
namespace security
{
namespace persistence
{

/**
 * Load an EC key pair from a PEM file
 * \param path PEM file of label "PRIVATE KEY" (PKCS #8) or "EC PRIVATE KEY" (SEC 1)
 * \return key pair or error, PersistenceError::MalformedContent for malformed content or a missing public key
 */
expected<EcKeyPair> load_private_key_pem(const std::filesystem::path& path);

/**
 * Save an EC key pair as PEM file of PKCS #8 encoding accessible only by its owner
 * \param path PEM file, replaced if it exists
 * \param keys key pair
 * \return error, std::errc::invalid_argument for malformed keys
 */
std::error_code save_private_key_pem(const std::filesystem::path& path, const EcKeyPair& keys);

} // namespace persistence
} // namespace security
} // namespace vanetza
