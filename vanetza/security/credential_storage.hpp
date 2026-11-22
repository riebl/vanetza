#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/security/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <system_error>

namespace vanetza
{
namespace security
{

/**
 * \brief Permanent storage of private keys looked up by their public keys.
 *
 * Failures of the storage medium are reported by return values, not by exceptions.
 */
class CredentialStorage
{
public:
    class Visitor
    {
    public:
        virtual ~Visitor() = default;

        /// \brief Visit a stored private key.
        virtual void visit(const PrivateKey&) = 0;
    };

    virtual ~CredentialStorage() = default;

    /// \brief Store a private key, replacing one stored for the same public key.
    /// \return error, e.g. std::errc::invalid_argument for a malformed public key
    virtual std::error_code store(const PublicKey&, const PrivateKey&) = 0;

    /// \brief Fetch the private key stored for a public key.
    /// \return private key, or error, e.g. SecurityModuleError::KeyNotFound if none is stored
    virtual expected<PrivateKey> fetch(const PublicKey&) = 0;

    /// \brief Discard the private key stored for a public key.
    /// \return true if a key has been removed, false if none is stored, or error
    virtual expected<bool> discard(const PublicKey&) = 0;

    /// \brief Visit every stored private key; visitor must not modify this storage.
    /// \return error, e.g. of reading a storage medium
    virtual std::error_code visit(Visitor& visitor) const = 0;
};

} // namespace security
} // namespace vanetza
