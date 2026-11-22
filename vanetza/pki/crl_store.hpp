#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/hashed_id.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/revocation_lookup.hpp>
#include <boost/optional/optional.hpp>
#include <filesystem>
#include <memory>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

namespace vanetza
{
namespace pki
{

class CertificateRevocationList;

/**
 * open() scans its directory and indexes every "*.crl" file.
 * store() replaces any prior CRL from the same issuer (one file per issuer).
 */
class CrlFilesystemStore : public security::v3::RevocationLookup
{
public:
    // store in given directory, which is created if missing
    static expected<CrlFilesystemStore> open(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path& root);

    // error, e.g. Error::MissingDigest for a CRL without issuer or Error::MissingPayload for a malformed payload
    std::error_code store(const CertificateRevocationList&);

    bool is_revoked(const security::HashedId8& issuer, const security::HashedId8& cert) const override;

protected:
    std::filesystem::path filename(const security::HashedId8&) const;
    expected<security::HashedId8> index(const CertificateRevocationList&);

private:
    CrlFilesystemStore(std::shared_ptr<security::CryptoProvider>, const std::filesystem::path& root);

    std::shared_ptr<security::CryptoProvider> m_crypto;
    std::filesystem::path m_root;
    std::unordered_map<security::HashedId8, std::unordered_set<security::HashedId8>> m_revoked;
};

} // namespace pki
} // namespace vanetza
