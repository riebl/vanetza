#include "trust_list_filesystem_storage.hpp"
#include "certificate_trust_list.hpp"
#include "error.hpp"
#include "filesystem_storage.hpp"
#include <vanetza/security/crypto_provider.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashedId8;

expected<TrustListFilesystemStorage> TrustListFilesystemStorage::open(std::shared_ptr<CryptoProvider> crypto,
    const std::filesystem::path& root)
{
    std::error_code error;
    std::filesystem::create_directories(root, error);
    if (error) {
        return error;
    }
    return TrustListFilesystemStorage(std::move(crypto), root);
}

TrustListFilesystemStorage::TrustListFilesystemStorage(std::shared_ptr<CryptoProvider> crypto,
    const std::filesystem::path& root) : m_crypto(crypto), m_root(root)
{
}

std::error_code TrustListFilesystemStorage::store(const CertificateTrustList& ctl)
{
    const boost::optional<HashedId8> id = ctl.get_hashed_id8(*m_crypto);
    if (!id) {
        return Error::MissingDigest;
    }
    return write_item(filename(*id), ctl);
}

expected<CertificateTrustList> TrustListFilesystemStorage::fetch(const HashedId8& id) const
{
    return read_item<CertificateTrustList>(filename(id));
}

std::filesystem::path TrustListFilesystemStorage::filename(const HashedId8& id) const
{
    std::string filename = hexstring(id) + ".ctl";
    std::filesystem::path path = m_root / filename;
    return path;
}

} // namespace pki
} // namespace vanetza
