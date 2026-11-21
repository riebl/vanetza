#include "trust_list_filesystem_storage.hpp"
#include "certificate_trust_list.hpp"
#include "security_module.hpp"
#include <vanetza/security/persistence/file.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

TrustListFilesystemStorage::TrustListFilesystemStorage(std::shared_ptr<CryptoProvider> crypto,
    const std::filesystem::path& root) : m_crypto(crypto), m_root(root)
{
    std::filesystem::create_directories(m_root);
}

void TrustListFilesystemStorage::store(const CertificateTrustList& ctl)
{
    boost::optional<HashedId8> id = ctl.get_hashed_id8(*m_crypto);
    if (id) {
        const std::filesystem::path path = filename(*id);
        if (std::error_code error = security::persistence::write_file(path, ctl.encode())) {
            throw std::system_error(error, "could not write " + path.string());
        }
    } else {
        throw std::runtime_error("no HashedId8 known for given CTL");
    }
}

boost::optional<CertificateTrustList> TrustListFilesystemStorage::fetch(const HashedId8& id) const
{
    const std::filesystem::path path = filename(id);
    if (std::filesystem::is_regular_file(path)) {
        expected<ByteBuffer> buffer = security::persistence::read_file(path);
        if (!buffer) {
            throw std::system_error(buffer.error(), "could not read " + path.string());
        }
        CertificateTrustList ctl;
        if (ctl.decode(*buffer)) {
            return ctl;
        }
    }

    return boost::none;
}

std::filesystem::path TrustListFilesystemStorage::filename(const HashedId8& id) const
{
    std::string filename = hexstring(id) + ".ctl";
    std::filesystem::path path = m_root / filename;
    return path;
}

} // namespace pki
} // namespace vanetza
