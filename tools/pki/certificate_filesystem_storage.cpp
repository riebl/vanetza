#include "certificate_filesystem_storage.hpp"
#include "security_module.hpp"
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <boost/range/adaptor/filtered.hpp>
#include <boost/range/adaptor/transformed.hpp>
#include <boost/range/iterator_range.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

CertificateFilesystemStorage::CertificateFilesystemStorage(std::shared_ptr<CryptoProvider> sec,
    const std::filesystem::path& root, std::string extension) :
    m_crypto(sec), m_root(root), m_extension(std::move(extension))
{
    std::filesystem::create_directories(m_root);
}

boost::optional<Certificate> CertificateFilesystemStorage::fetch(const HashedId8& id) const
{
    const std::filesystem::path path = filename(id);
    if (std::filesystem::is_regular_file(path)) {
        expected<ByteBuffer> buffer = security::persistence::read_file(path);
        if (!buffer) {
            throw std::system_error(buffer.error(), "could not read " + path.string());
        }
        Certificate cert;
        if (cert.decode(*buffer)) {
            return cert;
        }
    }

    return boost::none;
}

bool CertificateFilesystemStorage::store(const Certificate& cert)
{
    boost::optional<HashedId8> id = cert.calculate_digest(*m_crypto);
    if (id) {
        const std::filesystem::path path = filename(*id);
        if (std::error_code error = security::persistence::write_file(path, cert.encode())) {
            throw std::system_error(error, "could not write " + path.string());
        }
    }
    return id.has_value();
}

bool CertificateFilesystemStorage::erase(const HashedId8& id)
{
    return std::filesystem::remove(filename(id));
}

std::filesystem::path CertificateFilesystemStorage::filename(const HashedId8& id) const
{
    std::string filename = hexstring(id) + m_extension;
    std::filesystem::path path = m_root / filename;
    return path;
}

HashedId8Range CertificateFilesystemStorage::list() const
{
    auto rng =
        boost::make_iterator_range(std::filesystem::directory_iterator(m_root), std::filesystem::directory_iterator()) |
        boost::adaptors::filtered([this](const std::filesystem::directory_entry& e) {
            return e.path().extension() == m_extension && std::filesystem::is_regular_file(e.path()) &&
                   HashedId8::from_hexstring(e.path().stem().string()).has_value();
        }) |
        boost::adaptors::transformed([](const std::filesystem::directory_entry& e) {
            return *HashedId8::from_hexstring(e.path().stem().string());
        });
    return HashedId8Range(rng);
}

} // namespace pki
} // namespace vanetza
