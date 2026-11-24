#include <vanetza/pki/certificate_filesystem_storage.hpp>
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/hexstring.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashedId8;
using security::v3::Certificate;

expected<CertificateFilesystemStorage> CertificateFilesystemStorage::open(std::shared_ptr<CryptoProvider> crypto,
    const std::filesystem::path& root, std::string extension)
{
    std::error_code error;
    std::filesystem::create_directories(root, error);
    if (error) {
        return error;
    }
    return CertificateFilesystemStorage(std::move(crypto), root, std::move(extension));
}

CertificateFilesystemStorage::CertificateFilesystemStorage(std::shared_ptr<CryptoProvider> sec,
    const std::filesystem::path& root, std::string extension) :
    m_crypto(sec), m_root(root), m_extension(std::move(extension))
{
}

expected<Certificate> CertificateFilesystemStorage::fetch(const HashedId8& id) const
{
    return security::persistence::read_item<Certificate>(filename(id));
}

std::error_code CertificateFilesystemStorage::store(const Certificate& cert)
{
    const boost::optional<HashedId8> id = cert.calculate_digest(*m_crypto);
    if (!id) {
        return make_error_code(Error::MissingDigest);
    }
    return security::persistence::write_item(filename(*id), cert);
}

std::error_code CertificateFilesystemStorage::erase(const HashedId8& id)
{
    std::error_code error;
    const bool removed = std::filesystem::remove(filename(id), error);
    return error || removed ? error : make_error_code(Error::NotFound);
}

std::filesystem::path CertificateFilesystemStorage::filename(const HashedId8& id) const
{
    std::string filename = hexstring_upper(id.octets) + m_extension;
    std::filesystem::path path = m_root / filename;
    return path;
}

std::error_code CertificateFilesystemStorage::visit(Visitor& visitor) const
{
    return security::persistence::visit_files(m_root, m_extension, [&visitor](const std::filesystem::path& path) {
        const boost::optional<HashedId8> id = HashedId8::from_hexstring(path.stem().string());
        return !id || visitor.visit(*id);
    });
}

} // namespace pki
} // namespace vanetza
