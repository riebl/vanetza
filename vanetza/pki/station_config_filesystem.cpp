#include <vanetza/pki/station_config_filesystem.hpp>
#include <vanetza/common/hexstring.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/persistence/public_key.hpp>
#include <fstream>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::HashedId8;
using security::PublicKey;

namespace
{

// write text to a config file atomically, thus a failed write keeps its previous content
std::error_code write_config(const std::filesystem::path& path, const std::string& content)
{
    return security::persistence::write_file(path, ByteBuffer(content.begin(), content.end()));
}

} // namespace

expected<StationConfigurationFilesystem> StationConfigurationFilesystem::open(const std::filesystem::path& root)
{
    std::error_code error;
    std::filesystem::create_directories(root, error);
    if (error) {
        return error;
    }
    return StationConfigurationFilesystem(root);
}

StationConfigurationFilesystem::StationConfigurationFilesystem(const std::filesystem::path& root) : m_root(root)
{
}

std::string StationConfigurationFilesystem::get_canonical_identifier() const
{
    std::ifstream ifs(m_root / "identifier");
    std::string identifier;
    std::getline(ifs, identifier);
    return identifier;
}

std::error_code StationConfigurationFilesystem::set_canonical_identifier(const std::string& identifier)
{
    return write_config(m_root / "identifier", identifier);
}

boost::optional<PublicKey> StationConfigurationFilesystem::get_canonical_key() const
{
    expected<PublicKey> key = security::persistence::load_public_key_pem(m_root / "canonical.key");
    return key ? boost::optional<PublicKey>(*key) : boost::none;
}

std::error_code StationConfigurationFilesystem::set_canonical_key(const PublicKey& key)
{
    return security::persistence::save_public_key_pem(m_root / "canonical.key", key);
}

boost::optional<HashedId8> StationConfigurationFilesystem::get_ec_identifier() const
{
    return get_hid8(m_root / "ec.hid8");
}

std::error_code StationConfigurationFilesystem::set_ec_identifier(const HashedId8& id)
{
    return set_hid8(m_root / "ec.hid8", id);
}

boost::optional<HashedId8> StationConfigurationFilesystem::get_root_ca() const
{
    return get_hid8(m_root / "rootca.hid8");
}

std::error_code StationConfigurationFilesystem::set_root_ca(const HashedId8& id)
{
    return set_hid8(m_root / "rootca.hid8", id);
}

boost::optional<HashedId8> StationConfigurationFilesystem::get_hid8(const std::filesystem::path& path) const
{
    std::ifstream ifs(path);
    std::string hex;
    std::getline(ifs, hex);
    return HashedId8::from_hexstring(hex);
}

std::error_code StationConfigurationFilesystem::set_hid8(const std::filesystem::path& path, const HashedId8& id)
{
    return write_config(path, hexstring_upper(id.octets));
}

} // namespace pki
} // namespace vanetza
