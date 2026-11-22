#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/pki/station_config.hpp>
#include <filesystem>

namespace vanetza
{
namespace pki
{

class StationConfigurationFilesystem : public StationConfiguration
{
public:
    // configuration in given directory, which is created if missing
    static expected<StationConfigurationFilesystem> open(const std::filesystem::path&);

    std::string get_canonical_identifier() const override;
    std::error_code set_canonical_identifier(const std::string&) override;

    boost::optional<security::PublicKey> get_canonical_key() const override;
    std::error_code set_canonical_key(const security::PublicKey&) override;

    boost::optional<security::HashedId8> get_ec_identifier() const override;
    std::error_code set_ec_identifier(const security::HashedId8&) override;

    boost::optional<security::HashedId8> get_root_ca() const override;
    std::error_code set_root_ca(const security::HashedId8&) override;

protected:
    boost::optional<security::HashedId8> get_hid8(const std::filesystem::path&) const;
    std::error_code set_hid8(const std::filesystem::path&, const security::HashedId8&);

private:
    explicit StationConfigurationFilesystem(const std::filesystem::path&);

    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
