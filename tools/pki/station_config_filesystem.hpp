#pragma once

#include "station_config.hpp"
#include <vanetza/common/expected.hpp>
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

    boost::optional<PublicKey> get_canonical_key() const override;
    std::error_code set_canonical_key(const PublicKey&) override;

    boost::optional<HashedId8> get_ec_identifier() const override;
    std::error_code set_ec_identifier(const HashedId8&) override;

    boost::optional<HashedId8> get_root_ca() const override;
    std::error_code set_root_ca(const HashedId8&) override;

protected:
    boost::optional<HashedId8> get_hid8(const std::filesystem::path&) const;
    std::error_code set_hid8(const std::filesystem::path&, const HashedId8&);

private:
    explicit StationConfigurationFilesystem(const std::filesystem::path&);

    std::filesystem::path m_root;
};

} // namespace pki
} // namespace vanetza
