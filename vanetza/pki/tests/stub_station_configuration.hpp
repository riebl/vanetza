#pragma once

#include <vanetza/pki/station_config.hpp>

namespace vanetza
{
namespace pki
{

// In-memory station configuration for unit tests.
class StubStationConfiguration : public StationConfiguration
{
public:
    std::string get_canonical_identifier() const override
    {
        return m_id;
    }

    std::error_code set_canonical_identifier(const std::string& s) override
    {
        m_id = s;
        return {};
    }

    boost::optional<security::PublicKey> get_canonical_key() const override
    {
        return m_canonical_key;
    }

    std::error_code set_canonical_key(const security::PublicKey& key) override
    {
        m_canonical_key = key;
        return {};
    }

    boost::optional<security::HashedId8> get_ec_identifier() const override
    {
        return m_ec;
    }

    std::error_code set_ec_identifier(const security::HashedId8& id) override
    {
        m_ec = id;
        return {};
    }

    boost::optional<security::HashedId8> get_root_ca() const override
    {
        return m_root_ca;
    }

    std::error_code set_root_ca(const security::HashedId8& id) override
    {
        m_root_ca = id;
        return {};
    }

private:
    std::string m_id;
    boost::optional<security::PublicKey> m_canonical_key;
    boost::optional<security::HashedId8> m_ec;
    boost::optional<security::HashedId8> m_root_ca;
};

} // namespace pki
} // namespace vanetza
