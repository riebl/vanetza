#pragma once

#include <vanetza/security/public_key.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <boost/optional/optional.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

class StationConfiguration
{
public:
    virtual ~StationConfiguration() = default;

    virtual std::string get_canonical_identifier() const = 0;
    virtual std::error_code set_canonical_identifier(const std::string&) = 0;

    // public key of the station's canonical key pair, its private key is held by the security module
    virtual boost::optional<security::PublicKey> get_canonical_key() const = 0;
    virtual std::error_code set_canonical_key(const security::PublicKey&) = 0;

    virtual boost::optional<security::HashedId8> get_ec_identifier() const = 0;
    virtual std::error_code set_ec_identifier(const security::HashedId8&) = 0;

    virtual boost::optional<security::HashedId8> get_root_ca() const = 0;
    virtual std::error_code set_root_ca(const security::HashedId8&) = 0;
};

} // namespace pki
} // namespace vanetza
