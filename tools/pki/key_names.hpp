#pragma once

#include <vanetza/security/key_type.hpp>
#include <map>
#include <string>

namespace vanetza
{
namespace pki
{

/// Supported key types by their names, e.g. for command line options
const std::map<std::string, security::KeyType>& key_types_by_name();

/// Name of key type as in key_types_by_name(), "Unspecified" for others
std::string key_type_name(security::KeyType);

} // namespace pki
} // namespace vanetza
