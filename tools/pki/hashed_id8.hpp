#pragma once

#include <vanetza/common/hexstring.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <string>

namespace vanetza
{
namespace pki
{

using security::HashedId8;

// HashedId8 as displayed by the command line tool
inline std::string hexstring(const HashedId8& id)
{
    return hexstring_upper(id.octets);
}

} // namespace pki
} // namespace vanetza
