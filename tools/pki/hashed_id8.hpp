#pragma once

#include "hexstring.hpp"
#include <vanetza/security/hashed_id.hpp>
#include <string>

namespace vanetza
{
namespace security
{

// command line parsing: CLI11 finds lexical_cast by argument-dependent lookup only
inline bool lexical_cast(const std::string& input, HashedId8& output)
{
    const auto parsed = HashedId8::from_hexstring(input);
    if (parsed) {
        output = *parsed;
    }
    return parsed.has_value();
}

} // namespace security

namespace pki
{

using security::HashedId8;

inline std::string hexstring(const HashedId8& id)
{
    return hexstring(id.octets);
}

} // namespace pki
} // namespace vanetza
