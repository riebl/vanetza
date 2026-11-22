#pragma once

#include "CLI/Validators.hpp"
#include "hashed_id8.hpp"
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

class HashedId8Validator : public CLI::Validator
{
public:
    HashedId8Validator() : Validator("HashedId8")
    {
        func_ = [](const std::string& input) {
            if (HashedId8::from_hexstring(input)) {
                return "";
            } else {
                return "HashedId8 must be given as 16 hex-digits";
            }
        };
    }
};

} // namespace pki
} // namespace vanetza
