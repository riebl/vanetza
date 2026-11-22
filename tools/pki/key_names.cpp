#include "key_names.hpp"

namespace vanetza
{
namespace pki
{

using security::KeyType;

const std::map<std::string, KeyType>& key_types_by_name()
{
    static const std::map<std::string, KeyType> key_types = {
        { "NistP256", KeyType::NistP256 },
        { "BrainpoolP256r1", KeyType::BrainpoolP256r1 },
        { "BrainpoolP384r1", KeyType::BrainpoolP384r1 }
    };
    return key_types;
}

std::string key_type_name(KeyType type)
{
    for (const auto& entry : key_types_by_name()) {
        if (entry.second == type) {
            return entry.first;
        }
    }
    return "Unspecified";
}

} // namespace pki
} // namespace vanetza
