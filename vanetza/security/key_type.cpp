#include <vanetza/security/key_type.hpp>

namespace vanetza
{
namespace security
{

std::size_t key_length(KeyType key_type)
{
    switch (key_type)
    {
        case KeyType::NistP256:
        case KeyType::BrainpoolP256r1:
            return 32;
        case KeyType::BrainpoolP384r1:
            return 48;
        default:
            return 0;
    }
}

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

} // namespace security
} // namespace vanetza
