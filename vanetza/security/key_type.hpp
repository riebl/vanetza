#pragma once
#include <cstddef>
#include <map>
#include <string>

namespace vanetza
{
namespace security
{

enum class KeyType
{
    Unspecified,
    NistP256, // also known as prime256v1
    BrainpoolP256r1,
    BrainpoolP384r1
};

/**
 * Length of private key in bytes
 * \param type key type
 * \param length in bytes
 */
std::size_t key_length(KeyType type);

// supported key types by their names, e.g. "NistP256"
const std::map<std::string, KeyType>& key_types_by_name();

// name of key type as in key_types_by_name(), "Unspecified" for others
std::string key_type_name(KeyType type);

} // namespace security
} // namespace vanetza
