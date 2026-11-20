#ifndef CE45A952_0EE7_4D20_82CB_D42BF87F5B15
#define CE45A952_0EE7_4D20_82CB_D42BF87F5B15

#include <vanetza/security/sha.hpp>
#include <boost/optional/optional.hpp>
#include <array>
#include <cstdint>
#include <functional>
#include <string>

namespace vanetza
{
namespace security
{

struct HashedId8
{
    static constexpr std::size_t length = 8;
    std::array<std::uint8_t, length> octets;

    // parse 16 hex-digits (case insensitive), none if malformed
    static boost::optional<HashedId8> from_hexstring(const std::string&);
};

bool operator==(const HashedId8& lhs, const HashedId8& rhs);
bool operator!=(const HashedId8& lhs, const HashedId8& rhs);
bool operator<(const HashedId8& lhs, const HashedId8& rhs);

struct HashedId3
{
    static constexpr std::size_t length = 3;
    std::array<std::uint8_t, length> octets;
};

bool operator==(const HashedId3& lhs, const HashedId3& rhs);
bool operator!=(const HashedId3& lhs, const HashedId3& rhs);
bool operator<(const HashedId3& lhs, const HashedId3& rhs);

HashedId3 truncate(const HashedId8&);

HashedId8 create_hashed_id8(const Sha256Digest&);
HashedId8 create_hashed_id8(const Sha384Digest&);
HashedId8 create_hashed_id8(const Sha256Hash&);
HashedId8 create_hashed_id8(const Sha384Hash&);

std::string to_string(const vanetza::security::HashedId3&);
std::string to_string(const vanetza::security::HashedId8&);

} // namespace security
} // namespace vanetza

namespace std
{
// std::hash specialization for HashedId3
template<> struct hash<vanetza::security::HashedId3>
{
    size_t operator()(const vanetza::security::HashedId3&) const;
};

/// std::hash specialization for HashedId8
template<> struct hash<vanetza::security::HashedId8>
{
    size_t operator()(const vanetza::security::HashedId8&) const;
};
} // namespace std

#endif /* CE45A952_0EE7_4D20_82CB_D42BF87F5B15 */
