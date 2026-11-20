#include <vanetza/security/hashed_id.hpp>
#include <boost/functional/hash.hpp>
#include <algorithm>
#include <iomanip>
#include <sstream>

namespace vanetza
{
namespace security
{

bool operator==(const HashedId8& lhs, const HashedId8& rhs)
{
    return lhs.octets == rhs.octets;
}

bool operator!=(const HashedId8& lhs, const HashedId8& rhs)
{
    return lhs.octets != rhs.octets;
}

bool operator<(const HashedId8& lhs, const HashedId8& rhs)
{
    return lhs.octets < rhs.octets;
}

bool operator==(const HashedId3& lhs, const HashedId3& rhs)
{
    return lhs.octets == rhs.octets;
}

bool operator!=(const HashedId3& lhs, const HashedId3& rhs)
{
    return lhs.octets != rhs.octets;
}

bool operator<(const HashedId3& lhs, const HashedId3& rhs)
{
    return lhs.octets < rhs.octets;
}

HashedId3 truncate(const HashedId8& in)
{
    static_assert(HashedId3::length <= HashedId8::length, "HashedId3 is a suffix of HashedId8");
    HashedId3 out;
    std::copy_n(in.octets.rbegin(), out.octets.size(), out.octets.rbegin());
    return out;
}

HashedId8 create_hashed_id8(const Sha256Digest& digest)
{
    HashedId8 hashed;
    std::copy(digest.end() - hashed.octets.size(), digest.end(), hashed.octets.data());
    return hashed;
}

HashedId8 create_hashed_id8(const Sha384Digest& digest)
{
    HashedId8 hashed;
    std::copy(digest.end() - hashed.octets.size(), digest.end(), hashed.octets.data());
    return hashed;
}

HashedId8 create_hashed_id8(const Sha256Hash& hash)
{
    return create_hashed_id8(hash.octets);
}

HashedId8 create_hashed_id8(const Sha384Hash& hash)
{
    return create_hashed_id8(hash.octets);
}

std::string to_string(const vanetza::security::HashedId3& digest)
{
  std::stringstream ss;
  ss << std::hex << std::setfill('0');
  for (uint8_t octet : digest.octets)
  {
    ss << std::setw(2) << static_cast<unsigned>(octet);
  }
  return ss.str();
}

std::string to_string(const vanetza::security::HashedId8& digest)
{
  std::stringstream ss;
  ss << std::hex << std::setfill('0');
  for (uint8_t octet : digest.octets)
  {
    ss << std::setw(2) << static_cast<unsigned>(octet);
  }
  return ss.str();
}

boost::optional<HashedId8> HashedId8::from_hexstring(const std::string& hex)
{
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        } else if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        } else {
            return -1;
        }
    };

    HashedId8 result;
    if (hex.size() != 2 * result.octets.size()) {
        return boost::none;
    }
    for (std::size_t i = 0; i < result.octets.size(); ++i) {
        const int high = nibble(hex[2 * i]);
        const int low = nibble(hex[2 * i + 1]);
        if (high < 0 || low < 0) {
            return boost::none;
        }
        result.octets[i] = static_cast<std::uint8_t>(high << 4 | low);
    }
    return result;
}

} // namespace security
} // namespace vanetza

namespace std
{

size_t hash<vanetza::security::HashedId3>::operator()(const vanetza::security::HashedId3& hid3) const
{
    size_t seed = 0;
    for (uint8_t octet : hid3.octets) {
        boost::hash_combine(seed, octet);
    }
    return seed;
}

size_t hash<vanetza::security::HashedId8>::operator()(const vanetza::security::HashedId8& hid8) const
{
    size_t seed = 0;
    for (uint8_t octet : hid8.octets) {
        boost::hash_combine(seed, octet);
    }
    return seed;
}

} // namespace std