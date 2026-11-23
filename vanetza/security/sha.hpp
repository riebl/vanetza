#ifndef SHA_HPP_ENSVKDXU
#define SHA_HPP_ENSVKDXU

#include <vanetza/common/byte_view.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <boost/variant/variant.hpp>
#include <array>
#include <cstdint>

namespace vanetza
{
namespace security
{

struct Sha256Hash
{
    static constexpr std::size_t length = 32;
    std::array<std::uint8_t, length> octets;
};

bool operator==(const Sha256Hash& lhs, const Sha256Hash& rhs);
bool operator!=(const Sha256Hash& lhs, const Sha256Hash& rhs);

struct Sha384Hash
{
    static constexpr std::size_t length = 48;
    std::array<std::uint8_t, length> octets;
};

bool operator==(const Sha384Hash& lhs, const Sha384Hash& rhs);
bool operator!=(const Sha384Hash& lhs, const Sha384Hash& rhs);

// hash of any supported algorithm, each of fixed size
using SomeHash = boost::variant<Sha256Hash, Sha384Hash>;

// algorithm the hash has been calculated by
HashAlgorithm hash_algorithm(const SomeHash&);

// octets of the hash, the view is valid as long as the hash
byte_view_range octets(const SomeHash&);

/**
 * \deprecated use CryptoProvider::calculate_sha256_hash
 */
Sha256Hash calculate_sha256_digest(const uint8_t* data, std::size_t len);

/**
 * \deprecated use CryptoProvider::calculate_sha384_hash
 */
Sha384Hash calculate_sha384_digest(const uint8_t* data, std::size_t len);

} // namespace security
} // namespace vanetza

#endif /* SHA_HPP_ENSVKDXU */

