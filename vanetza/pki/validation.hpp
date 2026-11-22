#pragma once

#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <boost/optional/optional.hpp>

namespace vanetza
{
namespace pki
{

class CertificateStorage;

bool validate(security::CryptoProvider&, const Vanetza_Security2_EtsiTs103097Data_t&, const security::v3::Certificate&);
bool validate(security::CryptoProvider&, const Vanetza_Security2_SignedData_t&, const Vanetza_Security2_Certificate_t&);

// True iff the response's requestHash echoes the request: the leftmost 16 octets of the request's SHA-256
bool check_request_hash(const security::Sha256Hash& request_digest, const ByteBuffer& response_hash);

const Vanetza_Security2_SignedData_t* get_signed_data(const Vanetza_Security2_EtsiTs103097Data_t&);
const Vanetza_Security2_Opaque_t* get_unsecured_data(const Vanetza_Security2_EtsiTs103097Data_t&);
bool signed_by(security::CryptoProvider&, const Vanetza_Security2_SignedData_t&, const security::HashedId8&);
security::HashAlgorithm get_hash_algorithm(const Vanetza_Security2_SignedData_t&);

// IEEE 1609.2 clause 5.3.1.2.2: Hash(Hash(tbs) || Hash(signer)), signer canonicalized, empty string if self-signed
template<typename Hash>
boost::optional<Hash> calculate_digest(security::CryptoProvider&, const Vanetza_Security2_ToBeSignedData_t&,
    const Vanetza_Security2_Certificate_t* signer);

template<>
boost::optional<security::Sha256Hash> calculate_digest(security::CryptoProvider&, const Vanetza_Security2_ToBeSignedData_t&,
    const Vanetza_Security2_Certificate_t*);

template<>
boost::optional<security::Sha384Hash> calculate_digest(security::CryptoProvider&, const Vanetza_Security2_ToBeSignedData_t&,
    const Vanetza_Security2_Certificate_t*);

} // namespace pki
} // namespace vanetza
