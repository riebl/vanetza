#pragma once

#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data-Encrypted.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data-Signed.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/keys.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/sha.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <array>
#include <cstdint>
#include <cstring>

// forward declaration
typedef struct OCTET_STRING OCTET_STRING_t;

namespace vanetza
{
namespace pki
{

// EtsiTs103097Data-Signed {EtsiTs102941Data}
using DataSigned_t = Vanetza_Security2_EtsiTs103097Data_Signed_121P0_t;
static asn_TYPE_descriptor_t& asn_DEF_DataSigned = asn_DEF_Vanetza_Security2_EtsiTs103097Data_Signed_121P0;

// EtsiTs103097Data-Encrypted {EtsiTs103097Data-SignedExternalPayload}
using DataEncrypted_t = Vanetza_Security2_EtsiTs103097Data_Encrypted_151P0_t;
static asn_TYPE_descriptor_t& asn_DEF_DataEncrypted = asn_DEF_Vanetza_Security2_EtsiTs103097Data_Encrypted_151P0;

ByteBuffer copy(const OCTET_STRING_t&);
const OCTET_STRING_t* get_signed_payload(const Vanetza_Security2_Ieee1609Dot2Content_t*);

class MgmtData : public asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t>;

    MgmtData() : asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t>(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data)
    {
    }

    using wrapper::decode;
    bool decode(const Vanetza_Security2_Opaque_t&);

protected:
    /**
     * Decode management data carrying the content variant `expected`.
     *
     * \return management data or error, Error::DecodingFailure or Error::UnexpectedContent
     */
    static expected<MgmtData> decode_expecting(const void* buffer, std::size_t size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected);
    static expected<MgmtData> decode_expecting(const Vanetza_Security2_Opaque_t&,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected);
};

// Management data known to carry a TLM certificate trust list.
class TlmCtlData : public MgmtData
{
public:
    TlmCtlData() = default;

    static expected<TlmCtlData> from_buffer(const void* buffer, std::size_t size);
    static expected<TlmCtlData> from_opaque(const Vanetza_Security2_Opaque_t&);

private:
    explicit TlmCtlData(MgmtData&& base) : MgmtData(std::move(base))
    {
    }
};

// Management data known to carry an RCA certificate trust list.
class RcaCtlData : public MgmtData
{
public:
    RcaCtlData() = default;

    static expected<RcaCtlData> from_buffer(const void* buffer, std::size_t size);
    static expected<RcaCtlData> from_opaque(const Vanetza_Security2_Opaque_t&);

private:
    explicit RcaCtlData(MgmtData&& base) : MgmtData(std::move(base))
    {
    }
};

// Management data known to carry an enrolment response.
class EnrolmentResponseData : public MgmtData
{
public:
    EnrolmentResponseData() = default;

    static expected<EnrolmentResponseData> from_buffer(const void* buffer, std::size_t size);
    static expected<EnrolmentResponseData> from_opaque(const Vanetza_Security2_Opaque_t&);

private:
    explicit EnrolmentResponseData(MgmtData&& base) : MgmtData(std::move(base))
    {
    }
};

// Management data known to carry an authorization response.
class AuthorizationResponseData : public MgmtData
{
public:
    AuthorizationResponseData() = default;

    static expected<AuthorizationResponseData> from_buffer(const void* buffer, std::size_t size);
    static expected<AuthorizationResponseData> from_opaque(const Vanetza_Security2_Opaque_t&);

private:
    explicit AuthorizationResponseData(MgmtData&& base) : MgmtData(std::move(base))
    {
    }
};

// false for an unknown key compression or coordinates exceeding the curve point's length
bool fill_curve_point(const security::PublicKey&, Vanetza_Security2_EccP256CurvePoint_t&);
bool fill_curve_point(const security::PublicKey&, Vanetza_Security2_EccP384CurvePoint_t&);

// copies into OCTET_STRING
void copy(const OCTET_STRING_t& src, ByteBuffer& dst);
void copy(const std::uint8_t* src, std::size_t size, OCTET_STRING_t& dst);
void copy(const ByteBuffer& src, OCTET_STRING_t& dst);
template<std::size_t N> void copy(const std::array<std::uint8_t, N>& src, OCTET_STRING_t& dst)
{
    copy(src.data(), src.size(), dst);
}
// false if source exceeds len
bool copy_left_padded(const ByteBuffer& src, OCTET_STRING_t& dst, std::size_t len);

// none for a hash algorithm without ASN.1 representation
boost::optional<Vanetza_Security2_HashAlgorithm_t> convert(security::HashAlgorithm);
ByteBuffer to_buffer(const OCTET_STRING_t&);

std::string to_string(const OCTET_STRING_t&);

/**
 * \brief strong-typed wrapper around asn1c-generated enum
 * 
 * \tparam Tag generated C enum
 * \tparam T underlying type
 */
template<typename Tag, typename T = long> struct asn1c_enum
{
    T value;
    constexpr explicit asn1c_enum(T v = T {}) : value(v)
    {
    }
};

template<typename Tag, typename T> constexpr bool operator==(asn1c_enum<Tag, T> l, asn1c_enum<Tag, T> r)
{
    return l.value == r.value;
}

template<typename Tag, typename T> constexpr bool operator!=(asn1c_enum<Tag, T> l, asn1c_enum<Tag, T> r)
{
    return l.value != r.value;
}

template<typename Tag, typename T> constexpr bool operator==(asn1c_enum<Tag, T> l, Tag r)
{
    return l.value == static_cast<T>(r);
}

template<typename Tag, typename T> constexpr bool operator!=(asn1c_enum<Tag, T> l, Tag r)
{
    return l.value != static_cast<T>(r);
}

template<typename Tag, typename T> constexpr bool operator==(Tag l, asn1c_enum<Tag, T> r)
{
    return static_cast<T>(l) == r.value;
}

template<typename Tag, typename T> constexpr bool operator!=(Tag l, asn1c_enum<Tag, T> r)
{
    return static_cast<T>(l) != r.value;
}

bool operator==(const OCTET_STRING_t&, const ByteBuffer&);
bool operator!=(const OCTET_STRING_t&, const ByteBuffer&);
bool operator==(const ByteBuffer&, const OCTET_STRING_t&);
bool operator!=(const ByteBuffer&, const OCTET_STRING_t&);

template<std::size_t N> bool operator==(const OCTET_STRING_t& lhs, const std::array<std::uint8_t, N>& rhs)
{
    return lhs.size == N && std::memcmp(lhs.buf, rhs.data(), N) == 0;
}

template<std::size_t N> bool operator!=(const OCTET_STRING_t& lhs, const std::array<std::uint8_t, N>& rhs)
{
    return !(lhs == rhs);
}

template<std::size_t N> bool operator==(const std::array<std::uint8_t, N>& lhs, const OCTET_STRING_t& rhs)
{
    return rhs == lhs;
}

template<std::size_t N> bool operator!=(const std::array<std::uint8_t, N>& lhs, const OCTET_STRING_t& rhs)
{
    return !(rhs == lhs);
}

} // namespace pki
} // namespace vanetza
