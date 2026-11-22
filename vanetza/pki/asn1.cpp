#include <vanetza/pki/asn1.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include <vanetza/asn1/support/OCTET_STRING.h>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/keys.hpp>
#include <vanetza/security/hash_algorithm.hpp>
#include <vanetza/security/sha.hpp>
#include <algorithm>
#include <cassert>
#include <climits>
#include <cstring>
#include <new>

namespace vanetza
{
namespace pki
{

using security::HashAlgorithm;
using security::KeyCompression;
using security::PublicKey;

ByteBuffer copy(const OCTET_STRING_t& octets)
{
    ByteBuffer buffer(octets.size);
    std::memcpy(buffer.data(), octets.buf, octets.size);
    return buffer;
}

const OCTET_STRING_t* get_signed_payload(const Vanetza_Security2_Ieee1609Dot2Content_t* content)
{
    const OCTET_STRING_t* payload = nullptr;
    if (content && content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        const Vanetza_Security2_SignedData_t* data = content->choice.signedData;
        if (data && data->tbsData && data->tbsData->payload) {
            const Vanetza_Security2_SignedDataPayload_t& spayload = *data->tbsData->payload;
            if (spayload.data && spayload.data->content &&
                spayload.data->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData) {
                payload = &spayload.data->content->choice.unsecuredData;
            }
        }
    }

    return payload;
}

bool MgmtData::decode(const Vanetza_Security2_Opaque_t& opaque)
{
    return wrapper::decode(opaque.buf, opaque.size);
}

expected<MgmtData> MgmtData::decode_expecting(const void* buffer, std::size_t size,
    Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected)
{
    MgmtData mgmt;
    if (!mgmt.decode(buffer, size)) {
        return make_error_code(Error::DecodingFailure);
    } else if (mgmt->content.present != expected) {
        return make_error_code(Error::UnexpectedContent);
    }
    return mgmt;
}

expected<MgmtData> MgmtData::decode_expecting(const Vanetza_Security2_Opaque_t& opaque,
    Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected)
{
    return decode_expecting(opaque.buf, opaque.size, expected);
}

expected<TlmCtlData> TlmCtlData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListTlm);
    if (!mgmt) {
        return mgmt.error();
    }
    return TlmCtlData { std::move(*mgmt) };
}

expected<TlmCtlData> TlmCtlData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<RcaCtlData> RcaCtlData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListRca);
    if (!mgmt) {
        return mgmt.error();
    }
    return RcaCtlData { std::move(*mgmt) };
}

expected<RcaCtlData> RcaCtlData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<EnrolmentResponseData> EnrolmentResponseData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_enrolmentResponse);
    if (!mgmt) {
        return mgmt.error();
    }
    return EnrolmentResponseData { std::move(*mgmt) };
}

expected<EnrolmentResponseData> EnrolmentResponseData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

expected<AuthorizationResponseData> AuthorizationResponseData::from_buffer(const void* buffer, std::size_t size)
{
    expected<MgmtData> mgmt = decode_expecting(buffer, size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_authorizationResponse);
    if (!mgmt) {
        return mgmt.error();
    }
    return AuthorizationResponseData { std::move(*mgmt) };
}

expected<AuthorizationResponseData> AuthorizationResponseData::from_opaque(const Vanetza_Security2_Opaque_t& opaque)
{
    return from_buffer(opaque.buf, opaque.size);
}

void copy(const OCTET_STRING_t& src, ByteBuffer& dst)
{
    static_assert(sizeof(ByteBuffer::value_type) == sizeof(char), "sizes do not match");

    dst.resize(src.size);
    std::copy_n(src.buf, src.size, dst.data());
}

void copy(const std::uint8_t* src, std::size_t size, OCTET_STRING_t& dst)
{
    // asn1c reports invalid arguments like a failed allocation, and its length is an int
    assert(src || size == 0);
    assert(size <= static_cast<std::size_t>(INT_MAX));
    if (OCTET_STRING_fromBuf(&dst, reinterpret_cast<const char*>(src), size) != 0) {
        throw std::bad_alloc();
    }
}

void copy(const ByteBuffer& src, OCTET_STRING_t& dst)
{
    copy(src.data(), src.size(), dst);
}

bool copy_left_padded(const ByteBuffer& src, OCTET_STRING_t& dst, std::size_t len)
{
    static_assert(sizeof(ByteBuffer::value_type) == sizeof(char), "sizes do not match");

    if (src.size() > len) {
        return false;
    } else if (src.size() == len) {
        copy(src, dst);
        assert(dst.size == len);
    } else {
        assert(len <= static_cast<std::size_t>(INT_MAX));
        std::string tmp;
        tmp.assign(len, '\0');
        std::copy(src.begin(), src.end(), std::next(tmp.begin(), len - src.size()));
        if (OCTET_STRING_fromBuf(&dst, tmp.data(), tmp.size()) != 0) {
            throw std::bad_alloc();
        }
    }
    return true;
}

bool fill_curve_point(const PublicKey& key, Vanetza_Security2_EccP256CurvePoint_t& point)
{
    switch (key.compression) {
        case KeyCompression::NoCompression:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256;
            return copy_left_padded(key.x, point.choice.uncompressedP256.x, 32) &&
                   copy_left_padded(key.y, point.choice.uncompressedP256.y, 32);
        case KeyCompression::Y0:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
            return copy_left_padded(key.x, point.choice.compressed_y_0, 32);
        case KeyCompression::Y1:
            point.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1;
            return copy_left_padded(key.x, point.choice.compressed_y_1, 32);
        default:
            return false;
    }
}

bool fill_curve_point(const PublicKey& key, Vanetza_Security2_EccP384CurvePoint_t& point)
{
    switch (key.compression) {
        case KeyCompression::NoCompression:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_uncompressedP384;
            return copy_left_padded(key.x, point.choice.uncompressedP384.x, 48) &&
                   copy_left_padded(key.y, point.choice.uncompressedP384.y, 48);
        case KeyCompression::Y0:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_0;
            return copy_left_padded(key.x, point.choice.compressed_y_0, 48);
        case KeyCompression::Y1:
            point.present = Vanetza_Security2_EccP384CurvePoint_PR_compressed_y_1;
            return copy_left_padded(key.x, point.choice.compressed_y_1, 48);
        default:
            return false;
    }
}

boost::optional<Vanetza_Security2_HashAlgorithm_t> convert(HashAlgorithm from)
{
    switch (from) {
        case HashAlgorithm::SHA256:
            return Vanetza_Security2_HashAlgorithm_sha256;
        case HashAlgorithm::SHA384:
            return Vanetza_Security2_HashAlgorithm_sha384;
        default:
            return boost::none;
    }
}

ByteBuffer to_buffer(const OCTET_STRING_t& input)
{
    return ByteBuffer { input.buf, input.buf + input.size };
}

std::string to_string(const OCTET_STRING_t& input)
{
    if (input.buf) {
        return std::string { reinterpret_cast<const char*>(input.buf), input.size };
    } else {
        return std::string {};
    }
}

bool operator==(const OCTET_STRING_t& lhs, const ByteBuffer& rhs)
{
    if (lhs.size == rhs.size()) {
        if (std::memcmp(lhs.buf, rhs.data(), lhs.size) == 0) {
            return true;
        }
    }
    return false;
}

bool operator!=(const OCTET_STRING_t& lhs, const ByteBuffer& rhs)
{
    return !(lhs == rhs);
}

bool operator==(const ByteBuffer& lhs, const OCTET_STRING_t& rhs)
{
    return rhs == lhs;
}

bool operator!=(const ByteBuffer& lhs, const OCTET_STRING_t& rhs)
{
    return !(rhs == lhs);
}

} // namespace pki
} // namespace vanetza
