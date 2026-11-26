#pragma once

#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_EtsiTs102941Data.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data-Encrypted.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data-Signed.h)
#include <vanetza/common/expected.hpp>
#include <vanetza/pki/asn1_types.hpp>
#include <cstddef>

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

class MgmtData : public asn1::asn1c_oer_wrapper<asn1::EtsiTs102941Data>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<asn1::EtsiTs102941Data>;

    MgmtData() : wrapper(asn1::asn1_type_traits<asn1::EtsiTs102941Data>::descriptor())
    {
    }

    using wrapper::decode;
    bool decode(const asn1::Opaque&);

protected:
    /**
     * Decode management data carrying the content variant `expected`.
     *
     * \return management data or error, Error::DecodingFailure or Error::UnexpectedContent
     */
    static expected<MgmtData> decode_expecting(const void* buffer, std::size_t size,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected);
    static expected<MgmtData> decode_expecting(const asn1::Opaque&,
        Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR expected);
};

// Management data known to carry a TLM certificate trust list.
class TlmCtlData : public MgmtData
{
public:
    TlmCtlData() = default;

    static expected<TlmCtlData> from_buffer(const void* buffer, std::size_t size);
    static expected<TlmCtlData> from_opaque(const asn1::Opaque&);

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
    static expected<RcaCtlData> from_opaque(const asn1::Opaque&);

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
    static expected<EnrolmentResponseData> from_opaque(const asn1::Opaque&);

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
    static expected<AuthorizationResponseData> from_opaque(const asn1::Opaque&);

private:
    explicit AuthorizationResponseData(MgmtData&& base) : MgmtData(std::move(base))
    {
    }
};

} // namespace pki
} // namespace vanetza
