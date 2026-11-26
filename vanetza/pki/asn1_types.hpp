#pragma once
#include <vanetza/security/v3/asn1_types.hpp>

// forward declarations of base types
using IA5String_t = OCTET_STRING_t;
using Vanetza_Security2_EtsiTs103097Data_Signed_121P0_t = Vanetza_Security2_EtsiTs103097Data_t;

// aliases of TS 102 941 types in vanetza::pki::asn1 named without module prefix
#define FWD_PKI_STRUCT(alias, name) \
  typedef struct Vanetza_Security2_ ## name Vanetza_Security2_ ## name ## _t; \
  namespace vanetza { namespace pki { namespace asn1 { \
    using alias = ::Vanetza_Security2_ ## name ## _t; \
  }}} \
  extern "C" { extern asn_TYPE_descriptor_t asn_DEF_Vanetza_Security2_ ## name; } \
  namespace vanetza { namespace asn1 { \
    template<> struct asn1_type_traits<::Vanetza_Security2_ ## name> { \
      static asn_TYPE_descriptor_t& descriptor() { return ::asn_DEF_Vanetza_Security2_ ## name; } \
    }; \
  }}

#define FWD_PKI_TYPEDEF(alias, name, base) \
  using Vanetza_Security2_ ## name ## _t = base; \
  namespace vanetza { namespace pki { namespace asn1 { \
    using alias = ::Vanetza_Security2_ ## name ## _t; \
  }}}

FWD_PKI_STRUCT(AaEntry, AaEntry)
FWD_PKI_STRUCT(CtlCommand, CtlCommand)
FWD_PKI_STRUCT(CtlDelete, CtlDelete)
FWD_PKI_STRUCT(CtlEntry, CtlEntry)
FWD_PKI_STRUCT(CtlFormat, CtlFormat)
FWD_PKI_STRUCT(DcEntry, DcEntry)
FWD_PKI_STRUCT(EaEntry, EaEntry)
FWD_PKI_STRUCT(EtsiTs102941Data, EtsiTs102941MessagesItss_EtsiTs102941Data)
FWD_PKI_STRUCT(InnerAtRequest, InnerAtRequest)
FWD_PKI_STRUCT(InnerEcRequest, InnerEcRequest)
FWD_PKI_STRUCT(RootCaEntry, RootCaEntry)
FWD_PKI_STRUCT(SharedAtRequest, SharedAtRequest)
FWD_PKI_STRUCT(TlmEntry, TlmEntry)
FWD_PKI_STRUCT(ToBeSignedCrl, ToBeSignedCrl)

FWD_PKI_TYPEDEF(CrlEntry, CrlEntry, Vanetza_Security2_HashedId8_t)
FWD_PKI_TYPEDEF(Url, Url, IA5String_t)
FWD_PKI_TYPEDEF(CertificateRevocationListMessage, EtsiTs102941MessagesItss_CertificateRevocationListMessage,
    Vanetza_Security2_EtsiTs103097Data_Signed_121P0_t)
FWD_PKI_TYPEDEF(RcaCertificateTrustListMessage, EtsiTs102941MessagesItss_RcaCertificateTrustListMessage,
    Vanetza_Security2_EtsiTs103097Data_Signed_121P0_t)
FWD_PKI_TYPEDEF(TlmCertificateTrustListMessage, EtsiTs102941MessagesItss_TlmCertificateTrustListMessage,
    Vanetza_Security2_EtsiTs103097Data_Signed_121P0_t)

#undef FWD_PKI_STRUCT
#undef FWD_PKI_TYPEDEF

namespace vanetza
{
namespace pki
{
namespace asn1
{

// pki::asn1 extends the IEEE 1609.2 types and the asn1c helpers like security::v3::asn1
using namespace vanetza::asn1;
using namespace vanetza::security::v3::asn1;

} // namespace asn1
} // namespace pki
} // namespace vanetza
