#pragma once
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <cstdint>

namespace vanetza
{
namespace security
{
namespace v3
{

// IEEE 1609.2 data of any content type, e.g. signed or encrypted
class SecuredData : public asn1::asn1c_oer_wrapper<asn1::EtsiTs103097Data>
{
public:
    SecuredData();

    std::uint8_t protocol_version() const;
    bool is_signed() const;
    bool is_encrypted() const;
};

} // namespace v3
} // namespace security
} // namespace vanetza
