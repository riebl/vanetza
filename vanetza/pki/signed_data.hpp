#pragma once

#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include <vanetza/pki/asn1.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Ieee1609Dot2Data.h)

namespace vanetza
{
namespace pki
{

class SignedData : public asn1::asn1c_oer_wrapper<DataSigned_t>
{
public:
    using wrapper = asn1::asn1c_oer_wrapper<DataSigned_t>;

    SignedData() : wrapper(asn_DEF_DataSigned)
    {
    }

    /**
     * Graft the envelope into a parent that takes over ownership.
     * Consuming: only callable on an rvalue, leaving the source empty.
     *
     * \param dest Ieee1609Dot2Data field of the parent to move the envelope into
     */
    void move_into(Vanetza_Security2_Ieee1609Dot2Data_t& dest) &&;
};

} // namespace pki
} // namespace vanetza
