#include <vanetza/asn1/asn1c_error.hpp>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SequenceOfPsidSsp.h)
#include <vanetza/security/v3/psid_ssp.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

void append(asn1::SequenceOfPsidSsp& sequence, const PsidSsp& permission)
{
    auto entry = vanetza::asn1::make_unique<asn1::PsidSsp>();
    entry->psid = permission.psid;
    if (!permission.ssp.empty()) {
        entry->ssp = vanetza::asn1::allocate<asn1::ServiceSpecificPermissions>();
        entry->ssp->present = Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp;
        vanetza::asn1::assign(entry->ssp->choice.bitmapSsp, permission.ssp);
    }
    if (ASN_SEQUENCE_ADD(&sequence.list, entry.get()) != 0) {
        throw vanetza::asn1::asn1c_exception(vanetza::asn1::asn1c_error(vanetza::asn1::ErrorCode::OutOfMemory));
    }
    entry.release();
}

void assign(asn1::SequenceOfPsidSsp& sequence, const std::list<PsidSsp>& permissions)
{
    vanetza::asn1::reset(sequence);
    for (const PsidSsp& permission : permissions) {
        append(sequence, permission);
    }
}

} // namespace v3
} // namespace security
} // namespace vanetza
