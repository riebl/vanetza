#include "ctl_listing.hpp"
#include "hashed_id8.hpp"
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <boost/date_time/posix_time/posix_time_io.hpp>
#include <iostream>
#include <string>

namespace vanetza
{
namespace pki
{

namespace
{

std::string build_ctl_name(CryptoProvider& crypto, const Vanetza_Security2_EtsiTs103097Certificate_t& cert)
{
    auto name = security::v3::get_name(cert);
    auto digest = security::v3::calculate_digest(crypto, cert);
    auto hid8 = digest ? hexstring(*digest) : std::string { "unknown" };
    if (name.empty()) {
        return "<HashedId8:" + hid8 + ">";
    } else {
        return name + " (" + hid8 + ")";
    }
}

} // namespace

void CtlListingVisitor::add_root_ca(const Vanetza_Security2_RootCaEntry_t& rca)
{
    std::cout << "- Root CA: " << build_ctl_name(m_crypto, rca.selfsignedRootCa) << "\n";
    std::cout << "|-> valid: from " << Clock::at(security::v3::valid_since(rca.selfsignedRootCa)) << " until "
              << Clock::at(security::v3::valid_until(rca.selfsignedRootCa)) << "\n";
}

void CtlListingVisitor::add_trust_list_manager(const Vanetza_Security2_TlmEntry_t& tlm)
{
    std::cout << "- TLM: " << build_ctl_name(m_crypto, tlm.selfSignedTLMCertificate) << "\n";
    std::cout << "|-> access point: " << asn1::to_string(tlm.accessPoint) << "\n";
}

void CtlListingVisitor::add_distribution_centre(const Vanetza_Security2_DcEntry_t& dc)
{
    std::cout << "- DC: " << asn1::to_string(dc.url) << "\n";
    for (int i = 0; i < dc.cert.list.count; ++i) {
        std::cout << "|-> for Root CA " << hexstring(security::create_hashed_id8(*dc.cert.list.array[i])) << "\n";
    }
}

void CtlListingVisitor::add_authorization_authority(const Vanetza_Security2_AaEntry_t& aa)
{
    std::cout << "- AA: " << asn1::to_string(aa.accessPoint) << "\n";
}

void CtlListingVisitor::add_enrolment_authority(const Vanetza_Security2_EaEntry_t& ea)
{
    std::cout << "- EA: " << asn1::to_string(ea.aaAccessPoint) << " [AA]\n";
    if (ea.itsAccessPoint) {
        std::cout << "- EA: " << asn1::to_string(*ea.itsAccessPoint) << " [ITS]\n";
    }
}

} // namespace pki
} // namespace vanetza
