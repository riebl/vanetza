#pragma once

#include "security_module.hpp"
#include <vanetza/pki/asn1_types.hpp>
#include <vanetza/pki/certificate_trust_list.hpp>

namespace vanetza
{
namespace pki
{

/**
 * \brief Prints CTL entries to stdout as a human-readable tree.
 *
 * Works for both RCA CTLs (visit_rca_ctl) and TLM CTLs/ECTLs (visit_tlm_ctl).
 */
class CtlListingVisitor : public CtlVisitor
{
public:
    explicit CtlListingVisitor(CryptoProvider& crypto) : m_crypto(crypto)
    {
    }

    void add_root_ca(const asn1::RootCaEntry&) override;
    void add_trust_list_manager(const asn1::TlmEntry&) override;
    void add_distribution_centre(const asn1::DcEntry&) override;
    void add_authorization_authority(const asn1::AaEntry&) override;
    void add_enrolment_authority(const asn1::EaEntry&) override;

private:
    CryptoProvider& m_crypto;
};

} // namespace pki
} // namespace vanetza
