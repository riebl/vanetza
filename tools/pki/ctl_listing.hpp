#pragma once

#include "security_module.hpp"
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

    void add_root_ca(const Vanetza_Security2_RootCaEntry_t&) override;
    void add_trust_list_manager(const Vanetza_Security2_TlmEntry_t&) override;
    void add_distribution_centre(const Vanetza_Security2_DcEntry_t&) override;
    void add_authorization_authority(const Vanetza_Security2_AaEntry_t&) override;
    void add_enrolment_authority(const Vanetza_Security2_EaEntry_t&) override;

private:
    CryptoProvider& m_crypto;
};

} // namespace pki
} // namespace vanetza
