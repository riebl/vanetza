#include <vanetza/pki/certificate_trust_list.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/certificate_storage.hpp>
#include <vanetza/pki/error.hpp>
#ifdef VANETZA_PKI_WITH_PERSISTENCE
#include <vanetza/security/persistence/file.hpp>
#endif
#include <vanetza/pki/trust_list_storage.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::CertificateRole;
using security::CryptoProvider;
using security::HashedId8;
using security::v3::Certificate;

CertificateTrustList::CertificateTrustList() : m_asn1(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_TlmCertificateTrustListMessage)
{
}

bool CertificateTrustList::decode(const std::string& buffer)
{
    return m_asn1.decode(buffer.data(), buffer.size());
}

bool CertificateTrustList::decode(const ByteBuffer& buffer)
{
    return m_asn1.decode(buffer.data(), buffer.size());
}

ByteBuffer CertificateTrustList::encode(asn1::asn1c_error& error) const
{
    return m_asn1.encode(error);
}

#ifdef VANETZA_PKI_WITH_PERSISTENCE
expected<CertificateTrustList> CertificateTrustList::from_file(const std::filesystem::path& path)
{
    return security::persistence::read_item<CertificateTrustList>(path);
}
#endif

namespace
{

// management data of a trust list message's signed payload
template<typename Data>
expected<Data> signed_management_data(const Vanetza_Security2_EtsiTs103097Data_t& message)
{
    const OCTET_STRING_t* payload = security::v3::get_signed_payload(message);
    if (!payload) {
        return make_error_code(Error::MissingPayload);
    }
    return Data::from_opaque(*payload);
}

template<class Commands> void dispatch_ctl_commands(const Commands& commands, CtlVisitor& visitor)
{
    for (int i = 0; i < commands.list.count; ++i) {
        const Vanetza_Security2_CtlCommand_t* cmd = commands.list.array[i];
        if (!cmd) {
            continue;
        } else if (cmd->present == Vanetza_Security2_CtlCommand_PR_add) {
            const Vanetza_Security2_CtlEntry_t& entry = cmd->choice.add;
            switch (entry.present) {
                case Vanetza_Security2_CtlEntry_PR_rca:
                    visitor.add_root_ca(entry.choice.rca);
                    break;
                case Vanetza_Security2_CtlEntry_PR_tlm:
                    visitor.add_trust_list_manager(entry.choice.tlm);
                    break;
                case Vanetza_Security2_CtlEntry_PR_dc:
                    visitor.add_distribution_centre(entry.choice.dc);
                    break;
                case Vanetza_Security2_CtlEntry_PR_aa:
                    visitor.add_authorization_authority(entry.choice.aa);
                    break;
                case Vanetza_Security2_CtlEntry_PR_ea:
                    visitor.add_enrolment_authority(entry.choice.ea);
                    break;
                default:
                    break;
            }
        } else if (cmd->present == Vanetza_Security2_CtlCommand_PR_delete) {
            const Vanetza_Security2_CtlDelete_t& del = cmd->choice.Delete;
            switch (del.present) {
                case Vanetza_Security2_CtlDelete_PR_cert:
                    visitor.remove_certificate(del.choice.cert);
                    break;
                case Vanetza_Security2_CtlDelete_PR_dc:
                    visitor.remove_distribution_centre(del.choice.dc);
                    break;
                default:
                    break;
            }
        }
    }
}

const Vanetza_Security2_CtlFormat_t* find_ctl_format(const Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941Data_t& mgmt)
{
    switch (mgmt.content.present) {
        case Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListRca:
            return &mgmt.content.choice.certificateTrustListRca;
        case Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateTrustListTlm:
            return &mgmt.content.choice.certificateTrustListTlm;
        default:
            return nullptr;
    }
}

} // namespace

std::error_code CertificateTrustList::visit_tlm_ctl(CtlVisitor& visitor) const
{
    const expected<TlmCtlData> mgmt = signed_management_data<TlmCtlData>(*m_asn1);
    if (!mgmt) {
        return mgmt.error();
    }
    dispatch_ctl_commands((*mgmt)->content.choice.certificateTrustListTlm.ctlCommands, visitor);
    return {};
}

std::error_code CertificateTrustList::visit_rca_ctl(CtlVisitor& visitor) const
{
    const expected<RcaCtlData> mgmt = signed_management_data<RcaCtlData>(*m_asn1);
    if (!mgmt) {
        return mgmt.error();
    }
    dispatch_ctl_commands((*mgmt)->content.choice.certificateTrustListRca.ctlCommands, visitor);
    return {};
}

boost::optional<bool> CertificateTrustList::is_full_ctl() const
{
    const OCTET_STRING_t* opaque = security::v3::get_signed_payload(raw());
    if (!opaque) {
        return boost::none;
    }
    MgmtData mgmt;
    if (!mgmt.decode(*opaque)) {
        return boost::none;
    }
    const Vanetza_Security2_CtlFormat_t* format = find_ctl_format(*mgmt);
    if (!format) {
        return boost::none;
    }
    return format->isFullCtl != 0;
}

boost::optional<std::uint8_t> CertificateTrustList::ctl_sequence() const
{
    const OCTET_STRING_t* opaque = security::v3::get_signed_payload(raw());
    if (!opaque) {
        return boost::none;
    }
    MgmtData mgmt;
    if (!mgmt.decode(*opaque)) {
        return boost::none;
    }
    const Vanetza_Security2_CtlFormat_t* format = find_ctl_format(*mgmt);
    if (!format) {
        return boost::none;
    }
    return static_cast<std::uint8_t>(format->ctlSequence);
}

boost::optional<HashedId8> CertificateTrustList::get_hashed_id8(CryptoProvider& crypto) const
{
    const Vanetza_Security2_SignedData_t* signed_data = security::v3::get_signed_data(raw());
    if (signed_data) {
        switch (signed_data->signer.present) {
            case Vanetza_Security2_SignerIdentifier_PR_digest:
                return security::create_hashed_id8(signed_data->signer.choice.digest);
            case Vanetza_Security2_SignerIdentifier_PR_certificate: {
                const Vanetza_Security2_SequenceOfCertificate_t& certs = signed_data->signer.choice.certificate;
                if (certs.list.count == 1 && certs.list.array[0]) {
                    return security::v3::calculate_digest(crypto, *certs.list.array[0]);
                }
            } break;
            default:
                break;
        }
    }

    return boost::none;
}

CertificateTrustListProcessor::CertificateTrustListProcessor(std::shared_ptr<CryptoProvider> crypto) :
    m_crypto(crypto)
{
}

void CertificateTrustListProcessor::process(const CertificateTrustList& ctl)
{
    const Vanetza_Security2_Opaque_t* payload = security::v3::get_signed_payload(ctl.raw());
    boost::optional<HashedId8> ctl_signer = ctl.get_hashed_id8(*m_crypto);
    if (!payload || !ctl_signer) {
        return;
    }

    MgmtData mgmt;
    if (!mgmt.decode(*payload)) {
        return;
    }

    const Vanetza_Security2_CtlFormat_t* format = find_ctl_format(*mgmt);
    if (!format) {
        return;
    }

    // Per TS 102 941 v1.4.1 §6.3.4: a full CTL is the complete trust state.
    // Drop everything before applying so entries absent from the new full list
    // don't linger. This is correct under the single-CTL-chain contract on this
    // processor (one instance per issuer; see class comment).
    if (format->isFullCtl) {
        m_enrolment_authorities.clear();
        m_authorization_authorities.clear();
        m_distribution_centres.clear();
        m_root_cas.clear();
        m_trust_list_managers.clear();
    }
    for (int i = 0; i < format->ctlCommands.list.count; ++i) {
        this->process(*format->ctlCommands.list.array[i], *ctl_signer);
    }
}

void CertificateTrustListProcessor::process(const Vanetza_Security2_CtlCommand_t& cmd, const HashedId8& ctl_signer)
{
    switch (cmd.present) {
        case Vanetza_Security2_CtlCommand_PR_add:
            add(cmd.choice.add, ctl_signer);
            break;
        case Vanetza_Security2_CtlCommand_PR_delete:
            remove(cmd.choice.Delete);
            break;
        default:
            // no op
            break;
    }
}

void CertificateTrustListProcessor::add(const Vanetza_Security2_CtlEntry_t& entry, const HashedId8& ctl_signer)
{
    switch (entry.present) {
        case Vanetza_Security2_CtlEntry_PR_aa:
            add_authorization_authority(entry.choice.aa, ctl_signer);
            break;
        case Vanetza_Security2_CtlEntry_PR_ea:
            add_enrolment_authority(entry.choice.ea, ctl_signer);
            break;
        case Vanetza_Security2_CtlEntry_PR_dc:
            add_distribution_centre(entry.choice.dc);
            break;
        case Vanetza_Security2_CtlEntry_PR_rca:
            add_root_ca(entry.choice.rca);
            break;
        case Vanetza_Security2_CtlEntry_PR_tlm:
            add_trust_list_manager(entry.choice.tlm);
            break;
        default:
            // no op
            break;
    }
}

void CertificateTrustListProcessor::remove(const Vanetza_Security2_CtlDelete_t& removal)
{
    switch (removal.present) {
        case Vanetza_Security2_CtlDelete_PR_cert:
            remove_certificate(removal.choice.cert);
            break;
        case Vanetza_Security2_CtlDelete_PR_dc:
            remove_dc(removal.choice.dc);
            break;
        default:
            // no op
            break;
    }
}

void CertificateTrustListProcessor::add_root_ca(const Vanetza_Security2_RootCaEntry_t& rca)
{
    // The RCA's self-signed certificate is the trust anchor; key by its own HashedId8.
    // The optional successorTo backlink (TS 102 941 v1.4.1 §6.3.4) is informational and
    // ignored here — see [[gap-link-certificates]] for the rollover mechanism.
    // an RCA without digest cannot be referenced, thus it is not trusted
    Certificate cert(rca.selfsignedRootCa);
    boost::optional<HashedId8> hid = cert.calculate_digest(*m_crypto);
    if (hid) {
        m_root_cas[*hid] = std::move(cert);
    }
}

void CertificateTrustListProcessor::add_authorization_authority(const Vanetza_Security2_AaEntry_t& entry,
    const HashedId8& ctl_signer)
{
    AuthorizationAuthority aa;
    aa.access_point.assign(reinterpret_cast<const char*>(entry.accessPoint.buf), entry.accessPoint.size);
    aa.certificate = Certificate(entry.aaCertificate);
    m_authorization_authorities[ctl_signer] = std::move(aa);
}

void CertificateTrustListProcessor::add_enrolment_authority(const Vanetza_Security2_EaEntry_t& entry,
    const HashedId8& ctl_signer)
{
    EnrolmentAuthority ea;
    ea.aa_access_point.assign(reinterpret_cast<const char*>(entry.aaAccessPoint.buf), entry.aaAccessPoint.size);
    if (entry.itsAccessPoint) {
        auto buf = reinterpret_cast<const char*>(entry.itsAccessPoint->buf);
        ea.its_access_point.assign(buf, entry.itsAccessPoint->size);
    }
    ea.certificate = Certificate(entry.eaCertificate);
    m_enrolment_authorities[ctl_signer] = std::move(ea);
}

void CertificateTrustListProcessor::add_distribution_centre(const Vanetza_Security2_DcEntry_t& dc)
{
    std::string url(reinterpret_cast<const char*>(dc.url.buf), dc.url.size);
    for (int i = 0; i < dc.cert.list.count; ++i) {
        const Vanetza_Security2_HashedId8_t* cert = dc.cert.list.array[i];
        if (!cert) {
            continue;
        }
        m_distribution_centres[security::create_hashed_id8(*cert)] = url;
    }
}

void CertificateTrustListProcessor::add_trust_list_manager(const Vanetza_Security2_TlmEntry_t& tlm)
{
    // CPOC access point (tlm.accessPoint) not tracked here; add a parallel map if callers need it.
    Certificate cert(tlm.selfSignedTLMCertificate);
    boost::optional<HashedId8> hid = cert.calculate_digest(*m_crypto);
    if (hid) {
        m_trust_list_managers[*hid] = std::move(cert);
    }
}

void CertificateTrustListProcessor::remove_certificate(const Vanetza_Security2_HashedId8_t& id)
{
    const HashedId8 hid = security::create_hashed_id8(id);
    m_enrolment_authorities.erase(hid);
    m_authorization_authorities.erase(hid);
    m_distribution_centres.erase(hid);
    m_root_cas.erase(hid);
    m_trust_list_managers.erase(hid);
}

void CertificateTrustListProcessor::remove_dc(const Vanetza_Security2_Url_t& url)
{
    std::string target(reinterpret_cast<const char*>(url.buf), url.size);
    for (auto it = m_distribution_centres.begin(); it != m_distribution_centres.end();) {
        if (it->second == target) {
            it = m_distribution_centres.erase(it);
        } else {
            ++it;
        }
    }
}

boost::optional<EnrolmentAuthority>
CertificateTrustListProcessor::get_enrolment_authority(const HashedId8& root_ca) const
{
    auto found = m_enrolment_authorities.find(root_ca);
    if (found != m_enrolment_authorities.end()) {
        return found->second;
    } else {
        return boost::none;
    }
}

boost::optional<AuthorizationAuthority>
CertificateTrustListProcessor::get_authorization_authority(const HashedId8& root_ca) const
{
    auto found = m_authorization_authorities.find(root_ca);
    if (found != m_authorization_authorities.end()) {
        return found->second;
    } else {
        return boost::none;
    }
}

boost::optional<Certificate> CertificateTrustListProcessor::get_root_ca(const HashedId8& digest) const
{
    auto found = m_root_cas.find(digest);
    if (found != m_root_cas.end()) {
        return found->second;
    }
    return boost::none;
}

boost::optional<Certificate> CertificateTrustListProcessor::get_trust_list_manager(const HashedId8& digest) const
{
    auto found = m_trust_list_managers.find(digest);
    if (found != m_trust_list_managers.end()) {
        return found->second;
    }
    return boost::none;
}

boost::optional<std::string> CertificateTrustListProcessor::get_distribution_centre(const HashedId8& cert_digest) const
{
    auto found = m_distribution_centres.find(cert_digest);
    if (found != m_distribution_centres.end()) {
        return found->second;
    }
    return boost::none;
}

CertificateExportVisitor::CertificateExportVisitor(
    std::shared_ptr<CertificateStorage> aa, std::shared_ptr<CertificateStorage> ea, Failure on_failure)
    : m_aa(std::move(aa)), m_ea(std::move(ea)), m_on_failure(std::move(on_failure))
{
}

void CertificateExportVisitor::add_authorization_authority(const Vanetza_Security2_AaEntry_t& entry)
{
    if (m_aa && store(*m_aa, CertificateRole::AuthorizationAuthority, entry.aaCertificate)) {
        ++m_exported_aa;
    }
}

void CertificateExportVisitor::add_enrolment_authority(const Vanetza_Security2_EaEntry_t& entry)
{
    if (m_ea && store(*m_ea, CertificateRole::EnrolmentAuthority, entry.eaCertificate)) {
        ++m_exported_ea;
    }
}

bool CertificateExportVisitor::store(CertificateStorage& storage, CertificateRole role,
    const Vanetza_Security2_EtsiTs103097Certificate_t& cert)
{
    const std::error_code error = storage.store(Certificate(cert));
    if (error && m_on_failure) {
        m_on_failure(role, error);
    }
    return !error;
}

expected<CertificateTrustListProcessor> process_stored_ctl(const TrustListStorage& trust_lists,
    std::shared_ptr<CryptoProvider> crypto, const HashedId8& root_ca)
{
    const expected<CertificateTrustList> ctl = trust_lists.fetch(root_ca);
    if (!ctl) {
        return ctl.error() == Error::NotFound ? make_error_code(Error::NoTrustList) : ctl.error();
    }
    CertificateTrustListProcessor processor(std::move(crypto));
    processor.process(*ctl);
    return processor;
}

expected<EnrolmentAuthority> require_enrolment_authority(const CertificateTrustListProcessor& processor,
    const HashedId8& root_ca)
{
    boost::optional<EnrolmentAuthority> ea = processor.get_enrolment_authority(root_ca);
    if (!ea) {
        return make_error_code(Error::NoEnrolmentAuthority);
    } else if (!ea->certificate.get_public_encryption_key()) {
        return make_error_code(Error::MissingEncryptionKey);
    }
    return std::move(*ea);
}

expected<AuthorizationAuthority> require_authorization_authority(const CertificateTrustListProcessor& processor,
    const HashedId8& root_ca)
{
    boost::optional<AuthorizationAuthority> aa = processor.get_authorization_authority(root_ca);
    if (!aa) {
        return make_error_code(Error::NoAuthorizationAuthority);
    } else if (!aa->certificate.get_public_encryption_key()) {
        return make_error_code(Error::MissingEncryptionKey);
    }
    return std::move(*aa);
}

} // namespace pki
} // namespace vanetza
