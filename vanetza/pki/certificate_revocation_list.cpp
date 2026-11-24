#include <vanetza/pki/certificate_revocation_list.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(ToBeSignedCrl.h)
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/error.hpp>
#ifdef VANETZA_PKI_WITH_PERSISTENCE
#include <vanetza/security/persistence/file.hpp>
#endif
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/signed_data.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashedId8;

CertificateRevocationList::CertificateRevocationList() :
    m_asn1(asn_DEF_Vanetza_Security2_EtsiTs102941MessagesItss_CertificateRevocationListMessage)
{
}

bool CertificateRevocationList::decode(const std::string& buffer)
{
    return m_asn1.decode(buffer.data(), buffer.size());
}

bool CertificateRevocationList::decode(const ByteBuffer& buffer)
{
    return m_asn1.decode(buffer.data(), buffer.size());
}

ByteBuffer CertificateRevocationList::encode(asn1::asn1c_error& error) const
{
    return m_asn1.encode(error);
}

#ifdef VANETZA_PKI_WITH_PERSISTENCE
expected<CertificateRevocationList> CertificateRevocationList::from_file(const std::filesystem::path& path)
{
    return security::persistence::read_item<CertificateRevocationList>(path);
}
#endif

boost::optional<HashedId8> CertificateRevocationList::get_hashed_id8(CryptoProvider& crypto) const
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

boost::optional<std::vector<HashedId8>> CertificateRevocationList::revoked_entries() const
{
    const OCTET_STRING_t* opaque = security::v3::get_signed_payload(raw());
    if (!opaque) {
        return boost::none;
    }

    // Signed payload is an EtsiTs102941Data carrying the ToBeSignedCrl in its content CHOICE.
    MgmtData mgmt;
    if (!mgmt.decode(*opaque)) {
        return boost::none;
    }
    if (mgmt->content.present != Vanetza_Security2_EtsiTs102941MessagesItss_EtsiTs102941DataContent_PR_certificateRevocationList) {
        return boost::none;
    }
    const Vanetza_Security2_ToBeSignedCrl_t& tbs = mgmt->content.choice.certificateRevocationList;

    const auto& list = tbs.entries.list;
    std::vector<HashedId8> result;
    result.reserve(list.count);
    for (int i = 0; i < list.count; ++i) {
        const Vanetza_Security2_CrlEntry_t* entry = list.array[i];
        if (!entry) {
            continue;
        }
        result.push_back(security::create_hashed_id8(*entry));
    }
    return result;
}

} // namespace pki
} // namespace vanetza
