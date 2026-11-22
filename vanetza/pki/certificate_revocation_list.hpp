#pragma once

#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_CertificateRevocationListMessage.h)
#include <vanetza/common/expected.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <boost/optional/optional.hpp>
#ifdef VANETZA_PKI_WITH_PERSISTENCE
#include <filesystem>
#endif
#include <string>
#include <vector>

namespace vanetza
{
namespace pki
{

class CertificateRevocationList
{
public:
    CertificateRevocationList();
    bool decode(const std::string&);
    bool decode(const ByteBuffer&);
    // encoded message, empty if it cannot be encoded (see error)
    ByteBuffer encode(asn1::asn1c_error& error) const;

#ifdef VANETZA_PKI_WITH_PERSISTENCE
    /**
     * Read the OER-encoded CRL message from a file and decode it.
     *
     * \return CRL or error, e.g. Error::NotFound or Error::DecodingFailure
     */
    static expected<CertificateRevocationList> from_file(const std::filesystem::path&);
#endif

    boost::optional<security::HashedId8> get_hashed_id8(security::CryptoProvider&) const;

    /**
     * Decode the signed payload and return the revoked HashedId8 entries.
     * An empty vector is valid: CRLs are reissued periodically even when
     * nothing is revoked. boost::none indicates a decode failure.
     */
    boost::optional<std::vector<security::HashedId8>> revoked_entries() const;

    const Vanetza_Security2_EtsiTs103097Data_t& raw() const
    {
        return *m_asn1;
    }

private:
    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_CertificateRevocationListMessage_t> m_asn1;
};

} // namespace pki
} // namespace vanetza
