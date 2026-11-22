#pragma once

#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "security_module.hpp"
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include <vanetza/common/expected.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(CtlCommand.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs102941MessagesItss_TlmCertificateTrustListMessage.h)
#include <boost/optional/optional.hpp>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <system_error>

namespace vanetza
{
namespace pki
{

// forward declarations
class CertificateStorage;
class TrustListStorage;

/// \brief Visitor for the entries of a TLM certificate trust list.
class CtlVisitor
{
public:
    virtual ~CtlVisitor() = default;

    // add commands
    virtual void add_root_ca(const Vanetza_Security2_RootCaEntry_t&)
    {
    }

    virtual void add_trust_list_manager(const Vanetza_Security2_TlmEntry_t&)
    {
    }

    virtual void add_distribution_centre(const Vanetza_Security2_DcEntry_t&)
    {
    }

    virtual void add_authorization_authority(const Vanetza_Security2_AaEntry_t&)
    {
    }

    virtual void add_enrolment_authority(const Vanetza_Security2_EaEntry_t&)
    {
    }

    // delete commands
    virtual void remove_certificate(const Vanetza_Security2_HashedId8_t&)
    {
    }

    virtual void remove_distribution_centre(const Vanetza_Security2_Url_t&)
    {
    }
};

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

/**
 * \brief Exports the AA/EA certificates embedded in an RCA CTL to standalone storage.
 *
 * Run after a CTL has been validated and stored so downstream consumers (e.g. a
 * security stack) can load issuer certificates as plain cert files without
 * having to parse CTLs themselves.
 */
class CertificateExportVisitor : public CtlVisitor
{
public:
    // called for each AA or EA certificate that cannot be exported
    using Failure = std::function<void(CertificateRole, const std::error_code&)>;

    CertificateExportVisitor(std::shared_ptr<CertificateStorage> aa, std::shared_ptr<CertificateStorage> ea,
        Failure on_failure = nullptr);

    void add_authorization_authority(const Vanetza_Security2_AaEntry_t&) override;
    void add_enrolment_authority(const Vanetza_Security2_EaEntry_t&) override;

    std::size_t exported_aa_certificates() const { return m_exported_aa; }
    std::size_t exported_ea_certificates() const { return m_exported_ea; }

private:
    // true if certificate has been exported, failures are reported to on_failure
    bool store(CertificateStorage&, CertificateRole, const Vanetza_Security2_EtsiTs103097Certificate_t&);

    std::shared_ptr<CertificateStorage> m_aa;
    std::shared_ptr<CertificateStorage> m_ea;
    Failure m_on_failure;
    std::size_t m_exported_aa = 0;
    std::size_t m_exported_ea = 0;
};

class CertificateTrustList
{
public:
    CertificateTrustList();
    bool decode(const std::string&);
    bool decode(const ByteBuffer&);
    // encoded message, empty if it cannot be encoded (see error)
    ByteBuffer encode(asn1::asn1c_error& error) const;

    /**
     * Read the OER-encoded trust list message from a file and decode it.
     *
     * \return trust list or error, e.g. Error::NotFound or Error::DecodingFailure
     */
    static expected<CertificateTrustList> from_file(const std::filesystem::path&);

    boost::optional<HashedId8> get_hashed_id8(CryptoProvider&) const;

    /**
     * Per TS 102 941 v1.4.1 §6.3.4: full CTL carries the complete trust state
     * (only add commands); delta CTL carries changes (adds + deletes) on top of
     * the previous full list with ctlSequence one less than this one.
     *
     * Returns boost::none if the inner CtlFormat cannot be decoded.
     */
    boost::optional<bool> is_full_ctl() const;
    boost::optional<std::uint8_t> ctl_sequence() const;

    /**
     * Iterate the TLM certificate trust list entries through `visitor`.
     *
     * \return error, Error::MissingPayload, Error::DecodingFailure for malformed management data,
     *         or Error::UnexpectedContent for content that is not a TLM certificate trust list
     */
    std::error_code visit_tlm_ctl(CtlVisitor&) const;

    // Same as visit_tlm_ctl but for RCA certificate trust lists.
    std::error_code visit_rca_ctl(CtlVisitor&) const;

    void print() const;

    const Vanetza_Security2_EtsiTs103097Data_t& raw() const
    {
        return *m_asn1;
    }

private:
    asn1::asn1c_oer_wrapper<Vanetza_Security2_EtsiTs102941MessagesItss_TlmCertificateTrustListMessage_t> m_asn1;
};

struct EnrolmentAuthority
{
    Certificate certificate;
    std::string aa_access_point;
    std::string its_access_point;
};

struct AuthorizationAuthority
{
    Certificate certificate;
    std::string access_point;
};

/**
 * \brief Decoded view of a CertificateTrustList's commands.
 *
 * One instance processes a single CTL chain — either (full, delta, delta, ...)
 * from one RCA, or the same from one TLM. Mixing issuers (e.g. an RCA CTL and
 * an ECTL) on the same instance is unsupported: a full CTL clears all state,
 * so later content from a different issuer would silently wipe earlier content.
 * Build a fresh processor per chain.
 */
class CertificateTrustListProcessor
{
public:
    explicit CertificateTrustListProcessor(std::shared_ptr<CryptoProvider>);
    void process(const CertificateTrustList&);

    boost::optional<EnrolmentAuthority> get_enrolment_authority(const HashedId8&) const;
    boost::optional<AuthorizationAuthority> get_authorization_authority(const HashedId8&) const;
    boost::optional<Certificate> get_root_ca(const HashedId8&) const;
    boost::optional<Certificate> get_trust_list_manager(const HashedId8&) const;
    boost::optional<std::string> get_distribution_centre(const HashedId8&) const;

protected:
    void process(const Vanetza_Security2_CtlCommand_t&, const HashedId8& ctl_signer);
    void add(const Vanetza_Security2_CtlEntry_t&, const HashedId8& ctl_signer);
    void remove(const Vanetza_Security2_CtlDelete_t&);

    void add_root_ca(const Vanetza_Security2_RootCaEntry_t&);
    void add_authorization_authority(const Vanetza_Security2_AaEntry_t&, const HashedId8& ctl_signer); // signer = issuing RCA, key for AA map
    void add_enrolment_authority(const Vanetza_Security2_EaEntry_t&, const HashedId8& ctl_signer); // signer = issuing RCA, key for EA map
    void add_distribution_centre(const Vanetza_Security2_DcEntry_t&);
    void add_trust_list_manager(const Vanetza_Security2_TlmEntry_t&);

    void remove_certificate(const Vanetza_Security2_HashedId8_t&);
    void remove_dc(const Vanetza_Security2_Url_t&);

private:
    std::shared_ptr<CryptoProvider> m_crypto;
    std::map<HashedId8, EnrolmentAuthority> m_enrolment_authorities;
    std::map<HashedId8, AuthorizationAuthority> m_authorization_authorities;
    std::map<HashedId8, std::string> m_distribution_centres;
    std::map<HashedId8, Certificate> m_root_cas;
    std::map<HashedId8, Certificate> m_trust_list_managers;
};

/**
 * Fetch and process the stored CTL for `root_ca`.
 *
 * \return processor or error, e.g. Error::NoTrustList if no CTL is stored for `root_ca`
 */
expected<CertificateTrustListProcessor> process_stored_ctl(const TrustListStorage& trust_lists,
    std::shared_ptr<CryptoProvider> crypto, const HashedId8& root_ca);

/**
 * Require the EA/AA for `root_ca` to be listed and carry an encryption key.
 *
 * \return authority or error, Error::NoEnrolmentAuthority, Error::NoAuthorizationAuthority
 *         or Error::MissingEncryptionKey
 */
expected<EnrolmentAuthority> require_enrolment_authority(const CertificateTrustListProcessor&,
    const HashedId8& root_ca);
expected<AuthorizationAuthority> require_authorization_authority(const CertificateTrustListProcessor&,
    const HashedId8& root_ca);

} // namespace pki
} // namespace vanetza
