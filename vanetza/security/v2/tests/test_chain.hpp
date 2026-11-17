#pragma once
#include <vanetza/common/clock.hpp>
#include <vanetza/common/expected.hpp>
#include <vanetza/security/key_reference.hpp>
#include <vanetza/security/v2/certificate.hpp>
#include <vanetza/security/v2/credential_provider.hpp>
#include <system_error>
#include <vector>

namespace vanetza
{
namespace security
{

class CryptoProvider;
class SecurityModule;

namespace v2
{

/**
 * Root, authorization authority (AA) and authorization ticket chain
 *
 * On request, AA signs altered tickets again. Keys are created by the security module and discarded
 * with the chain. Security module and crypto provider have to outlive the chain.
 */
class TestChain
{
public:
    TestChain(SecurityModule& module, CryptoProvider& crypto);
    TestChain(const TestChain&) = delete;
    TestChain& operator=(const TestChain&) = delete;
    ~TestChain();

    /**
     * Issue certificates valid from an hour before now
     * \return error, e.g. of the security module
     */
    std::error_code issue(Clock::time_point now);

    const Certificate& root_certificate() const { return m_root_certificate; }
    const Certificate& aa_certificate() const { return m_aa_certificate; }
    const Certificate& authorization_ticket() const { return m_credential.certificate; }

    /**
     * Ticket issued by issue() along with its AA and key held by the security module
     */
    const Credential& credential() const { return m_credential; }

    /**
     * Issue another ticket with a key of its own by the AA, e.g. of another station
     * \param now current time, the ticket is valid from an hour before
     * \return credential or error, e.g. of the security module
     */
    expected<Credential> issue_credential(Clock::time_point now);

    /**
     * Sign certificate by the AA, e.g. an altered ticket; its signer info is kept as is
     * \return error, e.g. of the security module
     */
    std::error_code sign_by_aa(Certificate& certificate) const;

private:
    SecurityModule& m_module;
    CryptoProvider& m_crypto;
    KeyReference m_root_key;
    KeyReference m_aa_key;
    std::vector<KeyReference> m_ticket_keys;
    Certificate m_root_certificate;
    Certificate m_aa_certificate;
    Credential m_credential;
};

} // namespace v2
} // namespace security
} // namespace vanetza
