#pragma once

namespace vanetza
{
namespace security
{

// PKI role of a certificate (TS 103 097 clause 7.2), its inference depends on the certificate format
enum class CertificateRole
{
    Unknown, // matches none of the below
    RootCa, // self-issued CA signing CTL and CRL (7.2.3)
    EnrolmentAuthority, // subordinate CA issuing enrolment credentials (7.2.4)
    AuthorizationAuthority, // subordinate CA issuing authorization tickets (7.2.4)
    EnrolmentCredential, // end entity with CertificateId name (7.2.2)
    AuthorizationTicket, // end entity with CertificateId none (7.2.1)
    TrustListManager, // self-issued, signs CTL, no certIssuePermissions (7.2.5)
};

} // namespace security
} // namespace vanetza
