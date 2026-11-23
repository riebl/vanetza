#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SignedData.h)
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/signer_identifier.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

boost::optional<SignerIdentifier> signer_identifier(const asn1::SignedData& data)
{
    switch (data.signer.present) {
        case Vanetza_Security2_SignerIdentifier_PR_digest:
            return SignerIdentifier { &data.signer.choice.digest };
        case Vanetza_Security2_SignerIdentifier_PR_certificate: {
            const asn1::SequenceOfCertificate& certificates = data.signer.choice.certificate;
            if (certificates.list.count == 1 && certificates.list.array[0]) {
                const asn1::Certificate* certificate = certificates.list.array[0];
                return SignerIdentifier { certificate };
            } else {
                return boost::none;
            }
        }
        case Vanetza_Security2_SignerIdentifier_PR_self:
            return SignerIdentifier { SelfSigned {} };
        default:
            return boost::none;
    }
}

} // namespace v3
} // namespace security
} // namespace vanetza
