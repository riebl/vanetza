#include "hashed_id8.hpp"
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/asn1_types.hpp>
#include <vanetza/pki/certificate_trust_list.hpp>
#include <vanetza/security/v3/hashed_id.hpp>

namespace vanetza
{
namespace pki
{

boost::optional<std::string> lookup_dc_url(const std::filesystem::path& ectl_file, const HashedId8& root_ca)
{
    struct DcUrlFinder : CtlVisitor
    {
        const HashedId8& root_ca;
        boost::optional<std::string> url;

        explicit DcUrlFinder(const HashedId8& ca) : root_ca(ca)
        {
        }

        void add_distribution_centre(const asn1::DcEntry& dc) override
        {
            if (url) {
                return;
            }
            for (int j = 0; j < dc.cert.list.count; ++j) {
                if (dc.cert.list.array[j] && *dc.cert.list.array[j] == root_ca) {
                    url = asn1::to_string(dc.url);
                    return;
                }
            }
        }
    };

    const expected<CertificateTrustList> ctl = CertificateTrustList::from_file(ectl_file);
    DcUrlFinder finder { root_ca };
    if (!ctl || ctl->visit_tlm_ctl(finder)) {
        // ECTL missing or malformed: treat as "no DC URL available"
        return boost::none;
    }
    return finder.url;
}

} // namespace pki
} // namespace vanetza
