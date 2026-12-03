#include <vanetza/common/position_provider.hpp>
#include <vanetza/common/position_fix.hpp>
#include <vanetza/common/runtime.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

DefaultCertificateValidator::DefaultCertificateValidator(const ChainValidator& chain) : m_chain(chain)
{
}

auto DefaultCertificateValidator::valid_for_signing(const CertificateView& signing_cert, ItsAid its_aid) -> Verdict
{
    if (!m_disable_time_checks && !m_runtime) {
        return Verdict::Misconfiguration;
    } else if (!m_disable_location_checks && (!m_position_provider || !m_location_checker)) {
        return Verdict::Misconfiguration;
    } else if (!signing_cert.valid_for_application(its_aid)) {
        return Verdict::InsufficientPermission;
    } else if (!m_disable_time_checks && !signing_cert.valid_at_timepoint(m_runtime->now())) {
        return Verdict::Expired;
    }

    const ChainValidator::Result chain = m_chain.validate_chain(signing_cert, its_aid);
    if (chain.verdict != Verdict::Valid) {
        return chain.verdict;
    }

    // certificate is valid worldwide if neither it nor its chain restricts the region
    const CertificateView* region =
        signing_cert.has_region_restriction() ? &signing_cert : chain.region_certificate.get();
    if (!m_disable_location_checks && region &&
            !region->valid_at_location(m_position_provider->position_fix(), m_location_checker)) {
        return Verdict::OutsideRegion;
    }
    return Verdict::Valid;
}

void DefaultCertificateValidator::use_runtime(const Runtime* runtime)
{
    m_runtime = runtime;
}

void DefaultCertificateValidator::use_position_provider(PositionProvider* provider)
{
    m_position_provider = provider;
}

void DefaultCertificateValidator::use_location_checker(const LocationChecker* checker)
{
    m_location_checker = checker;
}

void DefaultCertificateValidator::disable_time_checks(bool flag)
{
    m_disable_time_checks = flag;
}

void DefaultCertificateValidator::disable_location_checks(bool flag)
{
    m_disable_location_checks = flag;
}

} // namespace v3
} // namespace security
} // namespace vanetza
