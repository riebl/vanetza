#include "certificate_validation_v3.hpp"
#include <vanetza/common/position_provider.hpp>
#include <vanetza/common/runtime.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/location_checker.hpp>

namespace
{

class DefaultCertificateValidationV3 : public CertificateValidationV3
{
public:
    DefaultCertificateValidationV3(
        const vanetza::Runtime& runtime, vanetza::security::CryptoProvider& crypto,
        vanetza::PositionProvider& positioning, const vanetza::security::v3::LocationChecker& location_checker) :
        m_certificate_validator(m_chain_validator)
    {
        m_certificate_validator.use_runtime(&runtime);
        m_certificate_validator.use_position_provider(&positioning);
        m_certificate_validator.use_location_checker(&location_checker);
    }

    vanetza::security::v3::CertificateValidator& validator() override
    {
        return m_certificate_validator;
    }

    void add_chain_certificate(const vanetza::security::v3::Certificate&) override
    {
    }

private:
    vanetza::security::v3::NullChainValidator m_chain_validator;
    vanetza::security::v3::DefaultCertificateValidator m_certificate_validator;
};

} // namespace

std::unique_ptr<CertificateValidationV3> create_default_certificate_validation_v3(
    const vanetza::Runtime& runtime, vanetza::security::CryptoProvider& crypto,
    vanetza::PositionProvider& positioning, const vanetza::security::v3::LocationChecker& location_checker)
{
    return std::make_unique<DefaultCertificateValidationV3>(
        runtime, crypto, positioning, location_checker);
}
