#include <vanetza/security/v3/certificate_store_error.hpp>
#include <string>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

class CertificateStoreCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.certificate_store";
    }

    std::string message(int value) const override
    {
        switch (static_cast<CertificateStoreError>(value)) {
            case CertificateStoreError::UnsuitableCertificate:
                return "certificate is unsuitable for this store";
            case CertificateStoreError::UncomputableDigest:
                return "certificate digest cannot be calculated";
            default:
                return "unknown certificate store error";
        }
    }
};

} // namespace

const std::error_category& certificate_store_category() noexcept
{
    static const CertificateStoreCategory category {};
    return category;
}

std::error_code make_error_code(CertificateStoreError error) noexcept
{
    return std::error_code(static_cast<int>(error), certificate_store_category());
}

} // namespace v3
} // namespace security
} // namespace vanetza
