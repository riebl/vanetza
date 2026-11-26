#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <string>

namespace vanetza
{
namespace pki
{
namespace
{

class PkiCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.pki";
    }

    std::string message(int value) const override
    {
        switch (static_cast<Error>(value)) {
            case Error::DecodingFailure:
                return "decoding failed";
            case Error::MissingPayload:
                return "signed message carries no payload";
            case Error::UnexpectedContent:
                return "unexpected content";
            case Error::MissingDigest:
                return "no HashedId8 can be calculated";
            case Error::NoTrustList:
                return "no CTL is stored for the Root CA";
            case Error::NoEnrolmentAuthority:
                return "no Enrolment Authority is known for the Root CA";
            case Error::NoAuthorizationAuthority:
                return "no Authorization Authority is known for the Root CA";
            case Error::MissingEncryptionKey:
                return "certificate carries no encryption key";
            case Error::NotFound:
                return "not found";
            case Error::UnexpectedSigner:
                return "message is not signed by the expected authority";
            case Error::InvalidSignature:
                return "message signature does not verify";
            case Error::UnsupportedVersion:
                return "management data is of an unsupported version";
            case Error::MissingCertificate:
                return "successful response carries no certificate";
            case Error::InvalidRequest:
                return "request cannot be built from its parameters";
            default:
                return "unknown PKI error";
        }
    }

    bool equivalent(const std::error_code& code, int condition) const noexcept override
    {
        if (code == std::errc::no_such_file_or_directory) {
            return condition == static_cast<int>(Error::NotFound);
        } else if (code == security::persistence::PersistenceError::MalformedContent) {
            return condition == static_cast<int>(Error::DecodingFailure);
        }
        return std::error_category::equivalent(code, condition);
    }
};

} // namespace

const std::error_category& pki_category() noexcept
{
    static const PkiCategory category {};
    return category;
}

std::error_condition make_error_condition(Error error) noexcept
{
    return std::error_condition(static_cast<int>(error), pki_category());
}

std::error_code make_error_code(Error error) noexcept
{
    return std::error_code(static_cast<int>(error), pki_category());
}

} // namespace pki
} // namespace vanetza
