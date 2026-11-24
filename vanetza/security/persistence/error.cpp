#include <vanetza/security/persistence/error.hpp>
#include <string>

namespace vanetza
{
namespace security
{
namespace persistence
{
namespace
{

class PersistenceCategory : public std::error_category
{
public:
    const char* name() const noexcept override
    {
        return "vanetza.persistence";
    }

    std::string message(int value) const override
    {
        switch (static_cast<PersistenceError>(value)) {
            case PersistenceError::MalformedContent:
                return "malformed content";
            case PersistenceError::ContentMismatch:
                return "content does not match its storage location";
            case PersistenceError::EncodingFailure:
                return "data cannot be encoded for storage";
            default:
                return "unknown persistence error";
        }
    }
};

} // namespace

const std::error_category& persistence_category() noexcept
{
    static const PersistenceCategory category {};
    return category;
}

std::error_code make_error_code(PersistenceError error) noexcept
{
    return std::error_code(static_cast<int>(error), persistence_category());
}

} // namespace persistence
} // namespace security
} // namespace vanetza
