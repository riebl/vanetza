#pragma once

#include <vanetza/common/expected.hpp>
#include <vanetza/pki/error.hpp>
#include <boost/optional/optional.hpp>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>

namespace vanetza
{
namespace pki
{

class DecodingFailure : public std::runtime_error
{
    using std::runtime_error::runtime_error;
};

class VerificationFailure : public std::runtime_error
{
    using std::runtime_error::runtime_error;
};

class UsageError : public std::runtime_error
{
public:
    explicit UsageError(const std::string& problem) : std::runtime_error(problem) {}
    UsageError(const std::string& problem, const std::string& remedy) :
        std::runtime_error(problem), m_remedy(remedy)
    {
    }

    const std::string& remedy() const { return m_remedy; }

private:
    std::string m_remedy;
};

// value of an optional result, otherwise throws Exception carrying message
template<typename Exception = std::runtime_error, typename T>
T value_or_throw(boost::optional<T> result, const std::string& message)
{
    if (!result) {
        throw Exception(message);
    }
    return std::move(*result);
}

// value of an expected result, otherwise throws Exception carrying context and the result's error
template<typename Exception = std::system_error, typename T>
T value_or_throw(expected<T> result, const std::string& context)
{
    if (!result) {
        if constexpr (std::is_same<Exception, std::system_error>::value) {
            throw std::system_error(result.error(), context);
        } else {
            throw Exception(context + ": " + result.error().message());
        }
    }
    return std::move(*result);
}

/**
 * Unwrap a PKI response, an unexpected signer or invalid signature is a VerificationFailure
 * \throws VerificationFailure or DecodingFailure for an erroneous response
 */
template<typename T>
T response_or_throw(expected<T> response, const std::string& context)
{
    if (!response) {
        const std::error_code& error = response.error();
        const std::string problem = context + ": " + error.message();
        if (error == Error::UnexpectedSigner || error == Error::InvalidSignature) {
            throw VerificationFailure(problem);
        } else {
            throw DecodingFailure(problem);
        }
    }
    return std::move(*response);
}

// throws std::system_error carrying error and context if there is an error
inline void throw_if_error(const std::error_code& error, const std::string& context)
{
    if (error) {
        throw std::system_error(error, context);
    }
}

} // namespace pki
} // namespace vanetza
