#pragma once

#include "certificate.hpp"
#include <vanetza/common/clock.hpp>
#include <vanetza/pki/response_codes.hpp>
#include <boost/optional/optional.hpp>
#include <string>

namespace vanetza
{
namespace pki
{

/**
 * Note on a rejected request signed by an EC which has expired, a possible cause of the rejection
 * \return note if the EC has expired by now
 */
boost::optional<std::string> expired_ec_note(const security::v3::CertificateView& ec, Clock::time_point now);

} // namespace pki
} // namespace vanetza
