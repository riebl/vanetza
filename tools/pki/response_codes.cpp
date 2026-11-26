#include "response_codes.hpp"
#include <boost/date_time/posix_time/posix_time_io.hpp>
#include <iostream>
#include <sstream>
#include <string>

namespace vanetza
{
namespace pki
{

boost::optional<std::string> expired_ec_note(const security::v3::CertificateView& ec, Clock::time_point now)
{
    if (ec.valid_until() >= now) {
        return boost::none;
    }
    std::ostringstream os;
    os.imbue(std::cout.getloc());
    os << "Note: EC expired at " << Clock::at(ec.valid_until())
       << ", possibly causing this rejection; enrol again by 'pki enrolment initial --force'";
    return os.str();
}

} // namespace pki
} // namespace vanetza
