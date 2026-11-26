#pragma once

#include <vanetza/security/psid_ssp.hpp>
#include <string>

namespace vanetza
{
namespace pki
{

using security::PsidSsp;

} // namespace pki

namespace security
{

// CLI11 finds the parser of "<PSID>[:<hex SSP>]" by argument-dependent lookup
bool lexical_cast(const std::string&, PsidSsp&);

} // namespace security
} // namespace vanetza
