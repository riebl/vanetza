#pragma once
#include <vanetza/common/byte_buffer.hpp>
#include <cstdint>

namespace vanetza
{
namespace security
{

// permission of an ITS application (IEEE 1609.2 PsidSsp), an empty SSP grants the PSID without restriction
struct PsidSsp
{
    std::uintmax_t psid;
    ByteBuffer ssp;
};

} // namespace security
} // namespace vanetza
