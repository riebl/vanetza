#pragma once

#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/security/sha.hpp>

namespace vanetza
{
namespace pki
{

// True iff the response's requestHash echoes the request: the leftmost 16 octets of the request's SHA-256
bool check_request_hash(const security::Sha256Hash& request_digest, const ByteBuffer& response_hash);

} // namespace pki
} // namespace vanetza
