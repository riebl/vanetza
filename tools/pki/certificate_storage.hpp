#pragma once

#include "certificate.hpp"
#include "hashed_id8.hpp"
#include <vanetza/common/expected.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

class CertificateStorage
{
public:
    class Visitor
    {
    public:
        virtual ~Visitor() = default;
        // visit a stored certificate's digest, false stops visiting
        virtual bool visit(const HashedId8&) = 0;
    };

    virtual ~CertificateStorage() = default;
    // certificate or error, e.g. Error::NotFound if none is stored
    virtual expected<Certificate> fetch(const HashedId8&) const = 0;
    // error, e.g. Error::MissingDigest for a certificate lacking a digest
    virtual std::error_code store(const Certificate&) = 0;
    // error, e.g. Error::NotFound if no certificate is stored
    virtual std::error_code erase(const HashedId8&) = 0;
    // visit digests of stored certificates until visitor stops, error of the storage medium
    virtual std::error_code visit(Visitor&) const = 0;
};

} // namespace pki
} // namespace vanetza
