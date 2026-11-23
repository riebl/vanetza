#include <vanetza/pki/crl_store.hpp>
#include <vanetza/common/hexstring.hpp>
#include <vanetza/pki/certificate_revocation_list.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/filesystem_storage.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <system_error>

namespace vanetza
{
namespace pki
{

using security::CryptoProvider;
using security::HashedId8;

expected<CrlFilesystemStore> CrlFilesystemStore::open(std::shared_ptr<CryptoProvider> crypto,
    const std::filesystem::path& root)
{
    std::error_code error;
    std::filesystem::create_directories(root, error);
    if (error) {
        return error;
    }

    CrlFilesystemStore store(std::move(crypto), root);
    error = security::persistence::visit_files(root, ".crl", [&store](const std::filesystem::path& path) -> std::error_code {
        const expected<ByteBuffer> buf = security::persistence::read_file(path);
        if (!buf) {
            return buf.error();
        }
        CertificateRevocationList crl;
        // an empty file is no CRL, see CertificateRevocationList::from_file, nor is one lacking issuer or payload
        if (!buf->empty() && crl.decode(*buf)) {
            static_cast<void>(store.index(crl));
        }
        return {};
    });
    if (error) {
        return error;
    }
    return store;
}

CrlFilesystemStore::CrlFilesystemStore(std::shared_ptr<CryptoProvider> crypto, const std::filesystem::path& root) :
    m_crypto(crypto), m_root(root)
{
}

std::error_code CrlFilesystemStore::store(const CertificateRevocationList& crl)
{
    const expected<HashedId8> issuer = index(crl);
    if (!issuer) {
        return issuer.error();
    }
    return write_item(filename(*issuer), crl);
}

bool CrlFilesystemStore::is_revoked(const security::HashedId8& issuer, const security::HashedId8& cert) const
{
    auto it = m_revoked.find(issuer);
    if (it == m_revoked.end()) {
        return false;
    }
    return it->second.count(cert) != 0;
}

std::filesystem::path CrlFilesystemStore::filename(const HashedId8& id) const
{
    return m_root / (hexstring_upper(id.octets) + ".crl");
}

expected<HashedId8> CrlFilesystemStore::index(const CertificateRevocationList& crl)
{
    auto issuer = crl.get_hashed_id8(*m_crypto);
    if (!issuer) {
        return make_error_code(Error::MissingDigest);
    }
    auto entries = crl.revoked_entries();
    if (!entries) {
        return make_error_code(Error::MissingPayload);
    }

    // Empty CRL is valid: it withdraws any prior revocations from this issuer.
    // Erase the existing bucket and only create a new one if there's content.
    m_revoked.erase(*issuer);
    if (!entries->empty()) {
        auto& bucket = m_revoked[*issuer];
        for (const auto& cert : *entries) {
            bucket.insert(cert);
        }
    }
    return *issuer;
}

} // namespace pki
} // namespace vanetza
