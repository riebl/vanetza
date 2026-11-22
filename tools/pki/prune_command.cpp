#include "prune_command.hpp"
#include "certificate.hpp"
#include "certificate_storage.hpp"
#include "certificate_trust_list.hpp"
#include "error.hpp"
#include "exception.hpp"
#include "hashed_id8.hpp"
#include "security_module.hpp"
#include "station_config.hpp"
#include "time.hpp"
#include "trust_list_storage.hpp"
#include <vanetza/common/visitor.hpp>
#include <vanetza/security/public_key.hpp>
#include <boost/date_time/posix_time/posix_time_io.hpp>
#include <boost/optional/optional.hpp>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <vector>

namespace vanetza
{
namespace pki
{

namespace
{

// Stream expired certs from one store to the visitor. Constant memory.
// Short output label of the certificate roles held by the scanned stores.
const char* role_label(CertificateRole role)
{
    switch (role) {
        case CertificateRole::RootCa:
            return "Root CA";
        case CertificateRole::TrustListManager:
            return "TLM";
        case CertificateRole::EnrolmentCredential:
            return "EC";
        case CertificateRole::AuthorizationTicket:
            return "AT";
        default:
            return "certificate";
    }
}

void scan_store_for_expired(CertificateStorage& store, CertificateRole role, Clock::time_point now, const StationConfiguration& station, bool force, PruneExpiredVisitor& visitor)
{
    const auto station_ec = station.get_ec_identifier();
    const auto station_root_ca = station.get_root_ca();
    auto scan = make_visitor<CertificateStorage::Visitor>([&](const HashedId8& id) {
        auto cert = store.fetch(id);
        if (!cert) {
            std::cerr << "warning: " << role_label(role) << " " << hexstring(id) << " could not be fetched ("
                      << cert.error().message() << "); ignoring for prune\n";
            return true;
        } else if (cert->valid_until() >= now) {
            return true;
        }

        const bool station_ref = (station_ec && *station_ec == id) || (station_root_ca && *station_root_ca == id);
        if (station_ref && !force) {
            visitor.on_skipped(role, id, *cert);
        } else {
            visitor.on_deletable(store, role, id, *cert);
        }
        return true;
    });

    if (std::error_code error = store.visit(scan)) {
        throw std::system_error(error, std::string("could not scan ") + role_label(role) + " certificates");
    }
}

// canonical hex string of certificate's verification key, empty if it has none
std::string public_key_hexstring(const Certificate& cert)
{
    const boost::optional<PublicKey> key = cert.get_public_key();
    return key ? security::canonical_hexstring(*key) : std::string {};
}

// Collect canonical-hex public keys from one store into the set.
void collect_pubkey_hexes_from_store(const CertificateStorage& store, const char* label,
    std::unordered_set<std::string>& out)
{
    auto collector = make_visitor<CertificateStorage::Visitor>([&](const HashedId8& id) {
        auto cert = store.fetch(id);
        if (!cert) {
            std::cerr << "warning: " << label << " " << hexstring(id) << " could not be fetched ("
                      << cert.error().message() << "); ignoring for prune\n";
            return true;
        }
        std::string hex = public_key_hexstring(*cert);
        if (!hex.empty()) {
            out.insert(std::move(hex));
        }
        return true;
    });

    if (std::error_code error = store.visit(collector)) {
        throw std::system_error(error, std::string("could not list ") + label + " certificates");
    }
}

// Format a cert entry for printing in expired-related output.
std::string format_expired_entry(CertificateRole role, const HashedId8& id, const Certificate& cert)
{
    std::ostringstream os;
    os.imbue(std::cout.getloc());
    os << "[" << role_label(role) << "] " << hexstring(id);
    const std::string name = cert.name();
    if (!name.empty()) {
        os << " \"" << name << "\"";
    }
    os << "  expired " << Clock::at(cert.valid_until());
    return os.str();
}

// Find the private key of a certificate; warns about module failures other than a missing key.
boost::optional<KeyReference> find_private_key(SecurityModule& module, const Certificate& cert)
{
    const boost::optional<PublicKey> public_key = cert.get_public_key();
    if (!public_key) {
        return boost::none;
    }
    const expected<KeyReference> key = module.find_signing_key(*public_key);
    if (key) {
        return *key;
    } else if (key.error() != security::SecurityModuleError::KeyNotFound) {
        std::cerr << "warning: looking up private key " << security::canonical_hexstring(*public_key)
                  << " failed: " << key.error().message() << "\n";
    }
    return boost::none;
}

class DryRunPrintExpiredVisitor : public PruneExpiredVisitor
{
public:
    // null security module keeps all private keys
    explicit DryRunPrintExpiredVisitor(SecurityModule* security) : m_security(security)
    {
    }

    void on_deletable(CertificateStorage&, CertificateRole role, const HashedId8& id, const Certificate& cert) override
    {
        std::cout << "  " << format_expired_entry(role, id, cert) << "\n";
        if (m_security && find_private_key(*m_security, cert)) {
            std::cout << "    + would discard private key " << public_key_hexstring(cert)
                      << "\n";
        }
        ++m_deletable;
    }

    void on_skipped(CertificateRole role, const HashedId8& id, const Certificate& cert) override
    {
        std::cout << "  " << format_expired_entry(role, id, cert) << "  [station-referenced, skipped — use --force]\n";
        ++m_skipped;
    }

    void on_summary() override
    {
        std::cout << "Would prune " << m_deletable << " certificate(s)";
        if (m_skipped) {
            std::cout << "; " << m_skipped << " skipped";
        }
        std::cout << ".\n";
    }

private:
    SecurityModule* m_security;
    std::size_t m_deletable = 0;
    std::size_t m_skipped = 0;
};

class ApplyExpiredVisitor : public PruneExpiredVisitor
{
public:
    // null security module keeps all private keys
    explicit ApplyExpiredVisitor(SecurityModule* security) : m_security(security)
    {
    }

    void on_deletable(CertificateStorage& store, CertificateRole role, const HashedId8& id, const Certificate& cert) override
    {
        if (const std::error_code error = store.erase(id)) {
            std::cerr << "warning: failed to erase " << role_label(role) << " " << hexstring(id) << ": "
                      << error.message() << "\n";
        } else {
            std::cout << "Removed " << role_label(role) << " " << hexstring(id) << "\n";
            ++m_removed;
            if (m_security) {
                discard_key(cert);
            }
        }
    }

    void on_skipped(CertificateRole role, const HashedId8& id, const Certificate&) override
    {
        std::cout << "Skipped " << role_label(role) << " " << hexstring(id)
                  << " — referenced by station config (--force to remove)\n";
    }

    void on_summary() override
    {
        std::cout << "Pruned " << m_removed << " certificate(s)";
        if (m_security) {
            std::cout << " and " << m_removed_keys << " private key(s)";
        }
        std::cout << ".\n";
    }

private:
    void discard_key(const Certificate& cert)
    {
        const boost::optional<KeyReference> key = find_private_key(*m_security, cert);
        if (!key) {
            return;
        }
        const std::string name = public_key_hexstring(cert);
        if (m_security->discard_key(*key)) {
            std::cout << "Removed private key " << name << "\n";
            ++m_removed_keys;
        } else {
            std::cerr << "warning: failed to discard private key " << name << "\n";
        }
    }

    SecurityModule* m_security;
    std::size_t m_removed = 0;
    std::size_t m_removed_keys = 0;
};

class DryRunPrintOrphansVisitor : public PruneOrphansVisitor
{
public:
    void on_orphan(const KeyReference&, const PublicKey& key) override
    {
        std::cout << "  " << security::canonical_hexstring(key) << "\n";
        ++m_count;
    }

    void on_keep(const PublicKey&) override
    {
        ++m_keep;
    }

    void on_summary() override
    {
        std::cout << "Would prune " << m_count << " orphan and keep " << m_keep << " private key(s).\n";
    }

private:
    std::size_t m_count = 0;
    std::size_t m_keep = 0;
};

class ApplyOrphansVisitor : public PruneOrphansVisitor
{
public:
    explicit ApplyOrphansVisitor(SecurityModule& security) : m_security(security)
    {
    }

    void on_orphan(const KeyReference& reference, const PublicKey& key) override
    {
        const std::string name = security::canonical_hexstring(key);
        if (m_security.discard_key(reference)) {
            std::cout << "Removed orphan private key " << name << "\n";
            ++m_removed;
        } else {
            std::cerr << "warning: failed to discard orphan private key " << name << "\n";
        }
    }

    void on_summary() override
    {
        std::cout << "Pruned " << m_removed << " orphan private key(s).\n";
    }

private:
    SecurityModule& m_security;
    std::size_t m_removed = 0;
};

// Collects the HashedId8 of every AA/EA certificate encountered while visiting RCA CTLs.
class IssuerCollector : public CtlVisitor
{
public:
    explicit IssuerCollector(CryptoProvider& crypto) : m_crypto(crypto)
    {
    }

    void add_authorization_authority(const Vanetza_Security2_AaEntry_t& entry) override
    {
        m_aa.insert(digest(entry.aaCertificate));
    }

    void add_enrolment_authority(const Vanetza_Security2_EaEntry_t& entry) override
    {
        m_ea.insert(digest(entry.eaCertificate));
    }

    const std::set<HashedId8>& authorization_authorities() const { return m_aa; }
    const std::set<HashedId8>& enrolment_authorities() const { return m_ea; }

private:
    // an issuer without digest would be pruned from storage, thus abort
    HashedId8 digest(const Vanetza_Security2_EtsiTs103097Certificate_t& cert) const
    {
        const boost::optional<HashedId8> id = security::v3::calculate_digest(m_crypto, cert);
        if (!id) {
            throw DecodingFailure("cannot calculate digest of CA certificate listed in CTL");
        }
        return *id;
    }

    CryptoProvider& m_crypto;
    std::set<HashedId8> m_aa;
    std::set<HashedId8> m_ea;
};

// Collects the canonical-hex name of every stored credential.
// Reports referenced keys right away and collects orphans, which are reported after listing because their handling
// may discard keys, which is forbidden while listing.
class OrphanCollector : public security::SigningKeyVisitor
{
public:
    OrphanCollector(const std::unordered_set<std::string>& referenced, PruneOrphansVisitor& visitor) :
        m_referenced(referenced), m_visitor(visitor)
    {
    }

    void visit(const KeyReference& reference, const PublicKey& key) override
    {
        if (m_referenced.find(security::canonical_hexstring(key)) == m_referenced.end()) {
            orphans.emplace_back(reference, key);
        } else {
            m_visitor.on_keep(key);
        }
    }

    std::vector<std::pair<KeyReference, PublicKey>> orphans;

private:
    const std::unordered_set<std::string>& m_referenced;
    PruneOrphansVisitor& m_visitor;
};

// Remove every cert in `store` whose HashedId8 is not in `keep`. Returns the number pruned.
std::size_t reconcile_issuer_store(CertificateStorage& store, const std::set<HashedId8>& keep, const char* label,
    bool dry_run)
{
    // collect superfluous certificates first as erasing them while visiting the storage is unspecified
    std::vector<HashedId8> superfluous;
    auto collector = make_visitor<CertificateStorage::Visitor>([&](const HashedId8& id) {
        if (keep.find(id) == keep.end()) {
            superfluous.push_back(id);
        }
        return true;
    });

    if (std::error_code error = store.visit(collector)) {
        throw std::system_error(error, std::string("could not list ") + label + " certificates");
    }
    std::size_t count = 0;
    for (const auto& id : superfluous) {
        if (dry_run) {
            std::cout << "  would remove " << label << " " << hexstring(id) << "\n";
            ++count;
        } else if (const std::error_code error = store.erase(id)) {
            std::cerr << "warning: failed to erase " << label << " " << hexstring(id) << ": "
                      << error.message() << "\n";
        } else {
            std::cout << "Removed " << label << " " << hexstring(id) << "\n";
            ++count;
        }
    }
    return count;
}

} // namespace

void prune_ctl(const MainConfig& cfg, bool dry_run)
{
    // Build the current set of trusted issuer certs from the CTLs stored per Root CA.
    IssuerCollector collector(*cfg.crypto);
    auto ctls = make_visitor<CertificateStorage::Visitor>([&](const HashedId8& rca) {
        auto ctl = cfg.trust_lists->fetch(rca);
        if (!ctl && ctl.error() != Error::NotFound && ctl.error() != Error::DecodingFailure) {
            // issuers of an unreadable CTL would be pruned, thus abort
            throw std::system_error(ctl.error(), "could not fetch CTL for " + hexstring(rca));
        } else if (ctl) {
            try {
                ctl->visit_rca_ctl(collector);
            } catch (const std::exception& e) {
                std::cerr << "warning: CTL for " << hexstring(rca) << " could not be parsed: " << e.what() << "\n";
            }
        }
        return true;
    });
    if (std::error_code error = cfg.root_ca->visit(ctls)) {
        // issuers of unlisted Root CAs would be pruned, thus abort
        throw std::system_error(error, "could not list Root CA certificates");
    }

    std::size_t count = 0;
    count += reconcile_issuer_store(*cfg.authorization_authorities, collector.authorization_authorities(), "AA", dry_run);
    count += reconcile_issuer_store(*cfg.enrolment_authorities, collector.enrolment_authorities(), "EA", dry_run);
    std::cout << (dry_run ? "Would prune " : "Pruned ") << count << " issuer certificate(s).\n";
}

void prune_expired(const MainConfig& cfg, Clock::time_point now, bool force, PruneExpiredVisitor& visitor)
{
    scan_store_for_expired(*cfg.root_ca, CertificateRole::RootCa, now, *cfg.station, force, visitor);
    scan_store_for_expired(*cfg.enrolment_credentials, CertificateRole::EnrolmentCredential, now, *cfg.station, force, visitor);
    scan_store_for_expired(*cfg.tlm, CertificateRole::TrustListManager, now, *cfg.station, force, visitor);
    scan_store_for_expired(*cfg.tickets, CertificateRole::AuthorizationTicket, now, *cfg.station, force, visitor);
    visitor.on_summary();
}

void prune_expired_tickets(const MainConfig& cfg, Clock::time_point now, bool dry_run)
{
    SecurityModule* security = cfg.security.get();
    if (dry_run) {
        std::cout << "Expired authorization tickets:\n";
        DryRunPrintExpiredVisitor visitor(security);
        scan_store_for_expired(*cfg.tickets, CertificateRole::AuthorizationTicket, now, *cfg.station, true, visitor);
        visitor.on_summary();
    } else {
        ApplyExpiredVisitor visitor(security);
        scan_store_for_expired(*cfg.tickets, CertificateRole::AuthorizationTicket, now, *cfg.station, true, visitor);
        visitor.on_summary();
    }
}

void prune_orphans(const MainConfig& cfg, PruneOrphansVisitor& visitor)
{
    std::unordered_set<std::string> referenced;
    collect_pubkey_hexes_from_store(*cfg.enrolment_credentials, "EC", referenced);
    collect_pubkey_hexes_from_store(*cfg.tickets, "AT", referenced);
    if (auto canonical_key = cfg.station->get_canonical_key()) {
        referenced.insert(security::canonical_hexstring(*canonical_key));
    }

    OrphanCollector collector(referenced, visitor);
    if (std::error_code ec = cfg.security->visit_signing_keys(collector)) {
        throw std::system_error(ec, "listing private keys");
    }
    for (const auto& orphan : collector.orphans) {
        visitor.on_orphan(orphan.first, orphan.second);
    }
    visitor.on_summary();
}

std::shared_ptr<CLI::App> build_prune_command(const MainConfig& cfg)
{
    auto app = std::make_shared<CLI::App>("housekeeping for stored credentials and certificates", "prune");

    auto orphans = app->add_subcommand("orphans", "remove private keys referenced by neither a certificate nor the canonical key");
    auto orphans_dry = orphans->add_flag("--dry-run,-n", "list only; do not delete");
    orphans->callback([&cfg, orphans_dry]() {
        if (orphans_dry->as<bool>()) {
            std::cout << "Orphan private keys:\n";
            DryRunPrintOrphansVisitor v;
            prune_orphans(cfg, v);
        } else {
            ApplyOrphansVisitor v(*cfg.security);
            prune_orphans(cfg, v);
        }
    });

    auto expired = app->add_subcommand("expired", "remove expired certificates");
    auto expired_dry = expired->add_flag("--dry-run,-n", "list only; do not delete");
    auto expired_force = expired->add_flag("--force", "also remove certs referenced by station config (EC, Root CA)");
    auto expired_keep =
        expired->add_flag("--keep-credentials", "keep corresponding private key when removing certificate");
    expired->callback([&cfg, expired_dry, expired_force, expired_keep]() {
        // null security module keeps private keys (--keep-credentials)
        SecurityModule* security = expired_keep->as<bool>() ? nullptr : cfg.security.get();
        const bool force = expired_force->as<bool>();
        if (expired_dry->as<bool>()) {
            std::cout << "Expired certificates:\n";
            DryRunPrintExpiredVisitor v(security);
            prune_expired(cfg, current_time(), force, v);
        } else {
            ApplyExpiredVisitor v(security);
            prune_expired(cfg, current_time(), force, v);
        }
    });

    auto ctl = app->add_subcommand("ctl", "remove exported AA/EA issuer certs no longer present in stored CTLs");
    auto ctl_dry = ctl->add_flag("--dry-run,-n", "list only; do not delete");
    ctl->callback([&cfg, ctl_dry]() {
        if (ctl_dry->as<bool>()) {
            std::cout << "Stale issuer certificates:\n";
        }
        prune_ctl(cfg, ctl_dry->as<bool>());
    });

    app->require_subcommand(1);
    return app;
}

} // namespace pki
} // namespace vanetza
