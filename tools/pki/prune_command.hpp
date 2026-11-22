#pragma once

#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "keys.hpp"
#include "main.hpp"
#include <vanetza/common/clock.hpp>
#include <vanetza/pki/certificate_storage.hpp>
#include <CLI/CLI.hpp>
#include <memory>
#include <string>

namespace vanetza
{
namespace pki
{

/**
 * Visitor that observes expired certificates streamed by `prune_expired`.
 * Methods are called once per certificate as it is encountered. The driver
 * performs no per-cert buffering.
 */
class PruneExpiredVisitor
{
public:
    virtual ~PruneExpiredVisitor() = default;

    /**
     * An expired certificate eligible for deletion.
     *
     * \param store backing store holding the cert; the visitor erases from it if needed
     * \param role  role of the cert given by its store
     */
    virtual void on_deletable(CertificateStorage& store, CertificateRole role, const HashedId8&, const Certificate&)
    {
    }

    /**
     * An expired certificate that is being skipped because it is referenced
     * by station configuration and `--force` was not specified.
     */
    virtual void on_skipped(CertificateRole role, const HashedId8&, const Certificate&)
    {
    }

    /// Called once after all stores have been fully iterated.
    virtual void on_summary()
    {
    }
};

/**
 * Stream every expired certificate in the cert and ticket stores through the
 * visitor. Memory is constant — no per-cert state is retained.
 *
 * \param now   cutoff for expiry: `cert.valid_until() < now` ⇒ expired
 * \param force if true, station-referenced certs go to `on_deletable` instead
 *              of `on_skipped`
 */
void prune_expired(const MainConfig& cfg, Clock::time_point now, bool force, PruneExpiredVisitor& visitor);

/**
 * Prune expired authorization tickets and discard their private keys from the security module.
 * `dry_run` lists without deleting.
 */
void prune_expired_tickets(const MainConfig& cfg, Clock::time_point now, bool dry_run);

/// Visitor for `prune_orphans`. Same streaming pattern.
class PruneOrphansVisitor
{
public:
    virtual ~PruneOrphansVisitor() = default;

    /// A private key eligible for deletion, by its security module reference and public key.
    virtual void on_orphan(const KeyReference&, const PublicKey&)
    {
    }

    /// A private key retained because a certificate or the station's canonical key references it.
    virtual void on_keep(const PublicKey&)
    {
    }

    /// Called once after all private keys have been listed.
    virtual void on_summary()
    {
    }
};

/**
 * Stream every private key listed by the security module through the visitor.
 * A private key is orphan unless a certificate in either store or the station's canonical key references it.
 */
void prune_orphans(const MainConfig& cfg, PruneOrphansVisitor& visitor);

/**
 * Reconcile the exported AA/EA issuer certificates against the currently stored
 * CTLs: remove any `.aa`/`.ea` cert whose HashedId8 is not present in the latest
 * stored CTL of any trusted Root CA. Prevents issuer certs orphaned by CTL
 * rotation from accumulating. `dry_run` lists without deleting.
 */
void prune_ctl(const MainConfig& cfg, bool dry_run);

// CLI subcommand tree.
std::shared_ptr<CLI::App> build_prune_command(const MainConfig&);

} // namespace pki
} // namespace vanetza
