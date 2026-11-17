#include "prune_command.hpp"
#include "certificate.hpp"
#include "certificate_filesystem_storage.hpp"
#include "hashed_id8.hpp"
#include "openssl_security_module.hpp"
#include "stub_certificate.hpp"
#include "stub_station_configuration.hpp"
#include "time.hpp"
#include "unique_test_directory.hpp"
#include <vanetza/security/memory_credential_storage.hpp>
#include <vanetza/security/public_key.hpp>
#include <gtest/gtest.h>
#include <chrono>
#include <memory>
#include <set>
#include <string>
#include <system_error>
#include <vector>

using vanetza::Clock;

namespace vanetza
{
namespace pki
{
namespace
{

PublicKey make_random_pubkey()
{
    // Tests derive the canonical hex from the returned public key so test data
    // stays self-consistent.
    return derive_public_key(generate_private_key(KeyType::BrainpoolP256r1));
}

class PruneTestFixture : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root = create_unique_test_directory("pki_unit_test_prune");

        cfg.credentials = std::make_shared<security::MemoryCredentialStorage>();
        cfg.security = std::make_shared<OpenSslSecurityModule>(cfg.credentials);
        cfg.crypto = std::make_shared<OpenSslCryptoProvider>();
        const auto certs_dir = root / "certs";
        cfg.root_ca = std::make_shared<CertificateFilesystemStorage>(cfg.crypto, certs_dir, ".rca");
        cfg.enrolment_credentials = std::make_shared<CertificateFilesystemStorage>(cfg.crypto, certs_dir, ".ec");
        cfg.tlm = std::make_shared<CertificateFilesystemStorage>(cfg.crypto, certs_dir, ".tlm");
        cfg.tickets = std::make_shared<CertificateFilesystemStorage>(cfg.crypto, certs_dir, ".at");
        cfg.station = std::make_shared<StubStationConfiguration>();
    }

    void TearDown() override
    {
        std::filesystem::remove_all(root);
    }

    // Public key of a private key created by the security module.
    PublicKey create_module_key()
    {
        return cfg.security->public_key(cfg.security->create_signing_key(KeyType::BrainpoolP256r1).value()).value();
    }

    // Stub certificate of key, expired at current_time()
    Certificate expired_certificate(const PublicKey& key)
    {
        return build_stub_certificate(key, nullptr, current_time() - std::chrono::hours(48), std::chrono::hours(1));
    }

    // Run the prune command line, e.g. "expired --dry-run".
    void run_prune(const std::string& args)
    {
        build_prune_command(cfg)->parse(args, false);
    }

    // Typed accessor for the StubStationConfiguration held in cfg.station.
    StubStationConfiguration& station()
    {
        return static_cast<StubStationConfiguration&>(*cfg.station);
    }

    std::filesystem::path root;
    MainConfig cfg;
};

constexpr auto NOW = std::chrono::seconds(1'700'000'000);
Clock::time_point at_offset(std::chrono::seconds offset)
{
    return Clock::time_point(NOW + offset);
}

struct ExpiredRecord
{
    CertificateRole role;
    HashedId8 id;
    std::string name;
    Clock::time_point expires_at;
    bool skipped;
};

class RecordingExpiredVisitor : public PruneExpiredVisitor
{
public:
    void on_deletable(CertificateStorage&, CertificateRole role, const HashedId8& id, const Certificate& c) override
    {
        records.push_back({ role, id, c.get_name(), c.valid_until(), false });
    }

    void on_skipped(CertificateRole role, const HashedId8& id, const Certificate& c) override
    {
        records.push_back({ role, id, c.get_name(), c.valid_until(), true });
    }

    void on_summary() override
    {
        ++summary_count;
    }

    std::vector<ExpiredRecord> records;
    std::size_t summary_count = 0;
};

class RecordingOrphansVisitor : public PruneOrphansVisitor
{
public:
    void on_orphan(const std::string& hex) override
    {
        orphans.push_back(hex);
    }

    void on_summary() override
    {
        ++summary_count;
    }

    std::vector<std::string> orphans;
    std::size_t summary_count = 0;
};

// supports none of the optional credential storage operations
class MandatoryOnlyCredentialStorage : public CredentialStorage
{
public:
    void store(const PublicKey&, const PrivateKey&) override {}
    boost::optional<PrivateKey> fetch(const PublicKey&) override { return boost::none; }
    bool discard(const PublicKey&) override { return false; }
};

// discards orphans like the orphans subcommand without --dry-run
class DiscardingOrphansVisitor : public PruneOrphansVisitor
{
public:
    explicit DiscardingOrphansVisitor(CredentialStorage& credentials) : m_credentials(credentials) {}

    void on_orphan(const std::string& hex) override
    {
        EXPECT_TRUE(m_credentials.discard(hex).value());
    }

private:
    CredentialStorage& m_credentials;
};

} // anonymous namespace

} // namespace pki
} // namespace vanetza

using namespace vanetza::pki;

TEST_F(PruneTestFixture, prune_expired_picks_certs_with_valid_until_in_past)
{
    PublicKey live = make_random_pubkey();
    PublicKey dead = make_random_pubkey();
    cfg.enrolment_credentials->store(build_stub_certificate(live, nullptr, at_offset(std::chrono::seconds(0)),
        std::chrono::hours(1)));
    auto dead_cert = build_stub_certificate(dead, nullptr, at_offset(std::chrono::seconds(-86400)),
        std::chrono::hours(1));
    cfg.enrolment_credentials->store(dead_cert);

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    ASSERT_EQ(1u, v.records.size());
    EXPECT_FALSE(v.records[0].skipped);
    EXPECT_EQ(CertificateRole::EnrolmentCredential, v.records[0].role);
    EXPECT_EQ(dead_cert.calculate_hashed_id8(*cfg.crypto), v.records[0].id);
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_expired_reports_role_given_by_store)
{
    // stub certificates match no role profile, thus roles stem from their stores
    cfg.root_ca->store(expired_certificate(make_random_pubkey()));
    cfg.enrolment_credentials->store(expired_certificate(make_random_pubkey()));
    cfg.tlm->store(expired_certificate(make_random_pubkey()));
    cfg.tickets->store(expired_certificate(make_random_pubkey()));

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    std::set<CertificateRole> roles;
    for (const auto& r : v.records) {
        roles.insert(r.role);
    }
    const std::set<CertificateRole> expected = { CertificateRole::RootCa, CertificateRole::EnrolmentCredential,
        CertificateRole::Tlm, CertificateRole::AuthorizationTicket };
    EXPECT_EQ(4u, v.records.size());
    EXPECT_EQ(expected, roles);
}

TEST_F(PruneTestFixture, prune_expired_skips_station_referenced_without_force)
{
    PublicKey ec_key = make_random_pubkey();
    auto ec = build_stub_certificate(ec_key, nullptr, at_offset(std::chrono::seconds(-86400)), std::chrono::hours(1));
    HashedId8 ec_id = ec.calculate_hashed_id8(*cfg.crypto);
    cfg.enrolment_credentials->store(ec);
    station().set_ec_identifier(ec_id);

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    ASSERT_EQ(1u, v.records.size());
    EXPECT_TRUE(v.records[0].skipped);
    EXPECT_EQ(ec_id, v.records[0].id);
}

TEST_F(PruneTestFixture, prune_expired_force_removes_station_referenced)
{
    PublicKey ec_key = make_random_pubkey();
    auto ec = build_stub_certificate(ec_key, nullptr, at_offset(std::chrono::seconds(-86400)), std::chrono::hours(1));
    HashedId8 ec_id = ec.calculate_hashed_id8(*cfg.crypto);
    cfg.enrolment_credentials->store(ec);
    station().set_ec_identifier(ec_id);

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v); // without force: skipped

    ASSERT_EQ(1u, v.records.size());
    EXPECT_TRUE(v.records[0].skipped);

    RecordingExpiredVisitor v2;
    prune_expired(cfg, Clock::time_point(NOW), true, v2); // with force: deletable
    ASSERT_EQ(1u, v2.records.size());
    EXPECT_FALSE(v2.records[0].skipped);
    EXPECT_EQ(ec_id, v2.records[0].id);
}

TEST_F(PruneTestFixture, prune_expired_keeps_not_yet_valid_certs)
{
    PublicKey future = make_random_pubkey();
    cfg.enrolment_credentials->store(build_stub_certificate(future, nullptr, at_offset(std::chrono::seconds(86400)),
        std::chrono::hours(1)));

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    EXPECT_TRUE(v.records.empty());
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, expired_command_discards_private_keys_by_security_module)
{
    const PublicKey ec_key = create_module_key();
    const PublicKey at_key = create_module_key();
    cfg.enrolment_credentials->store(expired_certificate(ec_key));
    cfg.tickets->store(expired_certificate(at_key));

    run_prune("expired");

    EXPECT_TRUE(cfg.enrolment_credentials->list().empty());
    EXPECT_TRUE(cfg.tickets->list().empty());
    EXPECT_FALSE(cfg.security->find_signing_key(ec_key).has_value());
    EXPECT_FALSE(cfg.security->find_signing_key(at_key).has_value());
}

TEST_F(PruneTestFixture, expired_command_keep_credentials_keeps_private_keys)
{
    const PublicKey ec_key = create_module_key();
    cfg.enrolment_credentials->store(expired_certificate(ec_key));

    run_prune("expired --keep-credentials");

    EXPECT_TRUE(cfg.enrolment_credentials->list().empty());
    EXPECT_TRUE(cfg.security->find_signing_key(ec_key).has_value());
}

TEST_F(PruneTestFixture, expired_command_dry_run_keeps_certificates_and_keys)
{
    const PublicKey ec_key = create_module_key();
    cfg.enrolment_credentials->store(expired_certificate(ec_key));

    run_prune("expired --dry-run");

    EXPECT_FALSE(cfg.enrolment_credentials->list().empty());
    EXPECT_TRUE(cfg.security->find_signing_key(ec_key).has_value());
}

TEST_F(PruneTestFixture, prune_orphans_emits_only_unreferenced_credentials)
{
    PublicKey ec_key = make_random_pubkey();
    PublicKey orphan_key = make_random_pubkey();

    // EC cert references ec_key; orphan_key has no cert
    cfg.enrolment_credentials->store(build_stub_certificate(ec_key));
    // Both private keys are in credential storage
    cfg.credentials->store(ec_key, PrivateKey {});
    cfg.credentials->store(orphan_key, PrivateKey {});

    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    ASSERT_EQ(1u, v.orphans.size());
    EXPECT_EQ(vanetza::security::canonical_hexstring(orphan_key), v.orphans[0]);
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_orphans_keeps_canonical_key)
{
    // no certificate references the canonical key
    PublicKey canonical_key = make_random_pubkey();
    station().set_canonical_key(canonical_key);
    cfg.credentials->store(canonical_key, PrivateKey {});

    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    EXPECT_TRUE(v.orphans.empty());
}

TEST_F(PruneTestFixture, prune_orphans_visitor_may_discard_orphans)
{
    PublicKey ec_key = make_random_pubkey();
    PublicKey orphan_key = make_random_pubkey();
    cfg.enrolment_credentials->store(build_stub_certificate(ec_key));
    cfg.credentials->store(ec_key, PrivateKey {});
    cfg.credentials->store(orphan_key, PrivateKey {});

    DiscardingOrphansVisitor v(*cfg.credentials);
    prune_orphans(cfg, v);

    EXPECT_TRUE(cfg.credentials->fetch(ec_key));
    EXPECT_FALSE(cfg.credentials->fetch(orphan_key));
}

TEST_F(PruneTestFixture, prune_orphans_fails_without_visitable_credentials)
{
    cfg.credentials = std::make_shared<MandatoryOnlyCredentialStorage>();

    RecordingOrphansVisitor v;
    EXPECT_THROW(prune_orphans(cfg, v), std::system_error);
    EXPECT_EQ(0u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_orphans_empty_when_all_referenced)
{
    PublicKey k = make_random_pubkey();
    cfg.enrolment_credentials->store(build_stub_certificate(k));
    cfg.credentials->store(k, PrivateKey {});

    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    EXPECT_TRUE(v.orphans.empty());
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_orphans_handles_empty_stores)
{
    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    EXPECT_TRUE(v.orphans.empty());
    EXPECT_EQ(1u, v.summary_count);
}
