#include "prune_command.hpp"
#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "time.hpp"
#include <vanetza/pki/certificate_filesystem_storage.hpp>
#include <vanetza/pki/tests/stub_station_configuration.hpp>
#include <vanetza/security/memory_credential_storage.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <vanetza/security/public_key.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <gtest/gtest.h>
#include <chrono>
#include <memory>
#include <set>
#include <string>
#include <system_error>
#include <vector>

using vanetza::Clock;
using vanetza::security::v3::make_test_certificate;

namespace vanetza
{
namespace pki
{
namespace
{

// storage holds no certificate, visiting stops at the first one
bool is_empty(const CertificateStorage& storage)
{
    struct AnyCertificate : CertificateStorage::Visitor
    {
        bool visit(const HashedId8&) override
        {
            found = true;
            return false;
        }

        bool found = false;
    } any;
    EXPECT_FALSE(storage.visit(any));
    return !any.found;
}

// distinct public keys of consecutive calls, cycling through the fixed test keys
PublicKey next_test_pubkey()
{
    static unsigned next = 0;
    return compress(test_public_key(KeyType::BrainpoolP256r1, next++ % 4));
}

class PruneTestFixture : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root = security::persistence::create_unique_test_directory("pki_unit_test_prune");

        cfg.security = security::create_test_security_module();
        cfg.crypto = security::create_test_crypto_provider();
        const auto certs_dir = root / "certs";
        auto certificates = [this, &certs_dir](const char* extension) {
            return std::make_shared<CertificateFilesystemStorage>(
                CertificateFilesystemStorage::open(cfg.crypto, certs_dir, extension).value());
        };
        cfg.root_ca = certificates(".rca");
        cfg.enrolment_credentials = certificates(".ec");
        cfg.tlm = certificates(".tlm");
        cfg.tickets = certificates(".at");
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
        return make_test_certificate(key, { current_time() - std::chrono::hours(48), std::chrono::hours(1) });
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
        records.push_back({ role, id, c.name(), c.valid_until(), false });
    }

    void on_skipped(CertificateRole role, const HashedId8& id, const Certificate& c) override
    {
        records.push_back({ role, id, c.name(), c.valid_until(), true });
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
    void on_orphan(const KeyReference&, const PublicKey& key) override
    {
        orphans.push_back(vanetza::security::canonical_hexstring(key));
    }

    void on_summary() override
    {
        ++summary_count;
    }

    std::vector<std::string> orphans;
    std::size_t summary_count = 0;
};

// fails listing its private keys like an unreadable storage medium
class UnlistableCredentialStorage : public security::MemoryCredentialStorage
{
public:
    std::error_code visit(Visitor&) const override { return std::make_error_code(std::errc::io_error); }
};

// discards orphans like the orphans subcommand without --dry-run
class DiscardingOrphansVisitor : public PruneOrphansVisitor
{
public:
    explicit DiscardingOrphansVisitor(SecurityModule& security) : m_security(security) {}

    void on_orphan(const KeyReference& reference, const PublicKey&) override
    {
        EXPECT_TRUE(m_security.discard_key(reference));
    }

private:
    SecurityModule& m_security;
};

} // anonymous namespace

} // namespace pki
} // namespace vanetza

using namespace vanetza::pki;

TEST_F(PruneTestFixture, prune_expired_picks_certs_with_valid_until_in_past)
{
    PublicKey live = next_test_pubkey();
    PublicKey dead = next_test_pubkey();
    cfg.enrolment_credentials->store(
        make_test_certificate(live, { at_offset(std::chrono::seconds(0)), std::chrono::hours(1) }));
    auto dead_cert = make_test_certificate(dead, { at_offset(std::chrono::seconds(-86400)), std::chrono::hours(1) });
    cfg.enrolment_credentials->store(dead_cert);

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    ASSERT_EQ(1u, v.records.size());
    EXPECT_FALSE(v.records[0].skipped);
    EXPECT_EQ(CertificateRole::EnrolmentCredential, v.records[0].role);
    EXPECT_EQ(dead_cert.calculate_digest(*cfg.crypto).value(), v.records[0].id);
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_expired_reports_role_given_by_store)
{
    // stub certificates match no role profile, thus roles stem from their stores
    cfg.root_ca->store(expired_certificate(next_test_pubkey()));
    cfg.enrolment_credentials->store(expired_certificate(next_test_pubkey()));
    cfg.tlm->store(expired_certificate(next_test_pubkey()));
    cfg.tickets->store(expired_certificate(next_test_pubkey()));

    RecordingExpiredVisitor v;
    prune_expired(cfg, Clock::time_point(NOW), false, v);

    std::set<CertificateRole> roles;
    for (const auto& r : v.records) {
        roles.insert(r.role);
    }
    const std::set<CertificateRole> expected = { CertificateRole::RootCa, CertificateRole::EnrolmentCredential,
        CertificateRole::TrustListManager, CertificateRole::AuthorizationTicket };
    EXPECT_EQ(4u, v.records.size());
    EXPECT_EQ(expected, roles);
}

TEST_F(PruneTestFixture, prune_expired_skips_station_referenced_without_force)
{
    PublicKey ec_key = next_test_pubkey();
    auto ec = make_test_certificate(ec_key, { at_offset(std::chrono::seconds(-86400)), std::chrono::hours(1) });
    HashedId8 ec_id = ec.calculate_digest(*cfg.crypto).value();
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
    PublicKey ec_key = next_test_pubkey();
    auto ec = make_test_certificate(ec_key, { at_offset(std::chrono::seconds(-86400)), std::chrono::hours(1) });
    HashedId8 ec_id = ec.calculate_digest(*cfg.crypto).value();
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
    PublicKey future = next_test_pubkey();
    cfg.enrolment_credentials->store(
        make_test_certificate(future, { at_offset(std::chrono::seconds(86400)), std::chrono::hours(1) }));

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

    EXPECT_TRUE(is_empty(*cfg.enrolment_credentials));
    EXPECT_TRUE(is_empty(*cfg.tickets));
    EXPECT_FALSE(cfg.security->find_signing_key(ec_key).has_value());
    EXPECT_FALSE(cfg.security->find_signing_key(at_key).has_value());
}

TEST_F(PruneTestFixture, expired_command_keep_credentials_keeps_private_keys)
{
    const PublicKey ec_key = create_module_key();
    cfg.enrolment_credentials->store(expired_certificate(ec_key));

    run_prune("expired --keep-credentials");

    EXPECT_TRUE(is_empty(*cfg.enrolment_credentials));
    EXPECT_TRUE(cfg.security->find_signing_key(ec_key).has_value());
}

TEST_F(PruneTestFixture, expired_command_dry_run_keeps_certificates_and_keys)
{
    const PublicKey ec_key = create_module_key();
    cfg.enrolment_credentials->store(expired_certificate(ec_key));

    run_prune("expired --dry-run");

    EXPECT_FALSE(is_empty(*cfg.enrolment_credentials));
    EXPECT_TRUE(cfg.security->find_signing_key(ec_key).has_value());
}

TEST_F(PruneTestFixture, prune_orphans_emits_only_unreferenced_keys)
{
    const PublicKey ec_key = create_module_key();
    const PublicKey orphan_key = create_module_key();

    // EC cert references ec_key; orphan_key has no cert
    cfg.enrolment_credentials->store(make_test_certificate(ec_key));

    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    ASSERT_EQ(1u, v.orphans.size());
    EXPECT_EQ(vanetza::security::canonical_hexstring(orphan_key), v.orphans[0]);
    EXPECT_EQ(1u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_orphans_keeps_canonical_key)
{
    // no certificate references the canonical key
    station().set_canonical_key(create_module_key());

    RecordingOrphansVisitor v;
    prune_orphans(cfg, v);

    EXPECT_TRUE(v.orphans.empty());
}

TEST_F(PruneTestFixture, prune_orphans_visitor_may_discard_orphans)
{
    const PublicKey ec_key = create_module_key();
    const PublicKey orphan_key = create_module_key();
    cfg.enrolment_credentials->store(make_test_certificate(ec_key));

    DiscardingOrphansVisitor v(*cfg.security);
    prune_orphans(cfg, v);

    EXPECT_TRUE(cfg.security->find_signing_key(ec_key).has_value());
    EXPECT_FALSE(cfg.security->find_signing_key(orphan_key).has_value());
}

TEST_F(PruneTestFixture, prune_orphans_fails_if_keys_cannot_be_listed)
{
    bool storage_requested = false;
    vanetza::security::SecurityModuleDependencies dependencies;
    dependencies.credential_storage = [&storage_requested]() {
        storage_requested = true;
        return std::make_unique<UnlistableCredentialStorage>();
    };
    cfg.security = vanetza::security::create_security_module("default", dependencies);
    if (!storage_requested) {
        GTEST_SKIP() << "security module keeps its keys without credential storage";
    }

    RecordingOrphansVisitor v;
    EXPECT_THROW(prune_orphans(cfg, v), std::system_error);
    EXPECT_EQ(0u, v.summary_count);
}

TEST_F(PruneTestFixture, prune_orphans_empty_when_all_referenced)
{
    cfg.enrolment_credentials->store(make_test_certificate(create_module_key()));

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
