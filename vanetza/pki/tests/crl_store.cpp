#include <vanetza/pki/certificate_revocation_list.hpp>
#include <vanetza/pki/crl_store.hpp>
#include <vanetza/pki/tests/crl_test_fixture.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <gtest/gtest.h>
#include <fstream>

namespace vanetza
{
namespace pki
{

using security::HashedId8;

class CrlFilesystemStoreTest : public ::testing::Test
{
protected:
    CrlFilesystemStoreTest() :
        m_crypto(security::create_test_crypto_provider())
    {
    }

    void SetUp() override
    {
        m_root = security::persistence::create_unique_test_directory("pki_unit_test_crl_store");
    }

    void TearDown() override
    {
        std::filesystem::remove_all(m_root);
    }

    std::shared_ptr<security::CryptoProvider> m_crypto;
    std::filesystem::path m_root;
};

TEST_F(CrlFilesystemStoreTest, store_and_lookup_roundtrip)
{
    HashedId8 issuer = make_id(0xAB);
    HashedId8 revoked = make_id(0x42);
    CertificateRevocationList crl = build_test_crl(issuer, { revoked });

    CrlFilesystemStore store = CrlFilesystemStore::open(m_crypto, m_root).value();
    ASSERT_FALSE(store.store(crl));
    EXPECT_TRUE(store.is_revoked(issuer, revoked));
}

TEST_F(CrlFilesystemStoreTest, is_revoked_returns_false_for_unknown_issuer)
{
    CrlFilesystemStore store = CrlFilesystemStore::open(m_crypto, m_root).value();
    HashedId8 known_issuer = make_id(0xAB);
    HashedId8 revoked = make_id(0x42);
    ASSERT_FALSE(store.store(build_test_crl(known_issuer, { revoked })));

    HashedId8 other_issuer = make_id(0xCD);
    EXPECT_FALSE(store.is_revoked(other_issuer, revoked));
}

TEST_F(CrlFilesystemStoreTest, is_revoked_returns_false_for_unlisted_cert)
{
    CrlFilesystemStore store = CrlFilesystemStore::open(m_crypto, m_root).value();
    HashedId8 issuer = make_id(0xAB);
    ASSERT_FALSE(store.store(build_test_crl(issuer, { make_id(0x42) })));

    HashedId8 other_cert = make_id(0x99);
    EXPECT_FALSE(store.is_revoked(issuer, other_cert));
}

TEST_F(CrlFilesystemStoreTest, empty_crl_clears_prior_entries)
{
    HashedId8 issuer = make_id(0xAB);
    HashedId8 revoked = make_id(0x42);

    CrlFilesystemStore store = CrlFilesystemStore::open(m_crypto, m_root).value();
    ASSERT_FALSE(store.store(build_test_crl(issuer, { revoked })));
    ASSERT_TRUE(store.is_revoked(issuer, revoked));

    ASSERT_FALSE(store.store(build_test_crl(issuer, {})));
    EXPECT_FALSE(store.is_revoked(issuer, revoked));
}

TEST_F(CrlFilesystemStoreTest, open_loads_existing_crl_files)
{
    HashedId8 issuer = make_id(0xAB);
    HashedId8 revoked = make_id(0x42);

    {
        CrlFilesystemStore writer = CrlFilesystemStore::open(m_crypto, m_root).value();
        ASSERT_FALSE(writer.store(build_test_crl(issuer, { revoked })));
    }

    CrlFilesystemStore reader = CrlFilesystemStore::open(m_crypto, m_root).value();
    EXPECT_TRUE(reader.is_revoked(issuer, revoked));
}

TEST_F(CrlFilesystemStoreTest, open_ignores_non_crl_files_and_garbage)
{
    std::filesystem::create_directories(m_root);
    std::ofstream(m_root / "not_a_crl.txt") << "ignored";
    std::ofstream { m_root / "empty.crl" };
    const char garbage[] = { 0x00, 0x01, 0x02 };
    std::ofstream(m_root / "garbage.crl", std::ios::binary).write(garbage, sizeof(garbage));

    HashedId8 issuer = make_id(0xAB);
    HashedId8 revoked = make_id(0x42);
    {
        CrlFilesystemStore writer = CrlFilesystemStore::open(m_crypto, m_root).value();
        ASSERT_FALSE(writer.store(build_test_crl(issuer, { revoked })));
    }

    CrlFilesystemStore reader = CrlFilesystemStore::open(m_crypto, m_root).value();
    EXPECT_TRUE(reader.is_revoked(issuer, revoked));
}

} // namespace pki
} // namespace vanetza
