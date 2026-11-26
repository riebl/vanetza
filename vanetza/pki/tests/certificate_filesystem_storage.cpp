#include <vanetza/pki/certificate_filesystem_storage.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <gtest/gtest.h>
#include <cstdint>
#include <fstream>
#include <vector>

namespace vanetza
{
namespace pki
{

using security::HashedId8;
using security::KeyType;
using security::v3::Certificate;

// collects visited digests, stops after given number of digests
struct Collector : CertificateStorage::Visitor
{
    explicit Collector(std::size_t limit = SIZE_MAX) : limit(limit) {}

    bool visit(const HashedId8& id) override
    {
        visited.push_back(id);
        return visited.size() < limit;
    }

    const std::size_t limit;
    std::vector<HashedId8> visited;
};

class CertificateFilesystemStorageTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        root = security::persistence::create_unique_test_directory("pki_unit_test_certificates");
    }

    void TearDown() override
    {
        std::filesystem::remove_all(root);
    }

    CertificateFilesystemStorage open()
    {
        return CertificateFilesystemStorage::open(crypto, root / "certs", ".ec").value();
    }

    std::shared_ptr<security::CryptoProvider> crypto = security::create_test_crypto_provider();
    std::filesystem::path root;
};

TEST_F(CertificateFilesystemStorageTest, open_creates_directory)
{
    open();
    EXPECT_TRUE(std::filesystem::is_directory(root / "certs"));
}

TEST_F(CertificateFilesystemStorageTest, open_fails_for_unusable_directory)
{
    std::ofstream(root / "file") << "no directory";
    expected<CertificateFilesystemStorage> storage =
        CertificateFilesystemStorage::open(crypto, root / "file" / "certs");
    EXPECT_FALSE(storage);
}

TEST_F(CertificateFilesystemStorageTest, stored_certificate_is_fetched_and_listed)
{
    CertificateFilesystemStorage storage = open();
    const Certificate cert = security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256)));
    const HashedId8 id = cert.calculate_digest(*crypto).value();
    ASSERT_FALSE(storage.store(cert));

    expected<Certificate> fetched = storage.fetch(id);
    ASSERT_TRUE(fetched);
    EXPECT_TRUE(fetched->calculate_digest(*crypto) == id);

    Collector collector;
    ASSERT_FALSE(storage.visit(collector));
    ASSERT_EQ(1u, collector.visited.size());
    EXPECT_TRUE(collector.visited.front() == id);
}

TEST_F(CertificateFilesystemStorageTest, visitor_stops_visiting)
{
    CertificateFilesystemStorage storage = open();
    ASSERT_FALSE(storage.store(security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256, 0)))));
    ASSERT_FALSE(storage.store(security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256, 1)))));

    Collector all;
    ASSERT_FALSE(storage.visit(all));
    EXPECT_EQ(2u, all.visited.size());

    Collector first { 1 };
    ASSERT_FALSE(storage.visit(first));
    EXPECT_EQ(1u, first.visited.size());
}

TEST_F(CertificateFilesystemStorageTest, missing_certificate_is_not_found)
{
    expected<Certificate> fetched = open().fetch(HashedId8 {});
    ASSERT_FALSE(fetched);
    EXPECT_EQ(Error::NotFound, fetched.error());
}

TEST_F(CertificateFilesystemStorageTest, undecodable_certificate_is_decoding_failure)
{
    CertificateFilesystemStorage storage = open();
    std::ofstream(root / "certs" / "0000000000000000.ec") << "no certificate";

    expected<Certificate> fetched = storage.fetch(HashedId8 {});
    ASSERT_FALSE(fetched);
    EXPECT_EQ(Error::DecodingFailure, fetched.error());
}

TEST_F(CertificateFilesystemStorageTest, erase_of_missing_certificate_is_not_found)
{
    CertificateFilesystemStorage storage = open();
    const Certificate cert = security::v3::make_test_certificate(compress(test_public_key(KeyType::NistP256)));
    const HashedId8 id = cert.calculate_digest(*crypto).value();
    ASSERT_FALSE(storage.store(cert));

    EXPECT_FALSE(storage.erase(id));
    EXPECT_FALSE(storage.fetch(id));
    EXPECT_EQ(Error::NotFound, storage.erase(id));
}

} // namespace pki
} // namespace vanetza
