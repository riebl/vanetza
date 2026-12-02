#include <gtest/gtest.h>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/certificate_store_error.hpp>
#include <vanetza/security/v3/naive_credential_provider.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;

namespace
{

class TrustMemoryStoreTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_SUCCESS(credentials.issue_certificates(Clock::at("2026-11-30 12:00")));
    }

    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    v3::NaiveCredentialProvider credentials { *module, *crypto };
    v3::TrustMemoryStore store { *crypto };
};

} // namespace

TEST_F(TrustMemoryStoreTest, looks_up_inserted_root)
{
    const v3::Certificate& root = *credentials.root_certificate();
    ASSERT_SUCCESS(store.insert(root));
    const auto digest = root.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_TRUE(store.contains(*digest));
    EXPECT_NE(nullptr, store.lookup(*digest));
}

TEST_F(TrustMemoryStoreTest, misses_unknown_root)
{
    const auto digest = credentials.root_certificate()->calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_FALSE(store.contains(*digest));
    EXPECT_EQ(nullptr, store.lookup(*digest));
}

TEST_F(TrustMemoryStoreTest, rejects_authority)
{
    EXPECT_EQ(make_error_code(v3::CertificateStoreError::UnsuitableCertificate),
        store.insert(*credentials.aa_certificate()));
}
