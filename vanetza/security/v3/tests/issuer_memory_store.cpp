#include <gtest/gtest.h>
#include <vanetza/common/clock.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/certificate_store_error.hpp>
#include <vanetza/security/v3/issuer_memory_store.hpp>
#include <vanetza/security/v3/naive_credential_provider.hpp>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;

namespace
{

class IssuerMemoryStoreTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_SUCCESS(credentials.issue_certificates(Clock::at("2026-11-30 12:00")));
    }

    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    v3::NaiveCredentialProvider credentials { *module, *crypto };
    v3::IssuerMemoryStore store { *crypto };
};

} // namespace

TEST_F(IssuerMemoryStoreTest, finds_inserted_authority)
{
    const v3::Certificate& aa = *credentials.aa_certificate();
    ASSERT_SUCCESS(store.insert(aa));
    const auto digest = aa.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_NE(nullptr, store.find_issuer(*digest));
}

TEST_F(IssuerMemoryStoreTest, misses_unknown_authority)
{
    const auto digest = credentials.aa_certificate()->calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    EXPECT_EQ(nullptr, store.find_issuer(*digest));
}

TEST_F(IssuerMemoryStoreTest, found_authority_outlives_replacement)
{
    const v3::Certificate& aa = *credentials.aa_certificate();
    ASSERT_SUCCESS(store.insert(aa));
    const auto digest = aa.calculate_digest(*crypto);
    ASSERT_TRUE(digest);
    std::shared_ptr<const v3::CertificateView> found = store.find_issuer(*digest);
    ASSERT_NE(nullptr, found);
    ASSERT_SUCCESS(store.insert(aa));
    EXPECT_NE(found, store.find_issuer(*digest));
    EXPECT_TRUE(digest == found->calculate_digest(*crypto));
}

TEST_F(IssuerMemoryStoreTest, rejects_ticket)
{
    const v3::Certificate& ticket = credentials.signing_credential(aid::CA)->certificate;
    EXPECT_EQ(make_error_code(v3::CertificateStoreError::UnsuitableCertificate), store.insert(ticket));
}
