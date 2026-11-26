#include <vanetza/pki/asn1_types.hpp>
#include <vanetza/pki/certificate_trust_list.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/tests/ctl_test_fixture.hpp>
#include <vanetza/pki/trust_list_storage.hpp>
#include <vanetza/security/tests/certificates_v3.hpp>
#include <vanetza/security/tests/test_keys.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <gtest/gtest.h>
#include <memory>

namespace vanetza
{
namespace pki
{

using security::HashedId8;
using security::KeyType;
using security::PublicKey;
using security::v3::Certificate;

class CertificateTrustListTest : public ::testing::Test
{
protected:
    CertificateTrustListTest() :
        m_crypto(security::create_test_crypto_provider())
    {
    }

    std::shared_ptr<security::CryptoProvider> m_crypto;
};

TEST_F(CertificateTrustListTest, is_full_ctl_true_for_full)
{
    HashedId8 issuer = make_id(0xAB);
    auto ctl = TestRcaCtlBuilder(issuer, true, 5).build();
    auto is_full = ctl.is_full_ctl();
    ASSERT_TRUE(is_full);
    EXPECT_TRUE(*is_full);
}

TEST_F(CertificateTrustListTest, is_full_ctl_false_for_delta)
{
    HashedId8 issuer = make_id(0xAB);
    auto ctl = TestRcaCtlBuilder(issuer, false, 6).build();
    auto is_full = ctl.is_full_ctl();
    ASSERT_TRUE(is_full);
    EXPECT_FALSE(*is_full);
}

TEST_F(CertificateTrustListTest, ctl_sequence_returns_value)
{
    HashedId8 issuer = make_id(0xAB);
    auto ctl = TestRcaCtlBuilder(issuer, true, 42).build();
    auto seq = ctl.ctl_sequence();
    ASSERT_TRUE(seq);
    EXPECT_EQ(42u, *seq);
}

TEST_F(CertificateTrustListTest, get_hashed_id8_matches_signer)
{
    HashedId8 issuer = make_id(0xAB);
    auto ctl = TestRcaCtlBuilder(issuer, true, 1).build();
    auto got = ctl.get_hashed_id8(*m_crypto);
    ASSERT_TRUE(got);
    EXPECT_EQ(issuer, *got);
}

TEST_F(CertificateTrustListTest, processor_records_aa_from_full_ctl)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey aa_key = compress(test_public_key(KeyType::NistP256, 0));
    auto ctl = TestRcaCtlBuilder(issuer, true, 1).add_aa(aa_key, "https://aa.example/v1").build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ctl);

    auto aa = processor.get_authorization_authority(issuer);
    ASSERT_TRUE(aa);
    EXPECT_EQ("https://aa.example/v1", aa->access_point);
}

TEST_F(CertificateTrustListTest, processor_records_ea_from_full_ctl)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey ea_key = compress(test_public_key(KeyType::NistP256, 0));
    auto ctl = TestRcaCtlBuilder(issuer, true, 1).add_ea(ea_key, "https://ea.example/aa").build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ctl);

    auto ea = processor.get_enrolment_authority(issuer);
    ASSERT_TRUE(ea);
    EXPECT_EQ("https://ea.example/aa", ea->aa_access_point);
}

TEST_F(CertificateTrustListTest, full_ctl_clears_prior_state)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey key_a = compress(test_public_key(KeyType::NistP256, 0));
    PublicKey key_b = compress(test_public_key(KeyType::NistP256, 1));

    auto ctl_first = TestRcaCtlBuilder(issuer, true, 1)
                         .add_aa(key_a, "https://aa.example/v1")
                         .add_ea(key_a, "https://ea.example/aa")
                         .build();
    auto ctl_second =
        TestRcaCtlBuilder(issuer, true, 2).add_aa(key_b, "https://aa.example/v2").build(); // No EA in second full CTL

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ctl_first);
    ASSERT_TRUE(processor.get_authorization_authority(issuer));
    ASSERT_TRUE(processor.get_enrolment_authority(issuer));

    processor.process(ctl_second);
    auto aa = processor.get_authorization_authority(issuer);
    ASSERT_TRUE(aa);
    EXPECT_EQ("https://aa.example/v2", aa->access_point);
    // EA was in the first full CTL but absent from the second: must be gone.
    EXPECT_FALSE(processor.get_enrolment_authority(issuer));
}

TEST_F(CertificateTrustListTest, delta_ctl_applies_on_top_of_prior_state)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey ea_key = compress(test_public_key(KeyType::NistP256, 0));
    PublicKey aa_key = compress(test_public_key(KeyType::NistP256, 1));

    auto full = TestRcaCtlBuilder(issuer, true, 1).add_ea(ea_key, "https://ea.example/aa").build();
    auto delta = TestRcaCtlBuilder(issuer, false, 2).add_aa(aa_key, "https://aa.example/v1").build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(full);
    processor.process(delta);

    // EA from the full CTL must survive — delta does NOT clear.
    EXPECT_TRUE(processor.get_enrolment_authority(issuer));
    // AA was added by the delta.
    EXPECT_TRUE(processor.get_authorization_authority(issuer));
}

TEST_F(CertificateTrustListTest, delta_ctl_can_delete_certificate)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey aa_key = compress(test_public_key(KeyType::NistP256, 0));

    auto full = TestRcaCtlBuilder(issuer, true, 1).add_aa(aa_key, "https://aa.example/v1").build();
    auto delta = TestRcaCtlBuilder(issuer, false, 2)
                     .delete_cert(issuer) // remove the entry keyed by the issuer (the AA bucket)
                     .build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(full);
    ASSERT_TRUE(processor.get_authorization_authority(issuer));

    processor.process(delta);
    EXPECT_FALSE(processor.get_authorization_authority(issuer));
}

TEST_F(CertificateTrustListTest, re_announced_aa_overwrites_previous)
{
    HashedId8 issuer = make_id(0xAB);
    PublicKey key_a = compress(test_public_key(KeyType::NistP256, 0));
    PublicKey key_b = compress(test_public_key(KeyType::NistP256, 1));

    auto ctl = TestRcaCtlBuilder(issuer, true, 1)
                   .add_aa(key_a, "https://aa.example/v1")
                   .add_aa(key_b, "https://aa.example/v2")
                   .build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ctl);

    auto aa = processor.get_authorization_authority(issuer);
    ASSERT_TRUE(aa);
    // Last add wins (insert_or_assign).
    EXPECT_EQ("https://aa.example/v2", aa->access_point);
}

TEST_F(CertificateTrustListTest, is_full_ctl_works_for_tlm_ctl)
{
    HashedId8 issuer = make_id(0xCD);
    auto ctl = TestTlmCtlBuilder(issuer, true, 7).build();
    auto is_full = ctl.is_full_ctl();
    ASSERT_TRUE(is_full);
    EXPECT_TRUE(*is_full);
    auto seq = ctl.ctl_sequence();
    ASSERT_TRUE(seq);
    EXPECT_EQ(7u, *seq);
}

TEST_F(CertificateTrustListTest, processor_records_root_ca_from_tlm_ctl)
{
    HashedId8 tlm_issuer = make_id(0xCD);
    PublicKey rca_key = compress(test_public_key(KeyType::NistP256, 0));
    auto ectl = TestTlmCtlBuilder(tlm_issuer, true, 1).add_root_ca(rca_key).build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ectl);

    // The RCA's HashedId8 is computed from the cert itself (not the issuer).
    // Locate it via the same path the processor uses internally.
    Certificate stub = security::v3::make_test_certificate(rca_key);
    HashedId8 rca_hid = stub.calculate_digest(*m_crypto).value();

    EXPECT_TRUE(processor.get_root_ca(rca_hid));
}

TEST_F(CertificateTrustListTest, processor_records_tlm_from_tlm_ctl)
{
    HashedId8 tlm_issuer = make_id(0xCD);
    PublicKey tlm_key = compress(test_public_key(KeyType::NistP256, 0));
    auto ectl = TestTlmCtlBuilder(tlm_issuer, true, 1).add_tlm(tlm_key, "https://cpoc.example/").build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(ectl);

    Certificate stub = security::v3::make_test_certificate(tlm_key);
    HashedId8 tlm_hid = stub.calculate_digest(*m_crypto).value();

    EXPECT_TRUE(processor.get_trust_list_manager(tlm_hid));
}

TEST_F(CertificateTrustListTest, full_tlm_ctl_clears_prior_root_cas)
{
    HashedId8 tlm_issuer = make_id(0xCD);
    PublicKey rca_a_key = compress(test_public_key(KeyType::NistP256, 0));
    PublicKey rca_b_key = compress(test_public_key(KeyType::NistP256, 1));

    Certificate rca_a_stub = security::v3::make_test_certificate(rca_a_key);
    HashedId8 rca_a_hid = rca_a_stub.calculate_digest(*m_crypto).value();

    auto first = TestTlmCtlBuilder(tlm_issuer, true, 1).add_root_ca(rca_a_key).build();
    auto second = TestTlmCtlBuilder(tlm_issuer, true, 2).add_root_ca(rca_b_key).build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(first);
    ASSERT_TRUE(processor.get_root_ca(rca_a_hid));

    processor.process(second);
    // RCA A was in the first full ECTL but absent from the second: must be gone.
    EXPECT_FALSE(processor.get_root_ca(rca_a_hid));
}

TEST_F(CertificateTrustListTest, delta_tlm_ctl_can_delete_root_ca)
{
    HashedId8 tlm_issuer = make_id(0xCD);
    PublicKey rca_key = compress(test_public_key(KeyType::NistP256, 0));
    Certificate rca_stub = security::v3::make_test_certificate(rca_key);
    HashedId8 rca_hid = rca_stub.calculate_digest(*m_crypto).value();

    auto full = TestTlmCtlBuilder(tlm_issuer, true, 1).add_root_ca(rca_key).build();
    auto delta = TestTlmCtlBuilder(tlm_issuer, false, 2).delete_cert(rca_hid).build();

    CertificateTrustListProcessor processor(m_crypto);
    processor.process(full);
    ASSERT_TRUE(processor.get_root_ca(rca_hid));

    processor.process(delta);
    EXPECT_FALSE(processor.get_root_ca(rca_hid));
}

namespace
{

// counts AA entries of a visited CTL
struct AaCounter : CtlVisitor
{
    void add_authorization_authority(const asn1::AaEntry&) override
    {
        ++count;
    }

    unsigned count = 0;
};

// trust list storage holding no CTL at all
class EmptyTrustListStorage : public TrustListStorage
{
public:
    std::error_code store(const CertificateTrustList&) override
    {
        return {};
    }

    expected<CertificateTrustList> fetch(const HashedId8&) const override
    {
        return make_error_code(Error::NotFound);
    }
};

} // namespace

TEST_F(CertificateTrustListTest, visit_dispatches_ctl_commands)
{
    PublicKey aa_key = compress(test_public_key(KeyType::NistP256, 0));
    auto ctl = TestRcaCtlBuilder(make_id(0xAB), true, 1).add_aa(aa_key, "https://aa.example/v1").build();

    AaCounter counter;
    EXPECT_FALSE(ctl.visit_rca_ctl(counter));
    EXPECT_EQ(1u, counter.count);
}

TEST_F(CertificateTrustListTest, visit_of_other_ctl_kind_is_unexpected_content)
{
    AaCounter counter;
    EXPECT_EQ(Error::UnexpectedContent, TestRcaCtlBuilder(make_id(0xAB), true, 1).build().visit_tlm_ctl(counter));
    EXPECT_EQ(Error::UnexpectedContent, TestTlmCtlBuilder(make_id(0xAB), true, 1).build().visit_rca_ctl(counter));
}

TEST_F(CertificateTrustListTest, visit_without_payload_is_missing_payload)
{
    AaCounter counter;
    EXPECT_EQ(Error::MissingPayload, CertificateTrustList().visit_rca_ctl(counter));
}

#ifdef VANETZA_PKI_WITH_PERSISTENCE
TEST_F(CertificateTrustListTest, missing_file_is_not_found)
{
    expected<CertificateTrustList> ctl = CertificateTrustList::from_file("/nonexistent/vanetza/ctl.oer");
    ASSERT_FALSE(ctl);
    EXPECT_EQ(Error::NotFound, ctl.error());
}
#endif

TEST_F(CertificateTrustListTest, missing_stored_ctl_is_no_trust_list)
{
    expected<CertificateTrustListProcessor> processor =
        process_stored_ctl(EmptyTrustListStorage(), m_crypto, make_id(0xAB));
    ASSERT_FALSE(processor);
    EXPECT_EQ(Error::NoTrustList, processor.error());
}

TEST_F(CertificateTrustListTest, required_authorities_must_be_listed_with_encryption_key)
{
    HashedId8 issuer = make_id(0xAB);
    CertificateTrustListProcessor processor(m_crypto);
    processor.process(TestRcaCtlBuilder(issuer, true, 1)
            .add_ea(compress(test_public_key(KeyType::NistP256, 0)), "https://ea.example/aa")
            .build());

    // stub certificates of the test CTL carry no encryption key
    expected<EnrolmentAuthority> ea = require_enrolment_authority(processor, issuer);
    ASSERT_FALSE(ea);
    EXPECT_EQ(Error::MissingEncryptionKey, ea.error());

    expected<AuthorizationAuthority> aa = require_authorization_authority(processor, issuer);
    ASSERT_FALSE(aa);
    EXPECT_EQ(Error::NoAuthorizationAuthority, aa.error());

    ea = require_enrolment_authority(processor, make_id(0xCD));
    ASSERT_FALSE(ea);
    EXPECT_EQ(Error::NoEnrolmentAuthority, ea.error());
}

} // namespace pki
} // namespace vanetza
