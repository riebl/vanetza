#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(IdentifiedRegion.h)
#include <vanetza/common/clock.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/common/manual_runtime.hpp>
#include <vanetza/common/position_fix.hpp>
#include <vanetza/common/stored_position_provider.hpp>
#include <vanetza/common/tests/error_code.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/secured_message.hpp>
#include <vanetza/security/security_module.hpp>
#include <vanetza/security/tests/test_security.hpp>
#include <vanetza/security/v3/certificate_validator.hpp>
#include <vanetza/security/v3/chain_validator.hpp>
#include <vanetza/security/v3/issuer_signature_verifier.hpp>
#include <vanetza/security/v3/issuer_store.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <vanetza/security/v3/naive_credential_provider.hpp>
#include <vanetza/security/v3/security_context.hpp>
#include <vanetza/security/v3/trust_memory_store.hpp>
#include <chrono>
#include <functional>
#include <memory>

using namespace vanetza;
using namespace vanetza::security;

namespace
{

class RevokingCertificateValidator : public v3::CertificateValidator
{
public:
    Verdict valid_for_signing(const v3::CertificateView&, ItsAid) override { return Verdict::Revoked; }
};

class RejectingSignatureVerifier : public v3::IssuerSignatureVerifier
{
public:
    Verdict verify(const v3::CertificateView&, const v3::CertificateView&) const override
    {
        return Verdict::InvalidSignature;
    }
};

class SecurityContextV3 : public ::testing::Test
{
protected:
    // context signing with naive credentials issued at creation
    v3::SecurityContext::Dependencies dependencies(const Runtime& clock)
    {
        v3::SecurityContext::Dependencies dependencies { clock, positioning };
        dependencies.crypto = std::ref(*crypto);
        dependencies.module = std::ref(*module);
        dependencies.location_checker = std::ref(location_checker);
        dependencies.credentials = [this](SecurityModule& module, CryptoProvider& crypto) {
            auto credentials = std::make_unique<v3::NaiveCredentialProvider>(module, crypto);
            return credentials->issue_certificates(runtime.now()) ? nullptr : std::move(credentials);
        };
        return dependencies;
    }

    static const v3::NaiveCredentialProvider& naive_credentials(v3::SecurityContext& context)
    {
        return static_cast<const v3::NaiveCredentialProvider&>(context.credentials());
    }

    // trust Root CA and AA of the signer's naive credentials
    static ::testing::AssertionResult trust_chain(v3::SecurityContext& trusting, v3::SecurityContext& signer)
    {
        const v3::NaiveCredentialProvider& chain = naive_credentials(signer);
        if (auto error = trusting.trust_anchors().insert(*chain.root_certificate())) {
            return succeeded(error);
        } else if (auto error = trusting.issuers().insert(*chain.root_certificate())) {
            return succeeded(error);
        }
        return succeeded(trusting.issuers().insert(*chain.aa_certificate()));
    }

    // DENM signed by the context's credentials
    security::SecuredMessage sign(v3::SecurityContext& context)
    {
        SignRequest request;
        request.plain_message[OsiLayer::Application] = ByteBuffer { 0x01, 0x02, 0x03 };
        request.its_aid = aid::DEN;
        EncapConfirm confirm = context.encapsulate_packet(EncapRequest { std::move(request) });
        EXPECT_NE(nullptr, confirm.secured_message());
        return confirm.secured_message() ? *confirm.secured_message() : security::SecuredMessage {};
    }

    DecapConfirm verify(v3::SecurityContext& context, const security::SecuredMessage& message)
    {
        return context.decapsulate_packet(DecapRequest { SecuredMessageView { message } });
    }

    ManualRuntime runtime { Clock::at("2026-11-30 12:00") };
    StoredPositionProvider positioning;
    std::unique_ptr<CryptoProvider> crypto = create_test_crypto_provider();
    std::unique_ptr<SecurityModule> module = create_test_security_module();
    v3::AllowLocationChecker location_checker;
};

void expect_unknown_signer(const DecapConfirm& confirm)
{
    EXPECT_TRUE(confirm.report == DecapReport { VerificationReport::Invalid_Certificate });
    ASSERT_FALSE(confirm.certificate_validity);
    EXPECT_EQ(CertificateInvalidReason::Unknown_Signer, confirm.certificate_validity.reason());
}

} // namespace

TEST_F(SecurityContextV3, verifies_chain_of_trusted_root)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    expected<v3::SecurityContext> receiver = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(receiver);
    ASSERT_TRUE(trust_chain(*receiver, *signer));
    EXPECT_TRUE(is_successful(verify(*receiver, sign(*signer)).report));
}

TEST_F(SecurityContextV3, rejects_chain_of_untrusted_root)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    expected<v3::SecurityContext> receiver = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(receiver);
    ASSERT_SUCCESS(receiver->issuers().insert(*naive_credentials(*signer).aa_certificate()));
    ASSERT_SUCCESS(receiver->issuers().insert(*naive_credentials(*signer).root_certificate()));
    expect_unknown_signer(verify(*receiver, sign(*signer)));
}

TEST_F(SecurityContextV3, rejects_ticket_of_unknown_authority)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    expected<v3::SecurityContext> receiver = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(receiver);
    ASSERT_SUCCESS(receiver->trust_anchors().insert(*naive_credentials(*signer).root_certificate()));
    expect_unknown_signer(verify(*receiver, sign(*signer)));
}

TEST_F(SecurityContextV3, signing_requires_trusted_own_chain)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    SignRequest request;
    request.plain_message[OsiLayer::Application] = ByteBuffer { 0x01 };
    request.its_aid = aid::DEN;
    EXPECT_EQ(nullptr, signer->encapsulate_packet(EncapRequest { SignRequest(request) }).secured_message());

    ASSERT_TRUE(trust_chain(*signer, *signer));
    EXPECT_NE(nullptr, signer->encapsulate_packet(EncapRequest { std::move(request) }).secured_message());
}

TEST_F(SecurityContextV3, own_signature_verifier_checks_own_chain_when_signing)
{
    v3::SecurityContext::Dependencies verifying = dependencies(runtime);
    verifying.own_signature_verifier = [](CryptoProvider&) { return std::make_unique<RejectingSignatureVerifier>(); };
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(verifying);
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    SignRequest request;
    request.plain_message[OsiLayer::Application] = ByteBuffer { 0x01 };
    request.its_aid = aid::DEN;
    EXPECT_EQ(nullptr, signer->encapsulate_packet(EncapRequest { std::move(request) }).secured_message());
}

TEST_F(SecurityContextV3, null_chain_validator_accepts_unknown_chain)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    v3::SecurityContext::Dependencies lenient = dependencies(runtime);
    lenient.chain_validator = [](const v3::SecurityContext::Components&) {
        return std::make_unique<v3::NullChainValidator>();
    };
    expected<v3::SecurityContext> receiver = v3::SecurityContext::create(lenient);
    ASSERT_SUCCESS(receiver);
    EXPECT_TRUE(is_successful(verify(*receiver, sign(*signer)).report));
}

TEST_F(SecurityContextV3, disabled_time_checks_accept_expired_ticket)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    const security::SecuredMessage message = sign(*signer);
    ManualRuntime later { runtime.now() + std::chrono::hours(24 * 365) };
    v3::SecurityContext::Dependencies receiving = dependencies(later);

    expected<v3::SecurityContext> strict = v3::SecurityContext::create(receiving);
    ASSERT_SUCCESS(strict);
    ASSERT_TRUE(trust_chain(*strict, *signer));
    EXPECT_TRUE(verify(*strict, message).report == DecapReport { VerificationReport::Invalid_Certificate });

    receiving.validator = [](const v3::SecurityContext::Components& components, const v3::ChainValidator& chain) {
        auto validator = v3::SecurityContext::default_certificate_validator(components, chain);
        validator->disable_time_checks(true);
        return validator;
    };
    expected<v3::SecurityContext> lenient = v3::SecurityContext::create(receiving);
    ASSERT_SUCCESS(lenient);
    ASSERT_TRUE(trust_chain(*lenient, *signer));
    EXPECT_TRUE(is_successful(verify(*lenient, message).report));
}

TEST_F(SecurityContextV3, provided_validator_replaces_default)
{
    expected<v3::SecurityContext> signer = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(signer);
    ASSERT_TRUE(trust_chain(*signer, *signer));
    v3::SecurityContext::Dependencies replaced = dependencies(runtime);
    replaced.validator = [](const v3::SecurityContext::Components&, const v3::ChainValidator&) {
        return std::make_unique<RevokingCertificateValidator>();
    };
    expected<v3::SecurityContext> receiver = v3::SecurityContext::create(replaced);
    ASSERT_SUCCESS(receiver);
    EXPECT_TRUE(verify(*receiver, sign(*signer)).report == DecapReport { VerificationReport::Revoked_Certificate });
}

TEST_F(SecurityContextV3, injected_trust_store_is_used)
{
    v3::TrustMemoryStore trust_anchors { *crypto };
    v3::SecurityContext::Dependencies injected = dependencies(runtime);
    injected.trust_anchors = std::ref(trust_anchors);
    expected<v3::SecurityContext> context = v3::SecurityContext::create(injected);
    ASSERT_SUCCESS(context);
    EXPECT_EQ(&trust_anchors, &context->trust_anchors());
}

TEST_F(SecurityContextV3, moved_context_signs_and_verifies)
{
    expected<v3::SecurityContext> context = v3::SecurityContext::create(dependencies(runtime));
    ASSERT_SUCCESS(context);
    ASSERT_TRUE(trust_chain(*context, *context));
    v3::SecurityContext moved { std::move(*context) };
    EXPECT_TRUE(is_successful(verify(moved, sign(moved)).report));
}

TEST_F(SecurityContextV3, missing_credentials_are_reported)
{
    v3::SecurityContext::Dependencies dependencies { runtime, positioning };
    expected<v3::SecurityContext> context = v3::SecurityContext::create(dependencies);
    ASSERT_FALSE(context);
    EXPECT_EQ(make_error_code(v3::SecurityContextError::MissingCredentials), context.error());
}

TEST_F(SecurityContextV3, failing_factory_is_reported)
{
    v3::SecurityContext::Dependencies failing = dependencies(runtime);
    failing.crypto = []() { return std::unique_ptr<CryptoProvider> {}; };
    expected<v3::SecurityContext> context = v3::SecurityContext::create(failing);
    ASSERT_FALSE(context);
    EXPECT_EQ(make_error_code(v3::SecurityContextError::MissingCryptoProvider), context.error());
}

TEST_F(SecurityContextV3, missing_chain_validator_is_reported)
{
    v3::SecurityContext::Dependencies failing = dependencies(runtime);
    failing.chain_validator = [](const v3::SecurityContext::Components&) {
        return std::unique_ptr<v3::ChainValidator> {};
    };
    expected<v3::SecurityContext> context = v3::SecurityContext::create(failing);
    ASSERT_FALSE(context);
    EXPECT_EQ(make_error_code(v3::SecurityContextError::MissingChainValidator), context.error());
}

#ifdef VANETZA_WITH_EMBEDDED_COUNTRY_DATA
TEST(SecurityContextV3Defaults, location_checker_resolves_countries)
{
    v3::Certificate certificate;
    certificate->toBeSigned.region = vanetza::asn1::allocate<v3::asn1::GeographicRegion>();
    certificate->toBeSigned.region->present = Vanetza_Security2_GeographicRegion_PR_identifiedRegion;
    auto country = vanetza::asn1::allocate<v3::asn1::IdentifiedRegion>();
    country->present = Vanetza_Security2_IdentifiedRegion_PR_countryOnly;
    country->choice.countryOnly = 276; // Germany
    ASSERT_EQ(0, asn_sequence_add(&certificate->toBeSigned.region->choice.identifiedRegion, country));

    PositionFix karlsruhe;
    karlsruhe.latitude = 49.0144 * units::degree;
    karlsruhe.longitude = 8.4044 * units::degree;
    PositionFix paris;
    paris.latitude = 48.8566 * units::degree;
    paris.longitude = 2.3522 * units::degree;

    const std::unique_ptr<v3::DefaultLocationChecker> checker = v3::SecurityContext::default_location_checker();
    EXPECT_TRUE(checker->valid_at_location(*certificate, karlsruhe));
    EXPECT_FALSE(checker->valid_at_location(*certificate, paris));
}
#endif
