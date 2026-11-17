#include <vanetza/security/v2/tests/test_chain.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/security_module.hpp>
#include <chrono>
#include <string>

namespace vanetza
{
namespace security
{
namespace v2
{

namespace
{

// certificate of a subject with verification key and validity period, yet without signer and signature
Certificate make_certificate(SubjectType type, const std::string& name, const security::PublicKey& key,
    Clock::time_point start, Clock::time_point end)
{
    Certificate certificate;
    certificate.subject_info.subject_type = type;
    certificate.subject_info.subject_name.assign(name.begin(), name.end());
    certificate.subject_attributes.push_back(SubjectAssurance(0x00));

    ecdsa_nistp256_with_sha256 ecdsa;
    switch (key.compression) {
        case KeyCompression::Y0:
            ecdsa.public_key = Compressed_Lsb_Y_0 { key.x };
            break;
        case KeyCompression::Y1:
            ecdsa.public_key = Compressed_Lsb_Y_1 { key.x };
            break;
        default:
            ecdsa.public_key = Uncompressed { key.x, key.y };
            break;
    }
    VerificationKey verification_key;
    verification_key.key = ecdsa;
    certificate.subject_attributes.push_back(verification_key);

    StartAndEndValidity validity;
    validity.start_validity = convert_time32(start);
    validity.end_validity = convert_time32(end);
    certificate.validity_restriction.push_back(validity);
    return certificate;
}

void add_authority_permissions(Certificate& certificate)
{
    certificate.add_permission(aid::CA);
    certificate.add_permission(aid::DEN);
    certificate.add_permission(aid::GN_MGMT);
    certificate.add_permission(aid::IPV6_ROUTING);
}

// section 7.4 in TS 103 097 v1.2.1: signature of the SHA-256 digest of the certificate up to its signature
std::error_code sign(Certificate& certificate, const KeyReference& key, SecurityModule& module, CryptoProvider& crypto)
{
    sort(certificate);
    const ByteBuffer data = convert_for_signing(certificate);
    const Sha256Hash digest = crypto.calculate_sha256_hash(data.data(), data.size());
    const expected<security::Signature> signature =
        module.sign(ByteBuffer(digest.octets.begin(), digest.octets.end()), key);
    if (!signature) {
        return signature.error();
    }

    EcdsaSignature ecdsa;
    ecdsa.R = X_Coordinate_Only { signature->r };
    ecdsa.s = signature->s;
    certificate.signature = ecdsa;
    return {};
}

} // namespace

TestChain::TestChain(SecurityModule& module, CryptoProvider& crypto) : m_module(module), m_crypto(crypto)
{
}

TestChain::~TestChain()
{
    for (const KeyReference* key : { &m_root_key, &m_aa_key }) {
        if (!key->data.empty()) {
            m_module.discard_key(*key);
        }
    }
    for (const KeyReference& key : m_ticket_keys) {
        m_module.discard_key(key);
    }
}

std::error_code TestChain::issue(Clock::time_point now)
{
    // creates a NIST P-256 key of the chain and its public key
    auto create_key = [this](KeyReference& reference) -> expected<security::PublicKey> {
        expected<KeyReference> key = m_module.create_signing_key(KeyType::NistP256);
        if (!key) {
            return key.error();
        }
        reference = std::move(*key);
        return m_module.public_key(reference);
    };

    const Clock::time_point start = now - std::chrono::hours(1);
    const Clock::time_point end = now + std::chrono::hours(365 * 24);

    const expected<security::PublicKey> root_key = create_key(m_root_key);
    if (!root_key) {
        return root_key.error();
    }
    m_root_certificate = make_certificate(SubjectType::Root_CA, "Test Root CA", *root_key, start, end);
    add_authority_permissions(m_root_certificate);
    m_root_certificate.signer_info = nullptr; // self-signed
    std::error_code error = sign(m_root_certificate, m_root_key, m_module, m_crypto);
    if (error) {
        return error;
    }

    const expected<security::PublicKey> aa_key = create_key(m_aa_key);
    if (!aa_key) {
        return aa_key.error();
    }
    m_aa_certificate = make_certificate(SubjectType::Authorization_Authority, "Test AA", *aa_key, start, end);
    add_authority_permissions(m_aa_certificate);
    m_aa_certificate.signer_info = calculate_hash(m_crypto, m_root_certificate);
    error = sign(m_aa_certificate, m_root_key, m_module, m_crypto);
    if (error) {
        return error;
    }

    expected<Credential> credential = issue_credential(now);
    if (!credential) {
        return credential.error();
    }
    m_credential = std::move(*credential);
    return {};
}

expected<Credential> TestChain::issue_credential(Clock::time_point now)
{
    expected<KeyReference> key = m_module.create_signing_key(KeyType::NistP256);
    if (!key) {
        return key.error();
    }
    m_ticket_keys.push_back(*key);
    const expected<security::PublicKey> public_key = m_module.public_key(*key);
    if (!public_key) {
        return public_key.error();
    }

    // section 7.4.2 in TS 103 097 v1.2.1: subject name of tickets is empty
    Certificate ticket = make_certificate(SubjectType::Authorization_Ticket, std::string {}, *public_key,
        now - std::chrono::hours(1), now + std::chrono::hours(23));
    ticket.add_permission(aid::CA, ByteBuffer({ 1, 0, 0 }));
    ticket.add_permission(aid::DEN, ByteBuffer({ 1, 0xff, 0xff, 0xff }));
    ticket.add_permission(aid::GN_MGMT, ByteBuffer({}));
    ticket.add_permission(aid::IPV6_ROUTING, ByteBuffer({}));
    ticket.signer_info = calculate_hash(m_crypto, m_aa_certificate);
    const std::error_code error = sign_by_aa(ticket);
    if (error) {
        return error;
    }
    return Credential { std::move(ticket), m_aa_certificate, std::move(*key) };
}

std::error_code TestChain::sign_by_aa(Certificate& certificate) const
{
    return sign(certificate, m_aa_key, m_module, m_crypto);
}

} // namespace v2
} // namespace security
} // namespace vanetza
