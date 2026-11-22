#include "signed_builder.hpp"
#include "asn1.hpp"
#include "certificate.hpp"
#include "hashed_id8.hpp"
#include "security_module.hpp"
#include "time.hpp"
#include "validation.hpp"
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/v3/basic_elements.hpp>
#include <vanetza/security/v3/hash.hpp>
#include <stdexcept>

namespace vanetza
{
namespace pki
{

namespace
{

// Map a Signature into the asn1c Vanetza_Security2_Signature_t representation.
void copy_signature(const Signature& from, Vanetza_Security2_Signature_t& to)
{
    bool copied = false;
    switch (from.type) {
        case KeyType::NistP256:
            to.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
            to.choice.ecdsaNistP256Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            copied = copy_left_padded(from.r, to.choice.ecdsaNistP256Signature.rSig.choice.x_only, 32) &&
                     copy_left_padded(from.s, to.choice.ecdsaNistP256Signature.sSig, 32);
            break;
        case KeyType::BrainpoolP256r1:
            to.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature;
            to.choice.ecdsaBrainpoolP256r1Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            copied = copy_left_padded(from.r, to.choice.ecdsaBrainpoolP256r1Signature.rSig.choice.x_only, 32) &&
                     copy_left_padded(from.s, to.choice.ecdsaBrainpoolP256r1Signature.sSig, 32);
            break;
        case KeyType::BrainpoolP384r1:
            to.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature;
            to.choice.ecdsaBrainpoolP384r1Signature.rSig.present = Vanetza_Security2_EccP384CurvePoint_PR_x_only;
            copied = copy_left_padded(from.r, to.choice.ecdsaBrainpoolP384r1Signature.rSig.choice.x_only, 48) &&
                     copy_left_padded(from.s, to.choice.ecdsaBrainpoolP384r1Signature.sSig, 48);
            break;
        default:
            throw std::runtime_error("unknown key type");
    }
    if (!copied) {
        throw std::runtime_error("signature components exceed their length");
    }
}

// Build the EtsiTs103097Data-Signed envelope with its inner SignedData skeleton
SignedData init_signed_envelope(CryptoProvider& crypto, HashAlgorithm hash_algo, const Certificate* signer_cert)
{
    SignedData envelope;
    envelope->protocolVersion = ieee1609dot2_protocol_version;
    envelope->content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
    envelope->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
    envelope->content->choice.signedData = asn1::allocate<Vanetza_Security2_SignedData_t>();

    Vanetza_Security2_SignedData_t* signed_data = envelope->content->choice.signedData;
    const boost::optional<Vanetza_Security2_HashAlgorithm_t> hash_id = convert(hash_algo);
    if (!hash_id) {
        throw std::runtime_error("unknown hash algorithm");
    }
    signed_data->hashId = *hash_id;

    if (signer_cert) {
        signed_data->signer.present = Vanetza_Security2_SignerIdentifier_PR_digest;
        boost::optional<HashedId8> hid8 = signer_cert->calculate_digest(crypto);
        if (!hid8) {
            throw std::runtime_error("calculating signer digest failed");
        } else if (OCTET_STRING_fromBuf(&signed_data->signer.choice.digest,
                       reinterpret_cast<const char*>(hid8->octets.data()), hid8->octets.size()) != 0) {
            throw std::runtime_error("setting signer digest failed");
        }
    } else {
        signed_data->signer.present = Vanetza_Security2_SignerIdentifier_PR_self;
    }

    signed_data->tbsData = asn1::allocate<Vanetza_Security2_ToBeSignedData_t>();
    signed_data->tbsData->headerInfo.psid = aid::SCR;
    signed_data->tbsData->headerInfo.generationTime = asn1::allocate<Vanetza_Security2_Time64_t>();
    if (asn_uint642INTEGER(signed_data->tbsData->headerInfo.generationTime,
            security::v3::convert_time64(current_time())) != 0) {
        throw std::runtime_error("setting generationTime failed");
    }

    signed_data->tbsData->payload = asn1::allocate<Vanetza_Security2_SignedDataPayload_t>();
    return envelope;
}

// TS 103 097 §5.2: hashId follows the signing key's curve unless explicitly requested
HashAlgorithm select_hash_algorithm(SecurityModule& security, const KeyReference& signing_key, HashAlgorithm requested)
{
    if (requested != HashAlgorithm::Unspecified) {
        return requested;
    }
    expected<PublicKey> public_key = security.public_key(signing_key);
    if (!public_key) {
        throw std::runtime_error("public key of signing key unavailable: " + public_key.error().message());
    }
    HashAlgorithm hash_algo = security::v3::specified_hash_algorithm(public_key->type);
    if (hash_algo == HashAlgorithm::Unspecified) {
        throw std::runtime_error("no hash algorithm specified for curve of signing key");
    }
    return hash_algo;
}

// Set extDataHash to the hash of the external payload
void set_ext_data_hash(Vanetza_Security2_HashedData_t& dest, CryptoProvider& crypto, HashAlgorithm hash_algo,
    const ByteBuffer& external_payload)
{
    int result = -1;
    switch (hash_algo) {
        case HashAlgorithm::SHA256: {
            Sha256Hash h = crypto.calculate_sha256_hash(external_payload.data(), external_payload.size());
            dest.present = Vanetza_Security2_HashedData_PR_sha256HashedData;
            result = OCTET_STRING_fromBuf(&dest.choice.sha256HashedData,
                reinterpret_cast<const char*>(h.octets.data()), h.octets.size());
            break;
        }
        case HashAlgorithm::SHA384: {
            Sha384Hash h = crypto.calculate_sha384_hash(external_payload.data(), external_payload.size());
            dest.present = Vanetza_Security2_HashedData_PR_sha384HashedData;
            result = OCTET_STRING_fromBuf(&dest.choice.sha384HashedData,
                reinterpret_cast<const char*>(h.octets.data()), h.octets.size());
            break;
        }
        default:
            throw std::runtime_error("unknown hash algorithm");
    }
    if (result != 0) {
        throw std::runtime_error("setting extDataHash failed");
    }
}

// Sign the tbsData (already populated by the caller) and copy the resulting
// signature into signed_data->signature.
void sign_and_finalize(Vanetza_Security2_SignedData_t* signed_data, SecurityModule& security, CryptoProvider& crypto,
    const KeyReference& signing_key, HashAlgorithm hash_algo, const Certificate* signer_cert)
{
    const Vanetza_Security2_Certificate_t* raw_cert = signer_cert ? signer_cert->content() : nullptr;
    ByteBuffer sign_input;
    switch (hash_algo) {
        case HashAlgorithm::SHA256: {
            boost::optional<Sha256Hash> d = calculate_digest<Sha256Hash>(crypto, *signed_data->tbsData, raw_cert);
            if (d) {
                sign_input.assign(d->octets.begin(), d->octets.end());
            }
            break;
        }
        case HashAlgorithm::SHA384: {
            boost::optional<Sha384Hash> d = calculate_digest<Sha384Hash>(crypto, *signed_data->tbsData, raw_cert);
            if (d) {
                sign_input.assign(d->octets.begin(), d->octets.end());
            }
            break;
        }
        default:
            throw std::runtime_error("unknown hash algorithm");
    }
    if (sign_input.empty()) {
        throw std::runtime_error("cannot calculate digest of signed data");
    }

    expected<Signature> signature = security.sign(sign_input, signing_key);
    if (!signature) {
        throw std::runtime_error("signing failed: " + signature.error().message());
    }
    copy_signature(*signature, signed_data->signature);
}

} // namespace

SignedData create_signed(const ByteBuffer& payload, SecurityModule& security, CryptoProvider& crypto,
    const KeyReference& signing_key, HashAlgorithm requested_hash_algo, const Certificate* signer_cert)
{
    const HashAlgorithm hash_algo = select_hash_algorithm(security, signing_key, requested_hash_algo);
    SignedData envelope = init_signed_envelope(crypto, hash_algo, signer_cert);
    Vanetza_Security2_SignedData_t* signed_data = envelope->content->choice.signedData;

    auto* sdp = signed_data->tbsData->payload;
    sdp->data = asn1::allocate<Vanetza_Security2_EtsiTs103097Data_t>();
    sdp->data->protocolVersion = ieee1609dot2_protocol_version;
    sdp->data->content = asn1::allocate<Vanetza_Security2_Ieee1609Dot2Content_t>();
    sdp->data->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    copy(payload, sdp->data->content->choice.unsecuredData);

    sign_and_finalize(signed_data, security, crypto, signing_key, hash_algo, signer_cert);
    return envelope;
}

SignedData create_external_signed(const ByteBuffer& external_payload, SecurityModule& security,
    CryptoProvider& crypto, const KeyReference& signing_key, HashAlgorithm requested_hash_algo,
    const Certificate* signer_cert)
{
    const HashAlgorithm hash_algo = select_hash_algorithm(security, signing_key, requested_hash_algo);
    SignedData envelope = init_signed_envelope(crypto, hash_algo, signer_cert);
    Vanetza_Security2_SignedData_t* signed_data = envelope->content->choice.signedData;

    auto* sdp = signed_data->tbsData->payload;
    sdp->extDataHash = asn1::allocate<Vanetza_Security2_HashedData_t>();
    set_ext_data_hash(*sdp->extDataHash, crypto, hash_algo, external_payload);

    sign_and_finalize(signed_data, security, crypto, signing_key, hash_algo, signer_cert);
    return envelope;
}

} // namespace pki
} // namespace vanetza
