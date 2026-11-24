#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include VANETZA_ASN1_SECURITY_HEADER(EtsiTs103097Data.h)
#include <vanetza/common/byte_buffer.hpp>
#include <vanetza/common/byte_buffer_sink.hpp>
#include <vanetza/net/packet.hpp>
#include <vanetza/security/backend.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/v3/certificate.hpp>
#include <vanetza/security/v3/ecc_point.hpp>
#include <vanetza/security/v3/hashed_id.hpp>
#include <vanetza/security/v3/secured_message.hpp>
#include <vanetza/security/v3/signature.hpp>
#include <vanetza/security/v3/signed_data.hpp>

#include <boost/iostreams/stream.hpp>
#include <boost/optional/optional.hpp>
#include <boost/variant/static_visitor.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

// COER encoding of a pre-shared AES-128 key as SymmetricEncryptionKey (IEEE 1609.2 PreSharedKeyRecipientInfo)
ByteBuffer encode_symmetric_key(const std::uint8_t* key, std::size_t length)
{
    asn1::asn1c_oer_wrapper<asn1::SymmetricEncryptionKey> psk_key(asn_DEF_Vanetza_Security2_SymmetricEncryptionKey);
    asn1::SymmetricEncryptionKey* psk_key_ptr = &(*psk_key);
    CHOICE_variant_set_presence(
        &asn_DEF_Vanetza_Security2_SymmetricEncryptionKey,
        psk_key_ptr,
        Vanetza_Security2_SymmetricEncryptionKey_PR_aes128Ccm);
    OCTET_STRING_fromBuf(&psk_key_ptr->choice.aes128Ccm, reinterpret_cast<const char*>(key), length);
    return psk_key.encode();
}

const asn1::SignedData* get_signed_data(const asn1::EtsiTs103097Data* data)
{
    return data ? v3::get_signed_data(*data) : nullptr;
}

const asn1::HeaderInfo* get_header_info(const asn1::EtsiTs103097Data* data)
{
    const asn1::SignedData* signed_data = get_signed_data(data);
    if (signed_data) {
        return &signed_data->tbsData->headerInfo;
    } else {
        return nullptr;
    }
}

HashedId8 make_hashed_id8(const asn1::HashedId8& asn)
{
    HashedId8 result;
    std::copy_n(asn.buf, std::min(asn.size, result.octets.size()), result.octets.data());
    return result;
}

} // namespace

SecuredMessage SecuredMessage::with_signed_data()
{
    SecuredMessage secured_message;
    secured_message->protocolVersion = 3;
    secured_message->content = asn1::allocate<asn1::Ieee1609Dot2Content>();
    secured_message->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
    secured_message->content->choice.signedData = asn1::allocate<asn1::SignedData>();
    secured_message->content->choice.signedData->tbsData = asn1::allocate<asn1::ToBeSignedData>();
    secured_message->content->choice.signedData->tbsData->payload = asn1::allocate<asn1::SignedDataPayload>();
    secured_message->content->choice.signedData->tbsData->payload->data = asn1::allocate<asn1::Ieee1609Dot2Data>();
    secured_message->content->choice.signedData->tbsData->payload->data->protocolVersion = 3;
    secured_message->content->choice.signedData->tbsData->payload->data->content = asn1::allocate<asn1::Ieee1609Dot2Content>();
    secured_message->content->choice.signedData->tbsData->payload->data->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData;
    return secured_message;
}

SecuredMessage SecuredMessage::with_signed_data_hash()
{
    SecuredMessage secured_message;
    secured_message->protocolVersion = 3;
    secured_message->content = asn1::allocate<asn1::Ieee1609Dot2Content>();
    secured_message->content->present = Vanetza_Security2_Ieee1609Dot2Content_PR_signedData;
    secured_message->content->choice.signedData = asn1::allocate<asn1::SignedData>();
    secured_message->content->choice.signedData->tbsData = asn1::allocate<asn1::ToBeSignedData>();
    secured_message->content->choice.signedData->tbsData->payload = asn1::allocate<asn1::SignedDataPayload>();
    secured_message->content->choice.signedData->tbsData->payload->extDataHash = asn1::allocate<asn1::HashedData>();
    secured_message->content->choice.signedData->tbsData->payload->extDataHash->present = Vanetza_Security2_HashedData_PR_sha256HashedData;
    return secured_message;
}

boost::optional<HashedId8> SecuredMessage::certificate_id(CryptoProvider& crypto) const
{
    const boost::optional<SignerIdentifier> signer = signer_identifier();
    return signer ? get_certificate_id(crypto, *signer) : boost::none;
}

boost::optional<HashedId8> SecuredMessage::certificate_id() const
{
    const boost::optional<SignerIdentifier> signer = signer_identifier();
    return signer ? get_certificate_id(*signer) : boost::none;
}

ItsAid SecuredMessage::its_aid() const
{
    ItsAid aid = 0;
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    if (signed_data && signed_data->tbsData) {
        aid = signed_data->tbsData->headerInfo.psid;
    }
    return aid;
}

void SecuredMessage::set_its_aid(ItsAid its_aid)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        asn1::SignedData* signed_data = m_struct->content->choice.signedData;
        if (signed_data && signed_data->tbsData) {
            signed_data->tbsData->headerInfo.psid = its_aid;
        }
    }
}

void SecuredMessage::set_generation_time(Time64 time)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        if (m_struct->content->choice.signedData->tbsData->headerInfo.generationTime == nullptr) {
            m_struct->content->choice.signedData->tbsData->headerInfo.generationTime = asn1::allocate<asn1::Time64>();
        }
        asn_uint642INTEGER(m_struct->content->choice.signedData->tbsData->headerInfo.generationTime, time);
    }
}

void SecuredMessage::set_generation_location(const asn1::ThreeDLocation& location)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        if (m_struct->content->choice.signedData->tbsData->headerInfo.generationLocation == nullptr) {
            m_struct->content->choice.signedData->tbsData->headerInfo.generationLocation = asn1::allocate<asn1::ThreeDLocation>();
        }
        m_struct->content->choice.signedData->tbsData->headerInfo.generationLocation->latitude = location.latitude;
        m_struct->content->choice.signedData->tbsData->headerInfo.generationLocation->longitude = location.longitude;
        m_struct->content->choice.signedData->tbsData->headerInfo.generationLocation->elevation = location.elevation;
    }
}

std::list<HashedId3> SecuredMessage::get_inline_p2pcd_request() const
{
    std::list<HashedId3> requests;
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        const asn1::SequenceOfHashedId3* inline_p2pcd_request = m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest;
        if (inline_p2pcd_request) {
            for (int i = 0; i < inline_p2pcd_request->list.count; i++) {
                requests.push_back(create_hashed_id3(*inline_p2pcd_request->list.array[i]));
            }
        }
    }
    return requests;
}

void SecuredMessage::set_inline_p2pcd_request(std::list<HashedId3> requests)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        assert(m_struct->content->choice.signedData);
        assert(m_struct->content->choice.signedData->tbsData);

        if (m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest) {
            asn1::reset(m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest);
        }

        for (HashedId3 request : requests) {
            this->add_inline_p2pcd_request(request);
        }
    }
}

void SecuredMessage::add_inline_p2pcd_request(HashedId3 unknown_certificate_digest)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        if (m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest == nullptr) {
            m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest = asn1::allocate<asn1::SequenceOfHashedId3>();
        }
        Vanetza_Security2_HashedId3_t* asn_digest = OCTET_STRING_new_fromBuf(&asn_DEF_Vanetza_Security2_HashedId3,
                reinterpret_cast<char*>(unknown_certificate_digest.octets.data()), unknown_certificate_digest.octets.size());
        ASN_SEQUENCE_ADD(m_struct->content->choice.signedData->tbsData->headerInfo.inlineP2pcdRequest, asn_digest);
    }
}

void SecuredMessage::set_dummy_signature()
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        asn1::SignedData* signed_data = m_struct->content->choice.signedData;
        if (signed_data) {
            // Reset the signature structure
            asn1::reset(signed_data->signature);

            // Set the signature type to ECDSA NIST P256
            signed_data->signature.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;

            // Initialize rSig part of the signature
            signed_data->signature.choice.ecdsaNistP256Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            std::vector<uint8_t> dummy_r(32, 0); // Correct length for P256 signature part
            dummy_r[0] = 0; // Ensure the leading byte is set to zero if needed
            vanetza::asn1::assign(signed_data->signature.choice.ecdsaNistP256Signature.rSig.choice.x_only, dummy_r);

            // Initialize sSig part of the signature
            std::vector<uint8_t> dummy_s(32, 0); // Correct length for P256 signature part
            vanetza::asn1::assign(signed_data->signature.choice.ecdsaNistP256Signature.sSig, dummy_s);
        }
    }
}

void SecuredMessage::set_signature(const Signature& signature)
{
    if (m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData) {
        asn1::SignedData* signed_data = m_struct->content->choice.signedData;
        if (signed_data) {
            // Reset the signature structure
            asn1::reset(signed_data->signature);

            // Set the signature type to ECDSA NIST P256
            switch (signature.type)
            {
            case vanetza::security::KeyType::NistP256:
                signed_data->signature.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
                // Initialize rSig and sSig part of the signature

                // Check the type (x_only, y-1, y-0 or uncompressed ??????)
                signed_data->signature.choice.ecdsaNistP256Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaNistP256Signature.rSig.choice.x_only,
                    signature.r);
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaNistP256Signature.sSig, signature.s);
                break;
            case vanetza::security::KeyType::BrainpoolP256r1 :
                signed_data->signature.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP256r1Signature;
                // Check the type (x_only, y-1, y-0 or uncompressed ??????)
                signed_data->signature.choice.ecdsaBrainpoolP256r1Signature.rSig.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaBrainpoolP256r1Signature.rSig.choice.x_only,
                    signature.r);
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaBrainpoolP256r1Signature.sSig, signature.s);
                break;
            case vanetza::security::KeyType::BrainpoolP384r1 :
                signed_data->signature.present = Vanetza_Security2_Signature_PR_ecdsaBrainpoolP384r1Signature;
                // Check the type (x_only, y-1, y-0 or uncompressed ??????)
                signed_data->signature.choice.ecdsaBrainpoolP384r1Signature.rSig.present = Vanetza_Security2_EccP384CurvePoint_PR_x_only;
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaBrainpoolP384r1Signature.rSig.choice.x_only,
                    signature.r);
                vanetza::asn1::assign(signed_data->signature.choice.ecdsaBrainpoolP384r1Signature.sSig, signature.s);
                break;
            default:
                this->set_dummy_signature();
                break;
            }
        }
    }
}

void SecuredMessage::set_signature(const SomeEcdsaSignature& signature)
{
    struct signature_visitor : public boost::static_visitor<asn1::Signature>
    {
        asn1::Signature operator()(const EcdsaSignature& signature) const
        {
            asn1::Signature final_signature = {};
            final_signature.present = Vanetza_Security2_Signature_PR_ecdsaNistP256Signature;
            vanetza::asn1::assign(final_signature.choice.ecdsaNistP256Signature.sSig, signature.s);
            final_signature.choice.ecdsaNistP256Signature.rSig = to_asn1(signature.R);
            return final_signature;
        }

        asn1::Signature operator()(const EcdsaSignatureFuture& signature) const
        {
            return this->operator()(signature.get());
        }
    };

    asn1::reset(m_struct->content->choice.signedData->signature);
    m_struct->content->choice.signedData->signature = boost::apply_visitor(signature_visitor(), signature);
}

PacketVariant SecuredMessage::payload() const
{
    ByteBuffer buffer;
    switch (m_struct->content->present) {
        case Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData:
            buffer = get_payload(&m_struct->content->choice.unsecuredData);
            break;
        case Vanetza_Security2_Ieee1609Dot2Content_PR_signedData:
            buffer = get_payload(m_struct->content->choice.signedData);
            break;
        default:
            // empty buffer as fallback
            break;
    }

    return CohesivePacket { std::move(buffer), OsiLayer::Network };
}

void SecuredMessage::set_payload(const ByteBuffer& payload)
{
    switch (m_struct->content->present) {
        case Vanetza_Security2_Ieee1609Dot2Content_PR_unsecuredData:
            vanetza::security::v3::set_payload(&m_struct->content->choice.unsecuredData, payload);
            break;
        case Vanetza_Security2_Ieee1609Dot2Content_PR_signedData:
            vanetza::security::v3::set_payload(&m_struct->content->choice.signedData->tbsData->payload->data->content->choice.unsecuredData, payload);
            break;
        default:
          // cannot copy payload into secured message
          break;
    }
}

void SecuredMessage::set_external_payload_hash(const Sha256Hash& hash)
{
    assert(m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData);
    asn1::HashedData* hashed_data = m_struct->content->choice.signedData->tbsData->payload->extDataHash;
    asn1::reset(hashed_data);
    hashed_data->present = Vanetza_Security2_HashedData_PR_sha256HashedData;
    OCTET_STRING_fromBuf(&hashed_data->choice.sha256HashedData, reinterpret_cast<const char*>(hash.octets.data()), hash.octets.size());
}

HashAlgorithm SecuredMessage::hash_id() const
{
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    return signed_data ? hash_algorithm(*signed_data) : HashAlgorithm::Unspecified;
}

void SecuredMessage::set_hash_id(HashAlgorithm hash)
{
    assert(m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData);
    asn1::SignedData& signed_data = *m_struct->content->choice.signedData;
    if (!set_hash_algorithm(signed_data, hash)) {
        // invalid hashId marks an unspecified algorithm
        signed_data.hashId = -1;
    }
}

void SecuredMessage::set_signer_identifier_self()
{
    assert(m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData);
    asn1::SignerIdentifier* signer = &m_struct->content->choice.signedData->signer;
    asn1::reset(signer);
    signer->present = Vanetza_Security2_SignerIdentifier_PR_self;
}

void SecuredMessage::set_signer_identifier(const HashedId8& digest)
{
    assert(m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData);
    asn1::SignerIdentifier* signer = &m_struct->content->choice.signedData->signer;
    asn1::reset(signer);
    signer->present = Vanetza_Security2_SignerIdentifier_PR_digest;
    OCTET_STRING_fromBuf(&signer->choice.digest, reinterpret_cast<const char*>(digest.octets.data()), digest.octets.size());
}

void SecuredMessage::set_signer_identifier(const Certificate& cert)
{
    assert(m_struct->content->present == Vanetza_Security2_Ieee1609Dot2Content_PR_signedData);
    asn1::SignerIdentifier* signer = &m_struct->content->choice.signedData->signer;
    asn1::reset(signer);
    signer->present = Vanetza_Security2_SignerIdentifier_PR_certificate;
    ASN_SEQUENCE_ADD(&signer->choice.certificate, asn1::copy(asn_DEF_Vanetza_Security2_EtsiTs103097Certificate, cert.content()));
}

boost::optional<SecuredMessage::Time64> SecuredMessage::generation_time() const
{
    boost::optional<Time64> gen_time;
    auto header_info = get_header_info(m_struct);
    if (header_info) {
        std::uintmax_t tmp;
        if (asn_INTEGER2umax(header_info->generationTime, &tmp) == 0) {
            gen_time = tmp;
        }
    }
    return gen_time;
}

boost::optional<Signature> SecuredMessage::signature() const
{
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    return signed_data ? from_asn1(signed_data->signature) : boost::none;
}

boost::optional<SecuredMessage::SignerIdentifier> SecuredMessage::signer_identifier() const
{
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    return signed_data ? v3::signer_identifier(*signed_data) : boost::none;
}

ByteBuffer SecuredMessage::signing_payload() const
{
    vanetza::asn1::asn1c_error error;
    ByteBuffer payload = signing_payload(error);
    if (error) {
        throw vanetza::asn1::asn1c_exception(error);
    }
    return payload;
}

ByteBuffer SecuredMessage::signing_payload(vanetza::asn1::asn1c_error& error) const
{
    error = vanetza::asn1::asn1c_error();
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    if (signed_data) {
        return asn1::encode_oer(asn_DEF_Vanetza_Security2_ToBeSignedData, signed_data->tbsData, error);
    } else {
        return ByteBuffer {};
    }
}

void SecuredMessage::set_requested_certificate(const Certificate& cert)
{
    const asn1::SignedData* signed_data = get_signed_data(m_struct);
    if (signed_data && signed_data->tbsData) {
        if (signed_data->tbsData->headerInfo.requestedCertificate) {
            ASN_STRUCT_FREE(asn_DEF_Vanetza_Security2_Certificate, signed_data->tbsData->headerInfo.requestedCertificate);
        }
        signed_data->tbsData->headerInfo.requestedCertificate =
            static_cast<Vanetza_Security2_Certificate*>(asn1::copy(asn_DEF_Vanetza_Security2_Certificate, cert.content()));
    }
}

size_t get_size(const SecuredMessage& message)
{
    return message.size();
}

void serialize(OutputArchive& ar, const SecuredMessage& msg)
{
    ByteBuffer buffer = msg.encode();
    ar.save_binary(buffer.data(), buffer.size());
}

size_t deserialize(InputArchive& ar, SecuredMessage& msg)
{
    std::size_t len = ar.remaining_bytes();
    // TODO optimize decoding step without buffer allocation
    ByteBuffer buffer;
    buffer.resize(len);
    ar.load_binary(buffer.data(), len);
    return msg.decode(buffer) ? len : 0;
}

ByteBuffer get_payload(const asn1::Opaque* unsecured)
{
    ByteBuffer buffer;
    buffer.reserve(unsecured->size);
    std::copy_n(unsecured->buf, unsecured->size, std::back_inserter(buffer));
    return buffer;
}

ByteBuffer convert_to_payload(vanetza::DownPacket packet)
{
    ByteBuffer buf;
    byte_buffer_sink sink(buf);

    boost::iostreams::stream_buffer<byte_buffer_sink> stream(sink);
    OutputArchive ar(stream);

    serialize(ar, packet);

    stream.close();
    return buf;
}

void set_payload(asn1::Opaque* unsecured, const ByteBuffer& buffer)
{
    OCTET_STRING_fromBuf(unsecured, reinterpret_cast<const char*>(buffer.data()), buffer.size());
}

ByteBuffer get_payload(const asn1::SignedData* signed_data)
{
    const asn1::Opaque* payload = get_signed_payload(*signed_data);
    return payload ? get_payload(payload) : ByteBuffer {};
}

namespace
{

// identifier of signer certificate, an included certificate is hashed by crypto (deprecated hashing without)
boost::optional<HashedId8> certificate_id(CryptoProvider* crypto, const SecuredMessage::SignerIdentifier& identifier)
{
    using result_type = boost::optional<HashedId8>;
    struct cert_id_visitor : public boost::static_visitor<result_type> {
        explicit cert_id_visitor(CryptoProvider* crypto) : m_crypto(crypto)
        {
        }

        result_type operator()(const SelfSigned&) const
        {
            return result_type { };
        }

        result_type operator()(const asn1::HashedId8* digest) const
        {
            return make_hashed_id8(*digest);
        }

        result_type operator()(const asn1::Certificate* cert) const
        {
            return m_crypto ? calculate_digest(*m_crypto, *cert) : calculate_digest(*cert);
        }

        CryptoProvider* m_crypto;
    };
    return boost::apply_visitor(cert_id_visitor { crypto }, identifier);
}

} // namespace

boost::optional<HashedId8> get_certificate_id(CryptoProvider& crypto,
    const SecuredMessage::SignerIdentifier& identifier)
{
    return certificate_id(&crypto, identifier);
}

boost::optional<HashedId8> get_certificate_id(const SecuredMessage::SignerIdentifier& identifier)
{
    return certificate_id(nullptr, identifier);
}

bool contains_certificate(const SecuredMessage::SignerIdentifier& identifier)
{
    struct visitor : public boost::static_visitor<bool> {
        bool operator()(const SelfSigned&) const
        {
            return false;
        }

        bool operator()(const asn1::HashedId8*) const
        {
            return false;
        }

        bool operator()(const asn1::Certificate*) const
        {
            return true;
        }
    };
    return boost::apply_visitor(visitor(), identifier);
}

const asn1::Certificate* get_certificate(const SecuredMessage::SignerIdentifier& identifier)
{
    struct visitor : public boost::static_visitor<const asn1::Certificate*> {
        const asn1::Certificate* operator()(const SelfSigned&) const
        {
            return nullptr;
        }

        const asn1::Certificate* operator()(const asn1::HashedId8*) const
        {
            return nullptr;
        }

        const asn1::Certificate* operator()(const asn1::Certificate* cert) const
        {
            return cert;
        }
    };
    return boost::apply_visitor(visitor(), identifier);
}

HashedId8 psk_recipient_id(CryptoProvider& crypto, const Aes128Key& key)
{
    const ByteBuffer bytes = encode_symmetric_key(key.octets.data(), key.octets.size());
    return create_hashed_id8(crypto.calculate_sha256_hash(bytes.data(), bytes.size()));
}

} // namespace v3
} // namespace security
} // namespace vanetza
