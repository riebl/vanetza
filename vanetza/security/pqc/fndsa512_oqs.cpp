#include <vanetza/security/pqc/fndsa512.hpp>
#include <vanetza/security/security_module_error.hpp>
#include <oqs/oqs.h>
#include <memory>

namespace vanetza
{
namespace security
{
namespace pqc
{

namespace
{

using OqsSignature = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;

// signature context, nullptr if liboqs lacks Falcon-padded-512 or its parameters mismatch the ASN.1 profile
OqsSignature create_signature_context()
{
    OqsSignature context { OQS_SIG_new(OQS_SIG_alg_falcon_padded_512), OQS_SIG_free };
    if (context && (context->length_public_key != fndsa512_public_key_size ||
            context->length_secret_key != fndsa512_private_key_size ||
            context->length_signature != fndsa512_signature_size)) {
        context.reset();
    }
    return context;
}

class OqsBackend final : public Backend
{
public:
    expected<SigningKey> create_signing_key() override
    {
        auto context = create_signature_context();
        if (!context) {
            return make_error_code(SecurityModuleError::ModuleFailure);
        }
        SigningKey key;
        key.reference.data.resize(fndsa512_private_key_size);
        key.public_key.bytes.resize(fndsa512_public_key_size);

        const auto result = OQS_SIG_keypair(context.get(), key.public_key.bytes.data(), key.reference.data.data());
        if (result != OQS_SUCCESS) {
            return make_error_code(SecurityModuleError::ModuleFailure);
        }

        return key;
    }

private:
    expected<Signature> do_sign(const KeyReference& key, const byte_view_range& data) override
    {
        // reference is the liboqs encoding of the private key
        if (key.data.size() != fndsa512_private_key_size) {
            return make_error_code(SecurityModuleError::InvalidKeyReference);
        }

        auto context = create_signature_context();
        if (!context) {
            return make_error_code(SecurityModuleError::ModuleFailure);
        }
        Signature signature;
        signature.bytes.resize(fndsa512_signature_size);
        std::size_t signature_size = 0;
        const auto result = OQS_SIG_sign(
            context.get(), signature.bytes.data(), &signature_size, data.data(), data.size(), key.data.data());
        if (result != OQS_SUCCESS || signature_size != fndsa512_signature_size) {
            return make_error_code(SecurityModuleError::ModuleFailure);
        }

        return signature;
    }

    expected<bool> do_verify(
        const PublicKey& public_key, const byte_view_range& data, const Signature& signature) override
    {
        if (public_key.bytes.size() != fndsa512_public_key_size ||
                signature.bytes.size() != fndsa512_signature_size) {
            return false;
        }

        auto context = create_signature_context();
        if (!context) {
            return make_error_code(SecurityModuleError::ModuleFailure);
        }
        return OQS_SIG_verify(
            context.get(), data.data(), data.size(), signature.bytes.data(),
            signature.bytes.size(), public_key.bytes.data()) == OQS_SUCCESS;
    }
};

} // namespace

std::unique_ptr<Backend> create_fndsa512_backend()
{
    return std::unique_ptr<Backend> { new OqsBackend() };
}

} // namespace pqc
} // namespace security
} // namespace vanetza
