#include <vanetza/security/crypto_provider.hpp>
#if defined VANETZA_WITH_CRYPTOPP
#   include <vanetza/security/cryptopp_crypto_provider.hpp>
#endif
#if defined VANETZA_WITH_OPENSSL
#   include <vanetza/security/openssl_crypto_provider.hpp>
#endif
#if defined VANETZA_WITH_PSA
#   include <vanetza/security/psa_crypto_provider.hpp>
#endif

namespace vanetza
{
namespace security
{

namespace
{

struct HashVerifier : boost::static_visitor<expected<bool>>
{
    HashVerifier(CryptoProvider& crypto, const Signature& signature, const PublicKey& key) :
        crypto(crypto), signature(signature), key(key)
    {
    }

    template<typename Hash>
    expected<bool> operator()(const Hash& hash) const
    {
        return crypto.verify(hash, signature, key);
    }

    CryptoProvider& crypto;
    const Signature& signature;
    const PublicKey& key;
};

di::Registry<CryptoProvider> build_builtin_crypto_providers()
{
    di::Registry<CryptoProvider> registry;
    // Crypto++ is the least preferred provider
#if defined VANETZA_WITH_CRYPTOPP
    registry.add("Crypto++", []() { return std::unique_ptr<CryptoProvider> { new CryptoppCryptoProvider() }; });
    registry.configure_default("Crypto++");
#endif
#if defined VANETZA_WITH_PSA
    registry.add("PSA", []() { return std::unique_ptr<CryptoProvider> { new PsaCryptoProvider() }; });
    registry.configure_default("PSA");
#endif
    // OpenSSL is preferred over PSA if both are available
#if defined VANETZA_WITH_OPENSSL
    registry.add("OpenSSL", []() { return std::unique_ptr<CryptoProvider> { new OpenSslCryptoProvider() }; });
    registry.configure_default("OpenSSL");
#endif
    return registry;
}

} // namespace

boost::optional<SomeHash> calculate_hash(CryptoProvider& crypto, HashAlgorithm algo, const byte_view_range& data)
{
    switch (algo) {
        case HashAlgorithm::SHA256:
            return SomeHash { crypto.calculate_sha256_hash(data.data(), data.size()) };
        case HashAlgorithm::SHA384:
            return SomeHash { crypto.calculate_sha384_hash(data.data(), data.size()) };
        default:
            return boost::none;
    }
}

boost::optional<SomeHash> calculate_hash(CryptoProvider& crypto, HashAlgorithm algo, const ByteBuffer& data)
{
    return calculate_hash(crypto, algo, create_byte_view(data));
}

expected<bool> verify_hash(CryptoProvider& crypto, const SomeHash& hash, const Signature& signature,
    const PublicKey& key)
{
    return boost::apply_visitor(HashVerifier(crypto, signature, key), hash);
}

const di::Registry<CryptoProvider>& builtin_crypto_providers()
{
    static const di::Registry<CryptoProvider> registry = build_builtin_crypto_providers();
    return registry;
}

std::unique_ptr<CryptoProvider> create_crypto_provider(
    const std::string& name, const di::Registry<CryptoProvider>& registry)
{
    if (name == "default") {
        return registry.create();
    } else {
        return registry.create(name);
    }
}

} // namespace security
} // namespace vanetza
