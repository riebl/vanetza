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

Factory<CryptoProvider> build_builtin_crypto_providers()
{
    Factory<CryptoProvider> factory;
    // Crypto++ is the least preferred provider
#if defined VANETZA_WITH_CRYPTOPP
    factory.add("Crypto++", []() { return std::unique_ptr<CryptoProvider> { new CryptoppCryptoProvider() }; });
    factory.configure_default("Crypto++");
#endif
#if defined VANETZA_WITH_PSA
    factory.add("PSA", []() { return std::unique_ptr<CryptoProvider> { new PsaCryptoProvider() }; });
    factory.configure_default("PSA");
#endif
    // OpenSSL is preferred over PSA if both are available
#if defined VANETZA_WITH_OPENSSL
    factory.add("OpenSSL", []() { return std::unique_ptr<CryptoProvider> { new OpenSslCryptoProvider() }; });
    factory.configure_default("OpenSSL");
#endif
    return factory;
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

const Factory<CryptoProvider>& builtin_crypto_providers()
{
    static const Factory<CryptoProvider> factory = build_builtin_crypto_providers();
    return factory;
}

std::unique_ptr<CryptoProvider> create_crypto_provider(const std::string& name, const Factory<CryptoProvider>& factory)
{
    if (name == "default") {
        return factory.create();
    } else {
        return factory.create(name);
    }
}

} // namespace security
} // namespace vanetza
