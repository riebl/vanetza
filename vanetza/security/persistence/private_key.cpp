#include <vanetza/security/pem.hpp>
#include <vanetza/security/persistence/error.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/persistence/private_key.hpp>
#include <string>

namespace vanetza
{
namespace security
{
namespace persistence
{

namespace
{

const std::string pkcs8_label = "PRIVATE KEY";
const std::string sec1_label = "EC PRIVATE KEY";

} // namespace

expected<EcKeyPair> load_private_key_pem(const std::filesystem::path& path)
{
    const expected<ByteBuffer> content = read_file(path);
    if (!content) {
        return content.error();
    }
    const std::string text(content->begin(), content->end());
    boost::optional<EcKeyPair> keys;
    if (const boost::optional<ByteBuffer> pkcs8 = decode_pem(pkcs8_label, text)) {
        keys = decode_private_key_info_der(*pkcs8);
    } else if (const boost::optional<ByteBuffer> sec1 = decode_pem(sec1_label, text)) {
        keys = decode_ec_private_key_der(*sec1);
    }
    if (!keys) {
        return make_error_code(PersistenceError::MalformedContent);
    }
    return *keys;
}

std::error_code save_private_key_pem(const std::filesystem::path& path, const EcKeyPair& keys)
{
    const ByteBuffer der = encode_private_key_info_der(keys);
    if (der.empty()) {
        return std::make_error_code(std::errc::invalid_argument);
    }
    const std::string pem = encode_pem(pkcs8_label, der);
    return write_owner_only_file(path, ByteBuffer(pem.begin(), pem.end()));
}

} // namespace persistence
} // namespace security
} // namespace vanetza
