#include <vanetza/security/ec_named_curve.hpp>
#include <vanetza/security/ec_private_key.hpp>
#include <algorithm>
#include <cstdint>
#include <iterator>

namespace vanetza
{
namespace security
{

namespace
{

constexpr std::uint8_t tag_integer = 0x02;
constexpr std::uint8_t tag_bit_string = 0x03;
constexpr std::uint8_t tag_octet_string = 0x04;
constexpr std::uint8_t tag_sequence = 0x30;
constexpr std::uint8_t tag_context_0 = 0xA0; // ECPrivateKey parameters, PrivateKeyInfo attributes
constexpr std::uint8_t tag_context_1 = 0xA1; // ECPrivateKey public key

// append a DER element, contents of supported keys need at most two length octets
void append_element(ByteBuffer& der, std::uint8_t tag, const ByteBuffer& content)
{
    der.push_back(tag);
    const std::size_t length = content.size();
    if (length < 0x80) {
        der.push_back(static_cast<std::uint8_t>(length));
    } else if (length <= 0xFF) {
        der.push_back(0x81);
        der.push_back(static_cast<std::uint8_t>(length));
    } else {
        der.push_back(0x82);
        der.push_back(static_cast<std::uint8_t>(length >> 8));
        der.push_back(static_cast<std::uint8_t>(length));
    }
    der.insert(der.end(), content.begin(), content.end());
}

ByteBuffer element(std::uint8_t tag, const ByteBuffer& content)
{
    ByteBuffer der;
    append_element(der, tag, content);
    return der;
}

/**
 * Read a DER element with at most two length octets
 * \param position of element, advanced beyond it
 * \return content, or none if element mismatches tag, is truncated or its length is not in shortest form
 */
boost::optional<ByteBuffer> read_element(const ByteBuffer& der, std::size_t& position, std::uint8_t tag)
{
    if (position + 2 > der.size() || der[position] != tag) {
        return boost::none;
    }
    std::size_t length = der[position + 1];
    position += 2;
    if (length == 0x81 || length == 0x82) {
        const std::size_t octets = length & 0x7F;
        if (position + octets > der.size()) {
            return boost::none;
        }
        length = 0;
        for (std::size_t i = 0; i < octets; ++i) {
            length = (length << 8) | der[position++];
        }
        if (length < 0x80 || (octets == 2 && length <= 0xFF)) {
            return boost::none;
        }
    } else if (length >= 0x80) {
        return boost::none;
    }
    if (position + length > der.size()) {
        return boost::none;
    }
    ByteBuffer content(der.begin() + position, der.begin() + position + length);
    position += length;
    return content;
}

bool next_is(const ByteBuffer& der, std::size_t position, std::uint8_t tag)
{
    return position < der.size() && der[position] == tag;
}

/**
 * Private key octets with the length of a key type, some encoders strip leading zero octets
 * \return octets, or none if the private key value exceeds the key type's length
 */
boost::optional<ByteBuffer> fit_private_key(const ByteBuffer& octets, KeyType type)
{
    const std::size_t length = key_length(type);
    auto significant = std::find_if(octets.begin(), octets.end(), [](std::uint8_t octet) { return octet != 0; });
    const std::size_t significant_length = std::distance(significant, octets.end());
    if (length == 0 || octets.empty() || significant_length > length) {
        return boost::none;
    }
    ByteBuffer fitted(length - significant_length, 0x00);
    fitted.insert(fitted.end(), significant, octets.end());
    return fitted;
}

// SEC 1 ECPrivateKey whose curve is given by an enclosing PrivateKeyInfo or by its own parameters
boost::optional<EcKeyPair> decode_ec_private_key_der(const ByteBuffer& der, boost::optional<KeyType> type)
{
    std::size_t position = 0;
    const boost::optional<ByteBuffer> sequence = read_element(der, position, tag_sequence);
    if (!sequence || position != der.size()) {
        return boost::none;
    }

    std::size_t field = 0;
    const boost::optional<ByteBuffer> version = read_element(*sequence, field, tag_integer);
    if (!version || *version != ByteBuffer { 0x01 }) {
        return boost::none;
    }
    const boost::optional<ByteBuffer> private_octets = read_element(*sequence, field, tag_octet_string);
    if (!private_octets) {
        return boost::none;
    }
    if (next_is(*sequence, field, tag_context_0)) {
        const boost::optional<ByteBuffer> parameters = read_element(*sequence, field, tag_context_0);
        const boost::optional<KeyType> curve =
            parameters ? named_curve_key_type(create_byte_view(*parameters)) : boost::none;
        if (!curve || (type && *type != *curve)) {
            return boost::none;
        }
        type = curve;
    }
    // the public key is optional in SEC 1, but required here
    const boost::optional<ByteBuffer> public_field = read_element(*sequence, field, tag_context_1);
    if (!type || !public_field || field != sequence->size()) {
        return boost::none;
    }

    std::size_t bits_position = 0;
    const boost::optional<ByteBuffer> bits = read_element(*public_field, bits_position, tag_bit_string);
    if (!bits || bits_position != public_field->size() || bits->empty() || bits->front() != 0x00) {
        return boost::none;
    }
    const boost::optional<PublicKey> public_key = decode_ec_point(*type, ByteBuffer(bits->begin() + 1, bits->end()));
    const boost::optional<ByteBuffer> private_key = fit_private_key(*private_octets, *type);
    if (!public_key || !private_key) {
        return boost::none;
    }
    return EcKeyPair { PrivateKey { *type, *private_key }, *public_key };
}

} // namespace

ByteBuffer encode_private_key_info_der(const EcKeyPair& keys)
{
    const KeyType type = keys.private_key.type;
    const byte_view_range curve_oid = named_curve_oid(type);
    const boost::optional<ByteBuffer> private_key = fit_private_key(keys.private_key.key, type);
    const ByteBuffer point = encode_ec_point(keys.public_key);
    if (keys.public_key.type != type || curve_oid.size() == 0 || !private_key || point.empty()) {
        return {};
    }

    ByteBuffer bits { 0x00 }; // no unused bits
    bits.insert(bits.end(), point.begin(), point.end());
    ByteBuffer ec_private_key = element(tag_integer, ByteBuffer { 0x01 });
    append_element(ec_private_key, tag_octet_string, *private_key);
    append_element(ec_private_key, tag_context_1, element(tag_bit_string, bits));

    const byte_view_range ec_public_key = ec_public_key_oid();
    ByteBuffer algorithm(ec_public_key.begin(), ec_public_key.end());
    algorithm.insert(algorithm.end(), curve_oid.begin(), curve_oid.end());
    ByteBuffer private_key_info = element(tag_integer, ByteBuffer { 0x00 });
    append_element(private_key_info, tag_sequence, algorithm);
    append_element(private_key_info, tag_octet_string, element(tag_sequence, ec_private_key));
    return element(tag_sequence, private_key_info);
}

boost::optional<EcKeyPair> decode_private_key_info_der(const ByteBuffer& der)
{
    std::size_t position = 0;
    const boost::optional<ByteBuffer> sequence = read_element(der, position, tag_sequence);
    if (!sequence || position != der.size()) {
        return boost::none;
    }

    std::size_t field = 0;
    const boost::optional<ByteBuffer> version = read_element(*sequence, field, tag_integer);
    if (!version || *version != ByteBuffer { 0x00 }) {
        return boost::none;
    }

    // AlgorithmIdentifier: id-ecPublicKey followed by the OID of a supported named curve
    const boost::optional<ByteBuffer> algorithm = read_element(*sequence, field, tag_sequence);
    const byte_view_range ec_public_key = ec_public_key_oid();
    if (!algorithm || algorithm->size() <= ec_public_key.size() ||
        !std::equal(ec_public_key.begin(), ec_public_key.end(), algorithm->begin())) {
        return boost::none;
    }
    const ByteBuffer curve_oid(algorithm->begin() + ec_public_key.size(), algorithm->end());
    const boost::optional<KeyType> type = named_curve_key_type(create_byte_view(curve_oid));
    if (!type) {
        return boost::none;
    }

    const boost::optional<ByteBuffer> private_key = read_element(*sequence, field, tag_octet_string);
    if (!private_key) {
        return boost::none;
    } else if (next_is(*sequence, field, tag_context_0)) {
        read_element(*sequence, field, tag_context_0); // attributes are irrelevant for EC keys
    }
    if (field != sequence->size()) {
        return boost::none;
    }
    return decode_ec_private_key_der(*private_key, type);
}

boost::optional<EcKeyPair> decode_ec_private_key_der(const ByteBuffer& der)
{
    return decode_ec_private_key_der(der, boost::none);
}

} // namespace security
} // namespace vanetza
