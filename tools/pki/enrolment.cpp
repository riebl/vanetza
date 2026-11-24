#include "enrolment.hpp"
#include "canonical_key.hpp"
#include "certificate.hpp"
#include "ea_request.hpp"
#include "ea_response.hpp"
#include "encrypted_request.hpp"
#include "exception.hpp"
#include "hex_string_validator.hpp"
#include "http.hpp"
#include "response_codes.hpp"
#include "time.hpp"
#include <vanetza/common/hexstring.hpp>
#include <vanetza/common/its_aid.hpp>
#include <vanetza/pki/asn1.hpp>
#include <vanetza/pki/certificate_trust_list.hpp>
#include <vanetza/pki/error.hpp>
#include <vanetza/pki/request_hash.hpp>
#include <vanetza/security/key_type.hpp>
#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/persistence/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <CLI/ExtraValidators.hpp>
#include <boost/date_time/posix_time/posix_time_io.hpp>
#include <stdexcept>
#include <system_error>

namespace vanetza
{
namespace pki
{

namespace
{

struct Context
{
    explicit Context(const MainConfig& c) : cfg(c)
    {
    }

    std::string url(const EnrolmentAuthority& ea) const
    {
        // Some PKIs have EA entry which does not have ITS access point
        const std::string& base = ea.its_access_point.empty() ? ea.aa_access_point : ea.its_access_point;
        return resolve_url(base, url_override);
    }

    const MainConfig& cfg;
    std::string url_override;
    std::function<void()> action;
    bool forced = false;
    KeyType key_type = KeyType::Unspecified;
    HashAlgorithm hash_algo = HashAlgorithm::Unspecified;

    // requested type of the new verification key, otherwise the reference key's type
    KeyType verification_key_type(const PublicKey& reference) const
    {
        return key_type != KeyType::Unspecified ? key_type : reference.type;
    }

    // Manual enrolment: EA certificate and endpoint supplied directly instead of CTL lookup
    std::string ea_cert_file;
    std::string ea_url;

    // Check if manual enolrment mode is engaged
    bool manual_enrolment() const { return !ea_cert_file.empty() || !ea_url.empty(); }

    // canonical private key to import before initial enrolment
    boost::optional<EcKeyPair> canonical_keyfile;

    struct Bootstrap
    {
        std::string identifier; // canonical identifier as stored/displayed (text or hex string)
        bool identifier_hex = false; // interpret identifier as hex, decoded to bytes for itsId

        // itsId bytes for the enrolment request: raw text, or hex decoded to bytes
        std::string its_id() const
        {
            if (identifier_hex) {
                const ByteBuffer octets = value_or_throw<UsageError>(parse_hexstring(identifier),
                    "canonical identifier is no hex string");
                return std::string(octets.begin(), octets.end());
            }
            return identifier;
        }
    };
    Bootstrap bootstrap;
};

std::map<std::string, HashAlgorithm> hash_algo_map = { { "SHA256", HashAlgorithm::SHA256 },
    { "SHA384", HashAlgorithm::SHA384 } };

void check_enrolment_status(Context&);
void perform_initial_enrolment(Context&);
void perform_enrolment_renewal(Context&);

} // namespace

std::shared_ptr<CLI::App> build_enrolment_command(const MainConfig& cfg)
{
    auto ctx = std::make_shared<Context>(cfg);
    auto app = std::make_shared<CLI::App>("enrolment of ITS station at PKI", "enrolment");
    app->alias("enrol");
    app->add_option("--url", ctx->url_override, "override the Enrolment Authority URL");

    CLI::callback_t canonical_keyfile_cb = [ctx](const CLI::results_t& keyfiles) -> bool {
        if (keyfiles.size() != 1) {
            return false;
        }
        expected<EcKeyPair> keys = security::persistence::load_private_key_pem(keyfiles[0]);
        if (keys) {
            ctx->canonical_keyfile = *keys;
        }
        return keys.has_value();
    };

    // Manual enrolment options, shared by initial and renewal
    auto add_manual_options = [ctx](CLI::App* sub) {
        auto ea_cert = sub->add_option("--ea-certificate", ctx->ea_cert_file,
               "manual enrolment: EA certificate (OER) to encrypt the request to")
            ->check(CLI::ExistingFile);
        auto ea_url = sub->add_option("--ea-url", ctx->ea_url, "manual enrolment: EA enrolment endpoint URL");
        // Manual enrolment needs both; let CLI11 reject a lone --ea-certificate / --ea-url.
        ea_cert->needs(ea_url);
        ea_url->needs(ea_cert);
    };

    auto initial = app->add_subcommand("initial", "enrol with initial credentials (bootstrap)");
    initial->alias("init");
    initial->fallthrough();
    initial->add_flag("--force", ctx->forced, "enforce initial enrolment and replace an existing canonical key");
    // Exactly one of --canonical-id (text) or --canonical-id-hex (hex, decoded to bytes for itsId).
    auto canonical_id_group = initial->add_option_group("canonical-id");
    canonical_id_group->fallthrough(false); // required because of CLI11 2.6.2 bug
    canonical_id_group->add_option("--canonical-id", ctx->bootstrap.identifier, "canonical identifier (text)");
    canonical_id_group->add_option("--canonical-id-hex", ctx->bootstrap.identifier,
            "canonical identifier (hex, decoded to bytes for itsId)")
        ->check(HexStringValidator())
        ->each([ctx](const std::string&) { ctx->bootstrap.identifier_hex = true; });
    canonical_id_group->require_option(1);
    initial->add_option("--canonical-keyfile", canonical_keyfile_cb,
               "import canonical key (PEM encoded file) first, see 'pki key import'")
        ->check(CLI::ExistingFile);
    initial->add_option("--key-type", ctx->key_type, "type of generated verification key (default: canonical key's type)")
        ->transform(CLI::CheckedTransformer(security::key_types_by_name(), CLI::ignore_case));
    initial->add_option("--hash-algorithm", ctx->hash_algo, "override the hash algorithm specified for the signing key's curve")
        ->transform(CLI::CheckedTransformer(hash_algo_map, CLI::ignore_case));
    add_manual_options(initial);

    initial->callback([ctx]() {
        ctx->action = [ctx]() {
            // will initial enrolment overwrite an existing EC identifier?
            auto ec_id = ctx->cfg.station->get_ec_identifier();
            if (!ec_id || ctx->forced) {
                perform_initial_enrolment(*ctx);
            } else {
                throw UsageError("EC identifier is already set", "pass --force to overwrite");
            }
        };
    });

    auto renewal = app->add_subcommand("renewal", "renew enrolment credential (re-keying)");
    renewal->alias("renew");
    renewal->fallthrough();
    renewal->add_option("--key-type", ctx->key_type, "type of generated verification key (default: current EC's type)")
        ->transform(CLI::CheckedTransformer(security::key_types_by_name(), CLI::ignore_case));
    renewal->add_option("--hash-algorithm", ctx->hash_algo, "override the hash algorithm specified for the signing key's curve")
        ->transform(CLI::CheckedTransformer(hash_algo_map, CLI::ignore_case));
    add_manual_options(renewal);
    renewal->callback([ctx]() { ctx->action = [ctx]() { perform_enrolment_renewal(*ctx); }; });

    auto status = app->add_subcommand("status", "show enrolment status");
    status->callback([ctx]() { ctx->action = [ctx]() { check_enrolment_status(*ctx); }; });

    app->final_callback([ctx]() {
        if (ctx->action) {
            ctx->action();
        } else {
            check_enrolment_status(*ctx);
        }
    });

    return app;
}

namespace
{

void check_enrolment_status(Context& ctx)
{
    // has EC identifier set?
    boost::optional<HashedId8> ec_id = ctx.cfg.station->get_ec_identifier();

    // has EC certificate stored?
    boost::optional<Certificate> ec_cert;
    if (ec_id) {
        if (expected<Certificate> fetched = ctx.cfg.enrolment_credentials->fetch(*ec_id)) {
            ec_cert = std::move(*fetched);
        }
    }

    // can station sign with EC certificate (i.e., is the private key available)?
    bool can_sign = false;
    if (ec_cert) {
        const boost::optional<PublicKey> ec_public_key = ec_cert->get_public_key();
        can_sign = ec_public_key && ctx.cfg.security->find_signing_key(*ec_public_key).has_value();
    }

    auto canonical_identifier = ctx.cfg.station->get_canonical_identifier();
    std::cout << "Canonical identifier: " << (canonical_identifier.empty() ? "[unknown]" : canonical_identifier)
              << "\n";
    std::cout << "EC identifier: " << (ec_id ? hexstring(*ec_id) : "[unknown]") << "\n";
    std::cout << "EC certificate: " << (ec_cert ? (ec_cert->name() + " [available]") : "[unavailable]") << "\n";
    if (ec_cert) {
        Clock::time_point start = ec_cert->valid_since();
        Clock::time_point stop = ec_cert->valid_until();
        std::cout << "EC certificate validity: " << Clock::at(start) << " until " << Clock::at(stop);
        Clock::time_point now = current_time();
        if (now >= start && now <= stop) {
            std::cout << " [valid now]\n";
            if (now + std::chrono::hours(24 * 7 * 12) > stop) {
                std::cout << "!! EC certificate expires in less than 12 weeks, you should renew it !!\n";
            }
        } else if (now < start) {
            std::cout << " [not yet valid]\n";
        } else {
            std::cout << " [expired]\n";
        }
    }
    std::cout << "EC suitable for signing: " << (can_sign ? "yes" : "no") << "\n";
}

EnrolmentAuthority lookup_enrolment_authority(Context& ctx)
{
    std::cout << "Root CA " << hexstring(ctx.cfg.root_ca_hid8) << "\n";
    const expected<CertificateTrustListProcessor> processor =
        process_stored_ctl(*ctx.cfg.trust_lists, ctx.cfg.crypto, ctx.cfg.root_ca_hid8);
    if (!processor && processor.error() == Error::NoTrustList) {
        throw UsageError(processor.error().message(), "fetch a CTL via 'dc fetch ctl'");
    } else if (!processor) {
        throw std::system_error(processor.error(), "could not process CTL");
    }

    expected<EnrolmentAuthority> ea = require_enrolment_authority(*processor, ctx.cfg.root_ca_hid8);
    if (!ea && ea.error() == Error::NoEnrolmentAuthority) {
        throw UsageError(ea.error().message(), "fetch a fresh CTL");
    } else if (!ea) {
        throw std::system_error(ea.error(), "EA certificate");
    }
    return std::move(*ea);
}

/**
 * \brief Build the EnrolmentAuthority from the manually supplied --ea-certificate / --ea-url.
 *
 * Lets a station enrol against a PKI whose DC offers no getctl, where trust comes from an
 * out-of-band bootstrap bundle rather than a stored CTL. The certificate must carry an encryption
 * key because the request is ECIES-encrypted to it.
 */
EnrolmentAuthority build_enrolment_authority(Context& ctx)
{
    expected<ByteBuffer> encoded = security::persistence::read_file(ctx.ea_cert_file);
    if (!encoded) {
        throw std::system_error(encoded.error(), "could not read EA certificate " + ctx.ea_cert_file);
    }
    Certificate cert;
    if (!cert.decode(*encoded)) {
        throw DecodingFailure("could not decode EA certificate");
    }
    if (!cert.get_public_encryption_key()) {
        throw UsageError("missing encryption key in EA certificate");
    }
    EnrolmentAuthority ea;
    ea.certificate = std::move(cert);
    ea.its_access_point = ctx.ea_url;
    HashedId8 ea_hid8 = value_or_throw<DecodingFailure>(ea.certificate.calculate_digest(*ctx.cfg.crypto),
        "cannot calculate digest of EA certificate");
    std::cout << "Manual EA " << hexstring(ea_hid8) << " at " << ctx.ea_url << "\n";
    return ea;
}

/**
 * \brief Shared request/response round-trip for initial enrolment and renewal.
 *
 * Builds the EA-encrypted request, POSTs it, decrypts/parses the response,
 * stores the returned EC, sets the station's active EC identifier, and commits
 * the new verification key pair.
 * \throws on any failure along the way
 */
void perform_enrolment(Context& ctx, const EnrolmentRequestParameters& params, const EnrolmentAuthority& ea,
    ScopedKeyPair& scoped_verification_key)
{
    HashedId8 ea_cert_hid8 = value_or_throw<DecodingFailure>(ea.certificate.calculate_digest(*ctx.cfg.crypto),
        "cannot calculate digest of EA certificate");
    std::cout << "Enroling against EA certificate: " << hexstring(ea_cert_hid8) << "\n";

    EncryptedRequest request = build_enrolment_request(*ctx.cfg.security, *ctx.cfg.crypto, params, ea.certificate);

    const std::string ea_url = ctx.url(ea);
    std::cout << "Enroling at EA URL: " << ea_url << "\n";
    auto query = HttpQuery::from_url(ea_url);
    auto encoded_encrypted_data = request.message.encode();
    auto sha256_encrypted_data =
        ctx.cfg.crypto->calculate_sha256_hash(encoded_encrypted_data.data(), encoded_encrypted_data.size());

    auto response = http_post(query, "application/x-its-request", encoded_encrypted_data);
    if (response.result() != boost::beast::http::status::ok) {
        throw HttpException("EA returned an unexpected HTTP status for the enrolment request",
            std::move(response));
    } else if (response[boost::beast::http::field::content_type] != "application/x-its-response") {
        throw HttpException("expected application/x-its-response");
    }

    security::v3::EncryptedData encrypted_response;
    if (!encrypted_response.decode(response.body().data(), response.body().size())) {
        throw DecodingFailure("decoding encrypted response failed");
    }
    ByteBuffer dec_resp = value_or_throw<DecodingFailure>(
        encrypted_response.decrypt(*ctx.cfg.crypto, request.key), "encrypted enrolment response");

    EnrolmentResponse ec_resp = parse_enrolment_response(*ctx.cfg.crypto, dec_resp, ea.certificate);

    if (!check_request_hash(sha256_encrypted_data, ec_resp.request_hash)) {
        throw VerificationFailure("mismatch between request and response hash");
    }

    if (ec_resp.code != Vanetza_Security2_EnrolmentResponseCode_ok) {
        if (params.outer_signer_certificate) {
            if (auto note = expired_ec_note(*params.outer_signer_certificate, current_time())) {
                std::cerr << *note << "\n";
            }
        }
        throw std::runtime_error("inner EC response code: " + vanetza::pki::to_string(ec_resp.code));
    }

    Certificate& ec = *ec_resp.certificate;
    HashedId8 ec_hid8 = value_or_throw<DecodingFailure>(ec.calculate_digest(*ctx.cfg.crypto),
        "cannot calculate digest of received EC");
    scoped_verification_key.commit();
    throw_if_error(ctx.cfg.enrolment_credentials->store(ec), "could not store received EC");
    throw_if_error(ctx.cfg.station->set_ec_identifier(ec_hid8), "could not set EC identifier");
    std::cout << "Stored new EC with HashedId8 = " << hexstring(ec_hid8) << "\n";

    // safety check
    const boost::optional<PublicKey> ec_public_key = ec.get_public_key();
    if (ec_public_key && ctx.cfg.security->find_signing_key(*ec_public_key).has_value()) {
        std::cout << "Station can sign with received EC\n";
    } else {
        std::cerr << "Station cannot sign with received EC\n";
    }
}

void perform_initial_enrolment(Context& ctx)
{
    EnrolmentAuthority ea = ctx.manual_enrolment() ? build_enrolment_authority(ctx) : lookup_enrolment_authority(ctx);

    if (ctx.canonical_keyfile) {
        import_canonical_key(ctx.cfg, *ctx.canonical_keyfile, ctx.forced);
    }
    const boost::optional<PublicKey> canonical_key = ctx.cfg.station->get_canonical_key();
    if (!canonical_key) {
        throw UsageError("station has no canonical key", "create one by 'pki key generate' or pass --canonical-keyfile");
    }
    const KeyReference canonical_signer = find_canonical_private_key(ctx.cfg);

    // set permanent canonical identifier
    throw_if_error(ctx.cfg.station->set_canonical_identifier(ctx.bootstrap.identifier),
        "could not set canonical identifier");
    std::cout << "Canonical identifier: " << ctx.bootstrap.identifier << "\n";
    std::cout << "Canonical public key: " << security::canonical_hexstring(*canonical_key) << "\n";

    ScopedKeyPair scoped_verification_key(*ctx.cfg.security,
        ctx.cfg.security->create_signing_key(ctx.verification_key_type(*canonical_key)).value());

    EnrolmentRequestParameters params;
    params.its_id = ctx.bootstrap.its_id();
    params.verification_key = ctx.cfg.security->public_key(scoped_verification_key.reference()).value();
    params.pop_signer_key = scoped_verification_key.reference();
    params.outer_signer_key = canonical_signer;
    params.hash_algo = ctx.hash_algo;

    perform_enrolment(ctx, params, ea, scoped_verification_key);
}

void perform_enrolment_renewal(Context& ctx)
{
    auto ec_id = ctx.cfg.station->get_ec_identifier();
    if (!ec_id) {
        throw UsageError("no EC to renew", "run 'enrolment initial' first");
    }
    auto ec_cert = ctx.cfg.enrolment_credentials->fetch(*ec_id);
    if (!ec_cert && ec_cert.error() == Error::NotFound) {
        throw UsageError("EC certificate missing from storage", "re-run 'enrolment initial'");
    } else if (!ec_cert) {
        throw std::system_error(ec_cert.error(), "could not fetch EC certificate");
    }
    const PublicKey ec_public_key = value_or_throw<DecodingFailure>(ec_cert->get_public_key(),
        "EC certificate has no verification key");
    expected<KeyReference> ec_key = ctx.cfg.security->find_signing_key(ec_public_key);
    if (!ec_key) {
        throw UsageError("no EC private key available", "re-run 'enrolment initial'");
    }

    EnrolmentAuthority ea = ctx.manual_enrolment() ? build_enrolment_authority(ctx) : lookup_enrolment_authority(ctx);

    // Fresh verification key for the new EC
    // TS 102 941 §6.2.3.2.1 mandates a new key pair on every enrolment request).
    ScopedKeyPair scoped_verification_key(*ctx.cfg.security,
        ctx.cfg.security->create_signing_key(ctx.verification_key_type(ec_public_key)).value());

    std::cout << "Renewing EC " << hexstring(*ec_id) << "\n";

    EnrolmentRequestParameters params;
    // TS 102 941 §6.2.3.2.1 itsId carries the raw 8 bytes of HashedId8(current EC).
    params.its_id.assign(ec_id->octets.begin(), ec_id->octets.end());
    params.verification_key = ctx.cfg.security->public_key(scoped_verification_key.reference()).value();
    params.pop_signer_key = scoped_verification_key.reference();
    params.outer_signer_key = *ec_key;
    params.outer_signer_certificate = &ec_cert.value();
    params.hash_algo = ctx.hash_algo;

    perform_enrolment(ctx, params, ea, scoped_verification_key);
}

} // namespace

} // namespace pki
} // namespace vanetza
