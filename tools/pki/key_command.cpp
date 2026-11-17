#include "key_command.hpp"
#include "canonical_key.hpp"
#include "exception.hpp"
#include "filesystem.hpp"
#include "keys.hpp"
#include <vanetza/security/persistence/private_key.hpp>
#include <vanetza/security/public_key.hpp>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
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

    const MainConfig& cfg;
    std::function<void()> action;
    std::filesystem::path path; // PEM file: --out for generate and export, --in for import and print
    KeyType type = KeyType::BrainpoolP256r1;
    bool force = false;
};

void print_public_key(const PublicKey& pub)
{
    std::cout << "Key type: " << key_type_name(pub.type) << "\n";
    std::cout << "Canonical public key: " << security::canonical_hexstring(pub) << "\n";
}

EcKeyPair read_keyfile(const std::filesystem::path& path)
{
    expected<EcKeyPair> keys = security::persistence::load_private_key_pem(path);
    if (!keys) {
        throw UsageError("could not read an EC key pair from " + path.string() + ": " + keys.error().message(),
            "expecting a PEM-encoded EC key pair");
    }
    return *keys;
}

void check_keyfile_writable(const Context& ctx)
{
    if (std::filesystem::exists(ctx.path) && !ctx.force) {
        throw UsageError("key file already exists: " + ctx.path.string(), "pass --force to overwrite");
    }
}

void write_keyfile(const Context& ctx)
{
    const EcKeyPair keys { export_canonical_private_key(ctx.cfg), *ctx.cfg.station->get_canonical_key() };
    if (std::error_code error = security::persistence::save_private_key_pem(ctx.path, keys)) {
        throw std::system_error(error, "writing " + ctx.path.string());
    }
    std::cout << "Wrote " << ctx.path.string() << "\n";
}

void generate_key(Context& ctx)
{
    const bool export_key = !ctx.path.empty();
    if (export_key) {
        // fail before creating a key which cannot be exported as requested
        check_keyfile_writable(ctx);
        if (!can_export_keys(ctx.cfg)) {
            throw UsageError("security module cannot export keys", "omit --out");
        }
    }

    print_public_key(create_canonical_key(ctx.cfg, ctx.type, ctx.force));
    if (export_key) {
        try {
            write_keyfile(ctx);
        } catch (const std::exception& e) {
            throw UsageError(std::string("canonical key created, but not exported: ") + e.what(),
                "retry by 'pki key export'");
        }
    }
}

void import_key(Context& ctx)
{
    print_public_key(import_canonical_key(ctx.cfg, read_keyfile(ctx.path), ctx.force));
}

void export_key(Context& ctx)
{
    check_keyfile_writable(ctx);
    write_keyfile(ctx);
}

void print_keyfile(Context& ctx)
{
    print_public_key(read_keyfile(ctx.path).public_key);
}

} // namespace

std::shared_ptr<CLI::App> build_key_command(const MainConfig& cfg)
{
    auto ctx = std::make_shared<Context>(cfg);
    auto app = std::make_shared<CLI::App>("canonical key management", "key");

    auto generate = app->add_subcommand("generate", "generate the canonical key pair in the security module");
    generate->alias("gen");
    generate->add_option("--key-type", ctx->type, "type of generated key")
        ->default_val(KeyType::BrainpoolP256r1)
        ->capture_default_str()
        ->transform(CLI::CheckedTransformer(key_types_by_name(), CLI::ignore_case));
    generate->add_option("--out,-o", ctx->path, "also export private key to PEM file");
    generate->add_flag("--force", ctx->force, "replace an existing canonical key and overwrite an existing PEM file");
    generate->callback([ctx]() { ctx->action = [ctx]() { generate_key(*ctx); }; });

    auto import = app->add_subcommand("import", "import the canonical private key from a PEM file");
    import->add_option("--in,-i", ctx->path, "input PEM file")->required()->check(CLI::ExistingFile);
    import->add_flag("--force", ctx->force, "replace an existing canonical key");
    import->callback([ctx]() { ctx->action = [ctx]() { import_key(*ctx); }; });

    auto exp = app->add_subcommand("export", "export the canonical private key to a PEM file");
    exp->add_option("--out,-o", ctx->path, "output PEM file")->required();
    exp->add_flag("--force", ctx->force, "overwrite an existing PEM file");
    exp->callback([ctx]() { ctx->action = [ctx]() { export_key(*ctx); }; });

    auto print = app->add_subcommand("print", "print the canonical public key of a PEM file");
    print->add_option("--in,-i", ctx->path, "input PEM file")->required()->check(CLI::ExistingFile);
    print->callback([ctx]() { ctx->action = [ctx]() { print_keyfile(*ctx); }; });

    app->require_subcommand(1);
    app->final_callback([ctx]() {
        if (ctx->action) {
            ctx->action();
        }
    });
    return app;
}

} // namespace pki
} // namespace vanetza
