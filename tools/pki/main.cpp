#include "main.hpp"
#include "authorization.hpp"
#include "cpoc.hpp"
#include "dc_command.hpp"
#include "enrolment.hpp"
#include "exception.hpp"
#include "http.hpp"
#include "key_command.hpp"
#include "printing.hpp"
#include "prune_command.hpp"
#include "station.hpp"
#include "xdg.hpp"
#include <vanetza/pki/certificate_filesystem_storage.hpp>
#include <vanetza/pki/station_config_filesystem.hpp>
#include <vanetza/pki/trust_list_filesystem_storage.hpp>
#include <vanetza/security/crypto_provider.hpp>
#include <vanetza/security/persistence/filesystem_credential_storage.hpp>
#include <vanetza/security/security_module.hpp>
#include <CLI/CLI.hpp>
#include <boost/date_time/posix_time/posix_time_io.hpp>
#include <iostream>
#include <locale>
#include <string>
#include <system_error>
#include <vector>

using namespace vanetza::pki;

namespace
{

// names of a registry's implementations including "default" for the build's preferred one
template<typename Registry>
std::vector<std::string> implementation_names(const Registry& registry)
{
    std::vector<std::string> names = registry.names();
    names.push_back("default");
    return names;
}

// storage opened in the data directory, failing to open it is fatal for the tool
template<typename Storage>
Storage opened(vanetza::expected<Storage> storage, const std::filesystem::path& directory)
{
    if (!storage) {
        throw std::system_error(storage.error(), "could not open " + directory.string());
    }
    return std::move(*storage);
}

} // namespace

int main(int argc, char** argv)
{
    CLI::App app("Vanetza PKI tool");
    MainConfig config;
    config.config_path = xdg_config_home() / "vanetza";
    config.data_path = xdg_data_home() / "vanetza" / "pki";

    std::string security_module = "default";
    std::string crypto_provider; // empty: same as security module

    auto initialize_storage = [&config, &security_module, &crypto_provider]() {
        // software security modules keep their keys in the data directory, others persist keys on their own
        vanetza::security::SecurityModuleDependencies dependencies;
        const std::filesystem::path keys_dir = config.data_path / "keys";
        dependencies.credential_storage = [keys_dir]() {
            return std::make_unique<vanetza::security::persistence::FilesystemCredentialStorage>(
                opened(vanetza::security::persistence::FilesystemCredentialStorage::open(keys_dir), keys_dir));
        };
        config.security = vanetza::security::create_security_module(security_module, dependencies);
        if (!config.security) {
            throw UsageError("security module " + security_module + " is not available");
        }
        const std::string& crypto_name = crypto_provider.empty() ? security_module : crypto_provider;
        config.crypto = vanetza::security::create_crypto_provider(crypto_name);
        if (!config.crypto) {
            throw UsageError("crypto provider " + crypto_name + " is not available", "pass --crypto-provider");
        }
        const std::filesystem::path certs_dir = config.data_path / "certificates";
        auto certificates = [&config, &certs_dir](const char* extension) {
            return std::make_shared<CertificateFilesystemStorage>(
                opened(CertificateFilesystemStorage::open(config.crypto, certs_dir, extension), certs_dir));
        };
        config.root_ca = certificates(".rca");
        config.enrolment_credentials = certificates(".ec");
        config.tickets = certificates(".at");
        config.tlm = certificates(".tlm");
        config.authorization_authorities = certificates(".aa");
        config.enrolment_authorities = certificates(".ea");
        const std::filesystem::path ctls_dir = config.data_path / "ctls";
        config.trust_lists = std::make_shared<TrustListFilesystemStorage>(
            opened(TrustListFilesystemStorage::open(config.crypto, ctls_dir), ctls_dir));
        const std::filesystem::path crls_dir = config.data_path / "crls";
        config.crl_store =
            std::make_shared<CrlFilesystemStore>(opened(CrlFilesystemStore::open(config.crypto, crls_dir), crls_dir));
        config.station = std::make_shared<StationConfigurationFilesystem>(
            opened(StationConfigurationFilesystem::open(config.data_path), config.data_path));
        if (auto root_ca = config.station->get_root_ca()) {
            config.root_ca_hid8 = *root_ca;
            config.dc_url = lookup_dc_url(config.data_path / "ectl.ctl", *root_ca).value_or("");
        } else {
            config.root_ca_hid8 = HashedId8 {};
            config.dc_url.clear();
        }
    };

    const auto default_config_file = config.config_path / "pki.cfg";
    auto config_option = app.set_config("--config", default_config_file.string());
    config_option->description("PKI configuration file");
    config_option->envname("VANETZA_PKI_CONFIG");

    auto data_option = app.add_option("--data", config.data_path);
    data_option->description("PKI data directory");
    data_option->default_str(config.data_path.string());
    data_option->envname("VANETZA_PKI_DATA");
    data_option->type_name("");
    data_option->check([](const std::string& path) -> std::string {
        auto status = std::filesystem::status(path);
        if (std::filesystem::exists(status) && !std::filesystem::is_directory(status)) {
            return "PKI data path exists but is not a directory";
        }
        return {};
    });
    app.add_option("--security-module", security_module, "security module holding the station's private keys")
        ->capture_default_str()
        ->check(CLI::IsMember(implementation_names(vanetza::security::builtin_security_modules())));
    app.add_option("--crypto-provider", crypto_provider, "crypto provider, same as security module by default")
        ->check(CLI::IsMember(implementation_names(vanetza::security::builtin_crypto_providers())));

    // Storage derives from config.data_path, which CLI11 binds during parse
    // (from --data, env, or config file). Build it once that value is final.
    app.parse_complete_callback(initialize_storage);

    app.require_subcommand(1);
    app.add_subcommand(build_authorization_command(config));
    app.add_subcommand(build_cpoc_command(config));
    app.add_subcommand(build_dc_command(config));
    app.add_subcommand(build_enrolment_command(config));
    app.add_subcommand(build_key_command(config));
    app.add_subcommand(build_print_command());
    app.add_subcommand(build_prune_command(config));
    app.add_subcommand(build_station_command(config));

    std::cout.imbue(std::locale(std::cout.getloc(), new boost::posix_time::time_facet("%Y-%m-%d %H:%M:%S")));

    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        return app.exit(e);
    } catch (const UsageError& e) {
        std::cerr << "Usage: " << e.what() << "\n";
        if (!e.remedy().empty()) {
            std::cerr << "Hint:  " << e.remedy() << "\n";
        }
        return 2;
    } catch (const VerificationFailure& e) {
        std::cerr << "Verification failed: " << e.what() << "\n";
        return 3;
    } catch (const DecodingFailure& e) {
        std::cerr << "Decoding failed: " << e.what() << "\n";
        return 1;
    } catch (const HttpException& e) {
        std::cerr << "HTTP error: " << e << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "Unknown error occurred\n";
        return 1;
    }

    return 0;
}
