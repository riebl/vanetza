#include <vanetza/security/credential_storage.hpp>
#include <gtest/gtest.h>
#include <string>
#include <system_error>

using namespace vanetza::security;

namespace
{

// implements only the operations every credential storage has to support
class MandatoryOnlyStorage : public CredentialStorage
{
public:
    void store(const PublicKey&, const PrivateKey&) override {}
    boost::optional<PrivateKey> fetch(const PublicKey&) override { return boost::none; }
    bool discard(const PublicKey&) override { return false; }
    std::error_code visit(Visitor&) const override { return {}; }
};

const std::string name = "030000000000000000000000000000000000000000000000000000000000000000";

} // namespace

TEST(CredentialStorage, discard_by_name_is_unsupported_by_default)
{
    MandatoryOnlyStorage storage;
    // discard(const PublicKey&) of MandatoryOnlyStorage hides the inherited overload
    CredentialStorage& base = storage;
    vanetza::expected<bool> result = base.discard(name);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(std::errc::operation_not_supported, result.error());
}

TEST(CredentialStorage, contains_is_unsupported_by_default)
{
    MandatoryOnlyStorage storage;
    vanetza::expected<bool> result = storage.contains(name);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(std::errc::operation_not_supported, result.error());
}
