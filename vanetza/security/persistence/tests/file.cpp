#include <vanetza/security/persistence/file.hpp>
#include <vanetza/security/persistence/tests/temporary_file.hpp>
#include <vanetza/security/persistence/tests/unique_test_directory.hpp>
#include <gtest/gtest.h>
#include <filesystem>
#include <set>

using namespace vanetza;
using namespace vanetza::security::persistence;

class PersistenceFileTest : public TemporaryFileTest
{
protected:
    void TearDown() override
    {
        std::error_code ignored;
        std::filesystem::remove_all(sibling(), ignored);
        TemporaryFileTest::TearDown();
    }

    std::filesystem::path sibling() const
    {
        std::filesystem::path sibling = path;
        sibling += ".tmp";
        return sibling;
    }
};

TEST_F(PersistenceFileTest, written_file_replaces_previous_content)
{
    write("previous content");
    ASSERT_FALSE(write_file(path, ByteBuffer { 0x01, 0x02 }));
    EXPECT_EQ((ByteBuffer { 0x01, 0x02 }), read());
    EXPECT_FALSE(std::filesystem::exists(sibling()));
}

TEST_F(PersistenceFileTest, owner_only_file_replaces_readable_file)
{
    write("previous content");
    std::filesystem::permissions(path, std::filesystem::perms::owner_all | std::filesystem::perms::others_read);

    ASSERT_FALSE(write_owner_only_file(path, ByteBuffer { 0x03 }));
    EXPECT_EQ((ByteBuffer { 0x03 }), read());
    const auto owner_only = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
    EXPECT_EQ(owner_only, std::filesystem::status(path).permissions());
    EXPECT_FALSE(std::filesystem::exists(sibling()));
}

TEST_F(PersistenceFileTest, failed_write_keeps_previous_content)
{
    write("previous content");
    // a directory occupying the sibling's name lets writing the new content fail
    ASSERT_TRUE(std::filesystem::create_directory(sibling()));

    EXPECT_TRUE(write_file(path, ByteBuffer { 0x04 }));
    EXPECT_EQ((ByteBuffer { 'p', 'r', 'e', 'v', 'i', 'o', 'u', 's', ' ', 'c', 'o', 'n', 't', 'e', 'n', 't' }), read());
}

TEST_F(PersistenceFileTest, missing_directory_is_reported)
{
    EXPECT_EQ(std::errc::no_such_file_or_directory, write_file(missing_path, ByteBuffer { 0x05 }));
    EXPECT_FALSE(std::filesystem::exists(missing_path.parent_path()));
}

class PersistenceVisitFilesTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        directory = create_unique_test_directory("persistence_visit_files");
        for (const char* name : { "a.pem", "b.pem", "c.txt" }) {
            ASSERT_FALSE(write_file(directory / name, ByteBuffer { 0x01 }));
        }
        // a directory with matching extension is no regular file
        ASSERT_TRUE(std::filesystem::create_directory(directory / "d.pem"));
    }

    void TearDown() override
    {
        std::error_code ignored;
        std::filesystem::remove_all(directory, ignored);
    }

    std::filesystem::path directory;
};

TEST_F(PersistenceVisitFilesTest, regular_files_of_extension)
{
    std::set<std::string> visited;
    const std::error_code error = visit_files(directory, ".pem", [&visited](const std::filesystem::path& path) {
        visited.insert(path.filename().string());
        return true;
    });
    EXPECT_FALSE(error);
    EXPECT_EQ((std::set<std::string> { "a.pem", "b.pem" }), visited);
}

TEST_F(PersistenceVisitFilesTest, false_stops_visiting)
{
    int visits = 0;
    const std::error_code error = visit_files(directory, ".pem", [&visits](const std::filesystem::path&) {
        ++visits;
        return false;
    });
    EXPECT_FALSE(error);
    EXPECT_EQ(1, visits);
}

TEST_F(PersistenceVisitFilesTest, error_stops_visiting_and_is_returned)
{
    int visits = 0;
    const std::error_code error =
        visit_files(directory, ".pem", [&visits](const std::filesystem::path&) -> std::error_code {
            ++visits;
            return std::make_error_code(std::errc::io_error);
        });
    EXPECT_EQ(std::errc::io_error, error);
    EXPECT_EQ(1, visits);
}

TEST_F(PersistenceVisitFilesTest, missing_directory_is_reported)
{
    const std::error_code error =
        visit_files(directory / "missing", ".pem", [](const std::filesystem::path&) { return true; });
    EXPECT_EQ(std::errc::no_such_file_or_directory, error);
}
