#include <vanetza/security/persistence/file.hpp>
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <memory>
#if __has_include(<fcntl.h>) && __has_include(<unistd.h>)
#   include <fcntl.h>
#   include <unistd.h>
#   define VANETZA_PERSISTENCE_FSYNC 1
#endif

namespace vanetza
{
namespace security
{
namespace persistence
{

namespace
{

// error of the last failed system call, streams do not report why they failed
std::error_code last_error()
{
    return errno != 0 ? std::error_code(errno, std::generic_category()) : std::make_error_code(std::errc::io_error);
}

struct FileCloser
{
    void operator()(std::FILE* file) const { std::fclose(file); }
};

using File = std::unique_ptr<std::FILE, FileCloser>;

// flush an open file's written content to its storage device, as far as the platform supports it
std::error_code flush(std::FILE* file)
{
    if (std::fflush(file) != 0) {
        return last_error();
    }
#if VANETZA_PERSISTENCE_FSYNC
    if (::fsync(::fileno(file)) != 0) {
        return last_error();
    }
#endif
    return std::error_code();
}

// flush a directory's entries, e.g. a renamed file, to its storage device, as far as the platform supports it
std::error_code flush_directory(const std::filesystem::path& directory)
{
#if VANETZA_PERSISTENCE_FSYNC
    const int fd = ::open(directory.c_str(), O_RDONLY);
    if (fd < 0) {
        return last_error();
    }
    const std::error_code error = ::fsync(fd) == 0 ? std::error_code() : last_error();
    ::close(fd);
    return error;
#else
    (void) directory;
    return std::error_code();
#endif
}

// write a new file with given permissions (perms::unknown keeps defaults) applied before any content
std::error_code write_new_file(const std::filesystem::path& path, const ByteBuffer& content,
    std::filesystem::perms permissions)
{
    errno = 0;
    File file { std::fopen(path.string().c_str(), "wb") };
    if (!file) {
        return last_error();
    }
    std::error_code error;
    if (permissions != std::filesystem::perms::unknown) {
        std::filesystem::permissions(path, permissions, std::filesystem::perm_options::replace, error);
        if (error) {
            return error;
        }
    }
    if (std::fwrite(content.data(), 1, content.size(), file.get()) != content.size()) {
        return last_error();
    }
    error = flush(file.get());
    if (error) {
        return error;
    }
    return std::fclose(file.release()) == 0 ? std::error_code() : last_error();
}

// write a sibling file and rename it, thus a crash leaves either the previous or the new content
std::error_code write_atomically(const std::filesystem::path& path, const ByteBuffer& content,
    std::filesystem::perms permissions)
{
    std::filesystem::path sibling = path;
    sibling += ".tmp";
    std::error_code error = write_new_file(sibling, content, permissions);
    if (!error) {
        std::filesystem::rename(sibling, path, error);
    }
    if (error) {
        std::error_code ignored;
        std::filesystem::remove(sibling, ignored);
        return error;
    }
    return flush_directory(path.has_parent_path() ? path.parent_path() : std::filesystem::path("."));
}

} // namespace

expected<ByteBuffer> read_file(const std::filesystem::path& path)
{
    errno = 0;
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return last_error();
    }
    ByteBuffer content { std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>() };
    if (file.bad()) {
        return std::make_error_code(std::errc::io_error);
    }
    return content;
}

std::error_code write_file(const std::filesystem::path& path, const ByteBuffer& content)
{
    return write_atomically(path, content, std::filesystem::perms::unknown);
}

std::error_code write_owner_only_file(const std::filesystem::path& path, const ByteBuffer& content)
{
    return write_atomically(path, content, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
}

} // namespace persistence
} // namespace security
} // namespace vanetza
