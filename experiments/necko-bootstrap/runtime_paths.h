#ifndef VETROFF_NECKO_RUNTIME_PATHS_H
#define VETROFF_NECKO_RUNTIME_PATHS_H

#include <filesystem>
#include <string>
#include <utility>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

namespace vetroff::necko {
struct RuntimePaths {
    std::filesystem::path binary_dir;
    std::filesystem::path profile_dir;
    std::filesystem::path runtime_archive;
};
enum class PathPreflight {
    ready, invalid_binary_dir, invalid_profile_dir, shared_directory,
    invalid_runtime_archive
};

using PathTrace = void (*)(void*, const char*);

// Use the OS directly, before Gecko's C++ stream/locale and filesystem
// machinery is known to be initialized. Keep the existing path contract.
// No implicit file creation, no special files, and no embedded NULs.
// The host must keep resources stable through initialization.
inline PathPreflight CheckRuntimePaths(const RuntimePaths& input,
                                       RuntimePaths& resolved,
                                       PathTrace trace = nullptr,
                                       void* context = nullptr) {
    namespace fs = std::filesystem;
    const auto mark = [&](const char* stage) {
        if (trace) trace(context, stage);
    };
    RuntimePaths candidate;
    const auto canonical = [](const fs::path& path, char (&buffer)[PATH_MAX]) {
        const auto& value = path.native();
        return !value.empty() && value.front() == '/' &&
               value.find('\0') == fs::path::string_type::npos &&
               ::realpath(value.c_str(), buffer) != nullptr;
    };
    char binary[PATH_MAX], profile[PATH_MAX], archive[PATH_MAX];
    struct stat binaryInfo{}, profileInfo{};
    mark("PATH_BINARY_REALPATH_BEGIN");
    if (!canonical(input.binary_dir, binary)) {
        return PathPreflight::invalid_binary_dir;
    }
    mark("PATH_BINARY_STAT_BEGIN");
    if (::stat(binary, &binaryInfo) != 0 || !S_ISDIR(binaryInfo.st_mode)) {
        return PathPreflight::invalid_binary_dir;
    }
    mark("PATH_PROFILE_REALPATH_BEGIN");
    if (!canonical(input.profile_dir, profile)) {
        return PathPreflight::invalid_profile_dir;
    }
    mark("PATH_PROFILE_STAT_BEGIN");
    if (::stat(profile, &profileInfo) != 0 || !S_ISDIR(profileInfo.st_mode)) {
        return PathPreflight::invalid_profile_dir;
    }
    if (binaryInfo.st_dev == profileInfo.st_dev &&
        binaryInfo.st_ino == profileInfo.st_ino) {
        return PathPreflight::shared_directory;
    }
    mark("PATH_ARCHIVE_REALPATH_BEGIN");
    if (!canonical(input.runtime_archive, archive)) {
        return PathPreflight::invalid_runtime_archive;
    }
    // Reject special files before open, and validate the opened descriptor.
    // O_NONBLOCK prevents a swapped FIFO from blocking this process.
    struct stat archiveInfo{};
    mark("PATH_ARCHIVE_STAT_BEGIN");
    if (::stat(archive, &archiveInfo) != 0 ||
        !S_ISREG(archiveInfo.st_mode) || archiveInfo.st_size <= 0) {
        return PathPreflight::invalid_runtime_archive;
    }
    mark("PATH_ARCHIVE_OPEN_BEGIN");
    const int fd = ::open(archive, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return PathPreflight::invalid_runtime_archive;
    struct stat opened{};
    mark("PATH_ARCHIVE_FSTAT_BEGIN");
    bool valid = ::fstat(fd, &opened) == 0 && S_ISREG(opened.st_mode) &&
                 opened.st_size > 0 && opened.st_dev == archiveInfo.st_dev &&
                 opened.st_ino == archiveInfo.st_ino;
    if (valid) {
        mark("PATH_ARCHIVE_READ_BEGIN");
        char byte;
        ssize_t count;
        do { count = ::read(fd, &byte, 1); } while (count < 0 && errno == EINTR);
        valid = count == 1;
    }
    ::close(fd);
    if (!valid) return PathPreflight::invalid_runtime_archive;
    mark("PATH_ASSIGN_BEGIN");
    candidate.binary_dir = binary;
    candidate.profile_dir = profile;
    candidate.runtime_archive = archive;
    resolved = std::move(candidate);
    mark("PATH_PREFLIGHT_OK");
    return PathPreflight::ready;
}
}
#endif
