#ifndef VETROFF_NECKO_RUNTIME_PATHS_H
#define VETROFF_NECKO_RUNTIME_PATHS_H

#include <filesystem>
#include <fstream>
#include <system_error>
#include <utility>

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

// Validate existing host-provided paths without creating files or changing
// process globals. The host must keep resources stable through initialization.
// This does not support APK-internal archive URIs or verify archive contents.
inline PathPreflight CheckRuntimePaths(const RuntimePaths& input,
                                       RuntimePaths& resolved) {
    namespace fs = std::filesystem;
    std::error_code ec;
    RuntimePaths candidate;
    const auto directory = [&](const fs::path& path, fs::path& out) {
        if (!path.is_absolute() || path.native().find(fs::path::value_type{}) != fs::path::string_type::npos) return false;
        out = fs::canonical(path, ec);
        return !ec && fs::is_directory(out, ec) && !ec;
    };
    if (!directory(input.binary_dir, candidate.binary_dir)) {
        return PathPreflight::invalid_binary_dir;
    }
    if (!directory(input.profile_dir, candidate.profile_dir)) {
        return PathPreflight::invalid_profile_dir;
    }
    if (candidate.binary_dir == candidate.profile_dir) {
        return PathPreflight::shared_directory;
    }
    if (!input.runtime_archive.is_absolute() ||
        input.runtime_archive.native().find(fs::path::value_type{}) != fs::path::string_type::npos) {
        return PathPreflight::invalid_runtime_archive;
    }
    candidate.runtime_archive = fs::canonical(input.runtime_archive, ec);
    if (ec || !fs::is_regular_file(candidate.runtime_archive, ec) || ec) {
        return PathPreflight::invalid_runtime_archive;
    }
    std::ifstream archive(candidate.runtime_archive, std::ios::binary);
    if (!archive || archive.peek() == std::char_traits<char>::eof()) {
        return PathPreflight::invalid_runtime_archive;
    }
    resolved = std::move(candidate);
    return PathPreflight::ready;
}
}
#endif
