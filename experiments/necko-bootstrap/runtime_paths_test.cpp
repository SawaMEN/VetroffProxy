#include "runtime_paths.h"
#include <cassert>
#include <fstream>
#include <vector>
#include <string>

using namespace vetroff::necko;
namespace fs = std::filesystem;

// The caller supplies a fresh temporary directory and owns cleanup.
int main(int argc, char** argv) {
    assert(argc == 2);
    const auto root = fs::canonical(argv[1]);
    const auto bin = root / "bin";
    const auto profile = root / "profile";
    const auto archive = bin / "omni.ja";
    assert(fs::create_directory(bin));
    assert(fs::create_directory(profile));
    std::ofstream(archive) << "fixture";
    RuntimePaths good{bin, profile, archive};
    RuntimePaths resolved;
    std::vector<std::string> stages;
    const auto trace = [](void* raw, const char* stage) {
        static_cast<std::vector<std::string>*>(raw)->emplace_back(stage);
    };
    assert(CheckRuntimePaths(good, resolved, trace, &stages) == PathPreflight::ready);
    assert(stages.front() == "PATH_BINARY_REALPATH_BEGIN");
    assert(stages.back() == "PATH_PREFLIGHT_OK");
    assert(stages.size() == 11);
    assert(resolved.binary_dir == bin && resolved.profile_dir == profile &&
           resolved.runtime_archive == archive);
    const auto reject = [&](RuntimePaths input, PathPreflight expected) {
        assert(CheckRuntimePaths(input, resolved) == expected);
        assert(resolved.binary_dir == bin && resolved.profile_dir == profile &&
               resolved.runtime_archive == archive);
    };
    reject({"relative", profile, archive}, PathPreflight::invalid_binary_dir);
    reject({archive, profile, archive}, PathPreflight::invalid_binary_dir);
    reject({bin, root / "missing", archive}, PathPreflight::invalid_profile_dir);
    reject({bin, bin, archive}, PathPreflight::shared_directory);
    fs::create_directory_symlink(bin, root / "alias");
    reject({bin, root / "alias", archive}, PathPreflight::shared_directory);
    reject({bin, profile, root / "missing"}, PathPreflight::invalid_runtime_archive);
    reject({bin, profile, bin}, PathPreflight::invalid_runtime_archive);
    reject({bin, profile, "omni.ja"}, PathPreflight::invalid_runtime_archive);
    const auto fifo = bin / "fifo";
    assert(::mkfifo(fifo.c_str(), 0600) == 0);
    reject({bin, profile, fifo}, PathPreflight::invalid_runtime_archive);
    const auto empty = bin / "empty";
    std::ofstream(empty).close();
    reject({bin, profile, empty}, PathPreflight::invalid_runtime_archive);
    auto with_nul = bin.native();
    with_nul.push_back('\0');
    with_nul += "ignored";
    reject({fs::path(with_nul), profile, archive}, PathPreflight::invalid_binary_dir);
    fs::create_symlink(archive, root / "archive-link");
    assert(CheckRuntimePaths({root / "alias", profile, root / "archive-link"}, resolved)
           == PathPreflight::ready);
    assert(resolved.binary_dir == bin && resolved.runtime_archive == archive);
}
