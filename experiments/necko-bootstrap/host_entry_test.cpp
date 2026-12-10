#include "host_entry.h"
#include <cassert>
#include <fstream>
#include <string>

using namespace vetroff::necko;
namespace fs = std::filesystem;
struct Fixture {
    std::thread::id owner;
    RuntimePaths paths;
    std::string calls;
    bool fail_init = false;
};
int32_t Step(void* raw, char code) {
    auto& f = *static_cast<Fixture*>(raw);
    assert(std::this_thread::get_id() == f.owner);
    f.calls += code;
    return code == 'I' && f.fail_init ? -1 : 0;
}
int32_t Init(void* raw, const RuntimePaths& paths) {
    const auto& expected = static_cast<Fixture*>(raw)->paths;
    assert(paths.binary_dir == expected.binary_dir);
    assert(paths.profile_dir == expected.profile_dir);
    assert(paths.runtime_archive == expected.runtime_archive);
    return Step(raw, 'I');
}
int32_t Activate(void* p) { return Step(p, 'A'); }
int32_t Loop(void* p) { return Step(p, 'L'); }
int32_t Deactivate(void* p) { return Step(p, 'D'); }
int32_t Shutdown(void* p) { return Step(p, 'S'); }

int main(int argc, char** argv) {
    assert(argc == 3);
    const std::string scenario = argv[1];
    assert(scenario == "success" || scenario == "init-fail");
    const auto root = fs::canonical(argv[2]);
    const auto bin = root / "bin";
    const auto profile = root / "profile";
    const auto archive = bin / "omni.ja";
    assert(fs::create_directory(bin));
    assert(fs::create_directory(profile));
    std::ofstream(archive) << "fixture";
    fs::create_directory_symlink(bin, root / "alias");
    JavaVM* vm = nullptr;
    void* raw = nullptr;
    JavaVMInitArgs args{};
    args.version = JNI_VERSION_1_6;
    assert(JNI_CreateJavaVM(&vm, &raw, &args) == JNI_OK);
    auto* env = static_cast<JNIEnv*>(raw);
    const auto owner = std::this_thread::get_id();
    Fixture f{owner, {bin, profile, archive}, "", scenario == "init-fail"};
    const HostBackend backend{&f, Init, Activate, Loop, Deactivate, Shutdown};
    const RuntimePaths input{root / "alias", profile, archive};
    auto invalid = backend;
    invalid.shutdown = nullptr;
    assert(RunHost(vm, env, owner, input, invalid).stage == HostStage::invalid_backend);
    const auto jni = RunHost(vm, nullptr, owner, input, backend);
    assert(jni.stage == HostStage::jni && jni.jni == JniPreflight::invalid);
    std::thread worker([&] {
        const auto wrong = RunHost(vm, env, owner, input, backend);
        assert(wrong.stage == HostStage::jni && wrong.jni == JniPreflight::wrong_owner);
    });
    worker.join();
    const auto missing = RunHost(vm, env, owner, {bin, profile, root / "missing"}, backend);
    assert(missing.stage == HostStage::resources &&
           missing.paths == PathPreflight::invalid_runtime_archive);
    assert(f.calls.empty());
    const auto result = RunHost(vm, env, owner, input, backend);
    assert(result.stage == HostStage::entry);
    assert(result.jni == JniPreflight::ready && result.paths == PathPreflight::ready);
    assert(result.entry == (f.fail_init ? VETROFF_NECKO_INIT_FAILED : VETROFF_NECKO_OK));
    assert(f.calls == (f.fail_init ? "I" : "IALDS"));
    const auto before = f.calls;
    const auto again = RunHost(vm, env, owner, input, backend);
    assert(again.stage == HostStage::entry && again.entry == VETROFF_NECKO_ALREADY_CLAIMED);
    assert(f.calls == before);
    assert(vm->DestroyJavaVM() == JNI_OK);
}
