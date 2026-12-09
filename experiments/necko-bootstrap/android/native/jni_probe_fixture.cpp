// Diagnostic-only backend: no XRE, XPCOM or networking.
#include "process_bridge.h"
#include "../../jni_preflight.h"
#include <chrono>
#include <condition_variable>
#include <mutex>

namespace {
struct Fixture {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered = false;
    bool stopped = false;
} fixture;

jint Run(void* raw, JavaVM* vm, JNIEnv* env) {
    auto& state = *static_cast<Fixture*>(raw);
    if (vetroff::necko::CheckJni(vm, env, std::this_thread::get_id()) !=
        vetroff::necko::JniPreflight::ready) return -1200;
    std::unique_lock<std::mutex> lock(state.mutex);
    state.entered = true;
    state.changed.notify_all();
    return state.changed.wait_for(lock, std::chrono::seconds(10),
                                  [&] { return state.stopped; }) ? 0 : -1201;
}

bool Stop(void* raw) {
    auto& state = *static_cast<Fixture*>(raw);
    std::lock_guard<std::mutex> lock(state.mutex);
    state.stopped = true;
    state.changed.notify_all();
    return true;
}
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_vetroff_necko_bootstrap_JniProbeService_nativeRegisterFixture(
        JNIEnv*, jclass) {
    return vetroff::necko::RegisterProcessBridge({&fixture, Run, Stop})
        ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_vetroff_necko_bootstrap_JniProbeService_nativeAwaitFixture(
        JNIEnv*, jclass) {
    std::unique_lock<std::mutex> lock(fixture.mutex);
    return fixture.changed.wait_for(lock, std::chrono::seconds(5),
                                    [] { return fixture.entered; })
        ? JNI_TRUE : JNI_FALSE;
}
